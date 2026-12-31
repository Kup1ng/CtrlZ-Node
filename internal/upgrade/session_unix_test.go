//go:build unix

package upgrade

import (
	"bytes"
	"context"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// signalDirEnv names, to the child of the test below, the directory it shares with its parent.
const signalDirEnv = "CTRLZ_TEST_SIGNAL_DIR"

// The way back of `upgrade unbound` while the operator's session drops: the kernel sends the hang-up,
// or the Ctrl-C, to every process of the foreground group, and this command surviving does not save
// its children. The test binary runs the upgrade again as a process in a group of its own, and that
// group is signalled while the rollback's script runs. Mutations caught: the script of the rollback
// started in the caller's session (by DoDebs or by ExecRunner), which the signal then kills.
func TestUnboundWayBackSurvivesASignalToTheProcessGroup(t *testing.T) {
	if dir := os.Getenv(signalDirEnv); dir != "" {
		wayBackUnderSignals(t, dir)
		return
	}
	dir := t.TempDir()
	var out bytes.Buffer
	cmd := exec.Command(os.Args[0], "-test.run=^TestUnboundWayBackSurvivesASignalToTheProcessGroup$", "-test.v")
	cmd.Env = append(os.Environ(), signalDirEnv+"="+dir)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ended := make(chan error, 1)
	go func() { ended <- cmd.Wait() }()

	for i := 0; ; i++ {
		if _, err := os.Stat(filepath.Join(dir, "rolling")); err == nil {
			break
		}
		select {
		case err := <-ended:
			t.Fatalf("the run ended before its rollback: %v\n%s", err, out.String())
		case <-time.After(100 * time.Millisecond):
		}
		if i == 300 {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
			t.Fatal("no rollback after 30 s")
		}
	}
	for _, s := range []syscall.Signal{syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM} {
		if err := syscall.Kill(-cmd.Process.Pid, s); err != nil {
			t.Fatal(err)
		}
	}
	// A script the signal reached is dead by now; one it did not reach waits for this file.
	time.Sleep(500 * time.Millisecond)
	write(t, filepath.Join(dir, "go"), "")
	select {
	case err := <-ended:
		if err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
	case <-time.After(90 * time.Second):
		_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		t.Fatal("the run did not end")
	}
}

// wayBackUnderSignals is the child: an `upgrade unbound` whose new package leaves the resolver
// unhealthy, with the signal handling of RunDebs and a real process as the rollback's script.
func wayBackUnderSignals(t *testing.T, dir string) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	fake := h.runner
	fake.onSh = func(mode, _ string, _ io.Writer) error {
		h.setHealthy("127.0.0.10:5300", false)
		return nil
	}
	h.env.Runner = runnerFunc(func(c context.Context, so, se io.Writer, name string, a ...string) error {
		if name != "sh" || a[1] != "rollback" {
			return fake.Run(c, so, se, name, a...)
		}
		fake.log("apply rollback")
		const script = `: >"$1/rolling"; i=0; while [ ! -e "$1/go" ] && [ $i -lt 600 ]; do sleep 0.1; i=$((i + 1)); done; [ -e "$1/go" ] && : >"$1/done"`
		err := ExecRunner{}.Run(c, so, se, "sh", "-c", script, "sh", dir)
		if err == nil {
			h.setHealthy("127.0.0.10:5300", true)
		}
		return err
	})

	err := h.env.DoDebs(ctx, KindUnbound, 7, false)
	if ctx.Err() == nil {
		t.Fatal("no signal reached the run, so it shows nothing")
	}
	if err == nil || !strings.Contains(err.Error(), "the previous set is back") {
		t.Fatalf("err = %v", err)
	}
	if _, serr := os.Stat(filepath.Join(dir, "done")); serr != nil {
		t.Fatalf("the script of the rollback did not finish: %v", serr)
	}
	_, after, _ := strings.Cut(fake.seen(), "apply rollback")
	for _, unit := range []string{"ctrlz-unbound.service", "ctrlz-unbound-free.service"} {
		if !strings.Contains(after, "restart "+unit) {
			t.Errorf("%s was not restarted on the previous set: %s", unit, after)
		}
	}
}
