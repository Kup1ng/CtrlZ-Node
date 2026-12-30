//go:build unix

package upgrade

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// A second `upgrade unbound` while one runs is refused before it touches the stage directory or the
// install record, which the first one's rollback depends on (O7-r3-2). A run that finished leaves
// the lock free for the next one.
func TestUpgradeUnboundRefusesASecondRunAtTheSameTime(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	if err := os.MkdirAll(h.env.KeepDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Another process holds the lock: a second open file description conflicts with ours.
	f, err := os.OpenFile(filepath.Join(h.env.KeepDir, "unbound.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(h.env.KeepDir, "unbound", "7")
	write(t, filepath.Join(staged, "marker"), "first run's stage")

	err = h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if !errors.Is(err, errUpgradeRunning) {
		t.Fatalf("err = %v, want the refusal of a second run", err)
	}
	if _, serr := os.Stat(filepath.Join(staged, "marker")); serr != nil {
		t.Fatalf("the second run touched the first one's stage: %v", serr)
	}
	if ev := h.runner.seen(); ev != "" {
		t.Fatalf("the second run ran something: %s", ev)
	}

	_ = f.Close()
	if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err != nil {
		t.Fatalf("after the first run ended: %v", err)
	}
}

// Both kinds use dpkg and policy-rc.d, so `upgrade os` is refused while an `upgrade unbound` holds
// its lock, under the name an older binary takes too. Mutations caught: one lock for each kind; the
// shared lock under a new name only.
func TestUpgradeOSIsRefusedWhileUnboundRuns(t *testing.T) {
	h := newDebsHost(t)
	h.publishOS(t, 9)
	if err := os.MkdirAll(h.env.KeepDir, 0o700); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(filepath.Join(h.env.KeepDir, "unbound.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	if err := h.env.DoDebs(context.Background(), KindOS, 9, false); !errors.Is(err, errUpgradeRunning) {
		t.Fatalf("err = %v, want the refusal of a second run", err)
	}
	if ev := h.runner.seen(); ev != "" {
		t.Fatalf("the refused run ran something: %s", ev)
	}
	if got := h.number(t, "os_debs"); got != "<none>" {
		t.Fatalf("installed number %q", got)
	}
}

// holdLockEnv names the file whose fcntl lock TestHoldAnFcntlLock holds, in a process of its own.
const holdLockEnv = "CTRLZ_TEST_HOLD_LOCK"

// Not a test by itself: the second process of the test below. fcntl locks of one process do not
// conflict with each other, so the holder cannot be the test that looks.
func TestHoldAnFcntlLock(t *testing.T) {
	path := os.Getenv(holdLockEnv)
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	lk := syscall.Flock_t{Type: syscall.F_WRLCK}
	if err := syscall.FcntlFlock(f.Fd(), syscall.F_SETLK, &lk); err != nil {
		t.Fatal(err)
	}
	fmt.Println("held")
	_, _ = io.Copy(io.Discard, os.Stdin)
}

// The lock of apt and dpkg is an fcntl record lock, which flock does not see. Mutations caught: the
// look done with flock; a missing lock file taken for a failure; a held lock taken for free.
func TestDpkgBusySeesTheFcntlLockOfAnotherProcess(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lock-frontend")
	if busy, err := dpkgBusy(path); err != nil || busy {
		t.Fatalf("with no lock file: busy %v, %v", busy, err)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestHoldAnFcntlLock$")
	cmd.Env = append(os.Environ(), holdLockEnv+"="+path)
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill() }()
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || line != "held\n" {
		t.Fatalf("the holder said %q, %v", line, err)
	}
	if busy, err := dpkgBusy(path); err != nil || !busy {
		t.Fatalf("with the lock held: busy %v, %v", busy, err)
	}
	_ = in.Close()
	_ = cmd.Wait()
	if busy, err := dpkgBusy(path); err != nil || busy {
		t.Fatalf("after the holder ended: busy %v, %v", busy, err)
	}
}
