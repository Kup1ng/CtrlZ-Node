package upgrade

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// What `upgrade os` does around the script. What the script itself does with dpkg and apt, and so
// which code it ends with, is proved in the container scenarios os-* of internal/installtest; here
// the script is a fake that ends with a code.

func (h *dhost) keptOS() []string {
	es, _ := os.ReadDir(filepath.Join(h.env.KeepDir, "os"))
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

func (h *dhost) publishOS(t *testing.T, v uint64) {
	t.Helper()
	h.publish(t, signv1.Kind_KIND_OS_DEBS, "os_debs", v, map[string]string{"apply-debs.sh": "x", "debs/curl.deb": "CURL"})
}

// Every code of the script is the command's own, nothing is recorded, the copy of the set stays, no
// service is touched, and where dpkg can be left unfinished the command to run again has --repair.
// Mutations caught: every failure mapped to 1; the number written on a failure; the copy removed on a
// failure; a restart added to the os path; --repair left out after 10, 14 or 15, or named after a
// refusal that left the host whole.
func TestUpgradeOSFailuresHaveTheirOwnExitCode(t *testing.T) {
	const again = "sudo ctrlz-node upgrade os 9"
	for _, c := range []struct {
		script, exit int
		says         string
		rerun        bool
	}{
		{10, ExitOSInterrupted, "nothing was installed", true},
		{11, ExitOSHeld, "held", true},
		{12, ExitOSMissing, "does not have", true},
		{13, ExitOSNewer, "newer than the set", false},
		{14, ExitOSScript, "maintainer script failed", true},
		{15, ExitOSInstall, "did not finish", true},
		{1, 1, "the install of the packages failed", false},
		{100, 1, "the install of the packages failed", false},
	} {
		h := newDebsHost(t)
		var errb bytes.Buffer
		h.env.Stderr = &errb
		h.publishOS(t, 9)
		var stage string
		h.runner.onSh = func(_, st string, _ io.Writer) error {
			stage = st
			return &exitErr{c.script}
		}
		if got := h.env.MainDebs(context.Background(), KindOS, []string{"9"}); got != c.exit {
			t.Errorf("script %d: exit %d, want %d (%s)", c.script, got, c.exit, errb.String())
		}
		if !strings.Contains(errb.String(), c.says) {
			t.Errorf("script %d: says %q", c.script, errb.String())
		}
		if got := strings.Contains(errb.String(), again); got != c.rerun {
			t.Errorf("script %d: the command to run again named %v, want %v: %q", c.script, got, c.rerun, errb.String())
		}
		repairs := c.script == ExitOSInterrupted || c.script == ExitOSScript || c.script == ExitOSInstall
		if got := strings.Contains(errb.String(), again+" --repair"); got != repairs {
			t.Errorf("script %d: --repair named %v, want %v: %q", c.script, got, repairs, errb.String())
		}
		if got := h.number(t, "os_debs"); got != "<none>" {
			t.Errorf("script %d: installed number %q", c.script, got)
		}
		if _, err := os.Stat(filepath.Join(stage, "debs", "curl.deb")); err != nil {
			t.Errorf("script %d: the file a printed command names is gone: %v", c.script, err)
		}
		if want := filepath.Join(h.env.KeepDir, "os", "9"); stage != want {
			t.Errorf("script %d: installed from %s, want %s", c.script, stage, want)
		}
		if ev := h.runner.seen(); strings.Contains(ev, "restart") || strings.Contains(ev, "show") {
			t.Errorf("script %d: a service was asked about or restarted: %s", c.script, ev)
		}
	}
}

// --serving is part of the command to run again, since without it a serving node refuses. Mutation
// caught: the flag left out of the line.
func TestUpgradeOSNamesServingInTheCommandToRunAgain(t *testing.T) {
	h := newDebsHost(t)
	write(t, h.env.ServingFile, "1\n")
	h.publishOS(t, 9)
	h.runner.onSh = func(string, string, io.Writer) error { return &exitErr{ExitOSScript} }
	err := h.env.DoDebs(context.Background(), KindOS, 9, true)
	var x *OSError
	if !errors.As(err, &x) || x.Code != ExitOSScript || !strings.Contains(x.Error(), "sudo ctrlz-node upgrade os 9 --serving") {
		t.Fatalf("err = %v", err)
	}
}

// --repair is the operator's decision: the script gets it only when it was given, the command to run
// again keeps it, and `unbound` has no such flag. Mutations caught: the flag not passed on; passed on
// without being asked for; dropped from the command to run again; taken by `upgrade unbound`.
func TestUpgradeOSRepairGoesToTheScript(t *testing.T) {
	for _, c := range []struct {
		args   []string
		script int
		repair bool
		again  string
	}{
		{[]string{"9"}, ExitOSHeld, false, "sudo ctrlz-node upgrade os 9"},
		{[]string{"9", "--repair"}, ExitOSHeld, true, "sudo ctrlz-node upgrade os 9 --repair"},
		{[]string{"9", "--repair"}, ExitOSMissing, true, "sudo ctrlz-node upgrade os 9 --repair"},
		{[]string{"--repair", "9", "--serving"}, ExitOSInterrupted, true, "sudo ctrlz-node upgrade os 9 --serving --repair"},
	} {
		h := newDebsHost(t)
		var errb bytes.Buffer
		h.env.Stderr = &errb
		h.publishOS(t, 9)
		h.runner.onSh = func(string, string, io.Writer) error { return &exitErr{c.script} }
		if got := h.env.MainDebs(context.Background(), KindOS, c.args); got != c.script {
			t.Fatalf("%v: exit %d (%s)", c.args, got, errb.String())
		}
		if len(h.runner.shArgs) != 1 || slices.Contains(h.runner.shArgs[0], "--repair") != c.repair {
			t.Errorf("%v: the script got %v", c.args, h.runner.shArgs)
		}
		if said := strings.TrimSpace(errb.String()); !strings.HasSuffix(said, c.again) {
			t.Errorf("%v: says %q, want it to end with %q", c.args, said, c.again)
		}
	}

	h := newDebsHost(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 9, goodFiles("v9"))
	if got := h.env.MainDebs(context.Background(), KindUnbound, []string{"9", "--repair"}); got != 2 {
		t.Fatalf("unbound --repair: exit %d, want 2", got)
	}
	if ev := h.runner.seen(); ev != "" {
		t.Fatalf("unbound --repair ran %s", ev)
	}
}

// What a run that was cut left beside the kept copies is gone before the next copy starts, and a copy
// that was moved aside gets its name back, whatever the next bundle turns out to be. Mutations
// caught: no sweep; the sweep after the copy (here the bundle does not verify, so none is made); the
// copy that was moved aside removed instead of put back; put over the copy that did take its name.
func TestUpgradeSweepsWhatACutRunLeft(t *testing.T) {
	for _, k := range []DebsKind{KindOS, KindUnbound} {
		h := newDebsHost(t)
		if k == KindOS {
			h.publishOS(t, 9)
			write(t, filepath.Join(h.env.Bundles, "os_debs", "9", "debs", "curl.deb"), "EVIL")
		} else {
			h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 9, goodFiles("v9"))
			write(t, filepath.Join(h.env.Bundles, "unbound", "9", "apply-debs.sh"), "another script")
		}
		dir := filepath.Join(h.env.KeepDir, k.Name)
		write(t, filepath.Join(dir, ".new-123456", "debs", "half.deb"), "half a copy")
		write(t, filepath.Join(dir, ".old-9", "marker"), "moved aside, nothing took its place")
		write(t, filepath.Join(dir, ".old-8", "marker"), "superseded")
		write(t, filepath.Join(dir, "8", "marker"), "current")
		if err := h.env.DoDebs(context.Background(), k, 9, false); err == nil {
			t.Fatalf("%s: a bundle that does not verify passed", k.Name)
		}
		es, err := os.ReadDir(dir)
		if err != nil {
			t.Fatal(err)
		}
		var names []string
		for _, e := range es {
			names = append(names, e.Name())
		}
		if got := strings.Join(names, ","); got != "8,9" {
			t.Fatalf("%s: under the copies %s, want 8,9", k.Name, got)
		}
		if got := h.keptFiles(t, k.Name, "9")["marker"]; got != "moved aside, nothing took its place" {
			t.Errorf("%s: the copy that was moved aside reads %q", k.Name, got)
		}
		if got := h.keptFiles(t, k.Name, "8")["marker"]; got != "current" {
			t.Errorf("%s: the copy that had its name reads %q", k.Name, got)
		}
	}
}

// The same version is run again after the repair, and a success then removes the copy; only one
// failed set is ever kept. Mutations caught: the number raised by a failed run, so that the second
// is refused as not above; the copy of an older failed set left beside the new one.
func TestUpgradeOSRunsTheSameVersionAgainAndKeepsOneCopy(t *testing.T) {
	h := newDebsHost(t)
	h.publishOS(t, 8)
	h.publishOS(t, 9)
	fail := true
	h.runner.onSh = func(string, string, io.Writer) error {
		if fail {
			return &exitErr{ExitOSInterrupted}
		}
		return nil
	}
	for _, v := range []uint64{8, 9, 9} {
		if err := h.env.DoDebs(context.Background(), KindOS, v, false); err == nil {
			t.Fatalf("version %d passed", v)
		}
	}
	if got := strings.Join(h.keptOS(), ","); got != "9" {
		t.Fatalf("kept %s, want 9", got)
	}
	fail = false
	if err := h.env.DoDebs(context.Background(), KindOS, 9, false); err != nil {
		t.Fatalf("the run after the repair: %v", err)
	}
	if got := h.number(t, "os_debs"); got != "9" {
		t.Fatalf("installed number %q", got)
	}
	if got := h.keptOS(); len(got) != 0 {
		t.Fatalf("kept %v after a success", got)
	}
}

// From the install on a dropped session does not cancel the script, and before it one still stops the
// run. Mutations caught: the script run on the caller's context; a cancelled run going on to install.
func TestUpgradeOSFromTheInstallOnIgnoresTheEndOfTheContext(t *testing.T) {
	h := newDebsHost(t)
	h.publishOS(t, 9)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := h.runner
	var during error
	h.env.Runner = runnerFunc(func(c context.Context, so, se io.Writer, name string, a ...string) error {
		if name == "sh" {
			cancel()
			during = c.Err()
		}
		return r.Run(c, so, se, name, a...)
	})
	if err := h.env.DoDebs(ctx, KindOS, 9, false); err != nil {
		t.Fatal(err)
	}
	if during != nil {
		t.Fatalf("the script's context ended with the caller's: %v", during)
	}

	h = newDebsHost(t)
	h.publishOS(t, 9)
	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	r = h.runner
	h.env.Runner = runnerFunc(func(c context.Context, so, se io.Writer, name string, a ...string) error {
		err := r.Run(c, so, se, name, a...)
		if len(a) > 0 && a[0] == "check" {
			cancel()
		}
		return err
	})
	if err := h.env.DoDebs(ctx, KindOS, 9, false); err == nil {
		t.Fatal("a run cancelled before the install passed")
	}
	if strings.Contains(r.seen(), "apply") {
		t.Fatalf("a cancelled run installed: %s", r.seen())
	}
}

type deadWriter struct{}

func (deadWriter) Write([]byte) (int, error) { return 0, errors.New("input/output error") }

// A terminal that is gone does not make a run that installed the set read as failed, and what the
// script said about a reboot still reaches the command. Mutation caught: the script's output copied
// straight to the dead terminal, whose write error is then taken for the run's.
func TestUpgradeOSSucceedsWithATerminalThatIsGone(t *testing.T) {
	h := newDebsHost(t)
	h.publishOS(t, 9)
	h.env.Stdout = deadWriter{}
	h.env.Stderr = deadWriter{}
	h.runner.onSh = func(_, _ string, out io.Writer) error {
		_, err := io.WriteString(out, "ctrlz-install: reboot_required\n")
		return err
	}
	if err := h.env.DoDebs(context.Background(), KindOS, 9, false); err != nil {
		t.Fatal(err)
	}
	if got := h.number(t, "os_debs"); got != "9" {
		t.Fatalf("installed number %q", got)
	}
}

// The same for the put-back of `unbound`: with its error it would read as failed, and the resolvers
// would not be restarted on the set it installed. Mutation caught: the rollback's output copied
// straight to the dead terminal.
func TestPutBackSucceedsWithATerminalThatIsGone(t *testing.T) {
	h := newDebsHost(t)
	h.env.Stdout = deadWriter{}
	h.runner.onSh = func(_, _ string, out io.Writer) error {
		_, err := io.WriteString(out, "ctrlz-install: rollback packages applied\n")
		return err
	}
	changed, err := h.env.putBack(context.Background(), "apply-debs.sh", "prev", filepath.Join(h.env.KeepDir, handedName), &before{})
	if err != nil || !changed {
		t.Fatalf("changed %v, err %v", changed, err)
	}
}

// keptFiles reads every file of the kept copy of version v, by its path inside the copy.
func (h *dhost) keptFiles(t *testing.T, kind string, v string) map[string]string {
	t.Helper()
	dir := filepath.Join(h.env.KeepDir, kind, v)
	out := map[string]string{}
	if err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

// A second run of the same version whose bundle does not verify leaves the copy of the first one,
// which the printed commands name, byte for byte, and installs nothing. Mutations caught: the copy
// removed or written over before the check; the half-built copy left beside it.
func TestUpgradeOSKeepsTheEarlierCopyWhenTheNextDoesNotVerify(t *testing.T) {
	h := newDebsHost(t)
	h.publishOS(t, 9)
	h.runner.onSh = func(string, string, io.Writer) error { return &exitErr{ExitOSScript} }
	if err := h.env.DoDebs(context.Background(), KindOS, 9, false); err == nil {
		t.Fatal("the first run passed")
	}
	before := h.keptFiles(t, "os", "9")
	if before["debs/curl.deb"] != "CURL" {
		t.Fatalf("kept %v", before)
	}
	// The agent's copy changed: same size, another content.
	write(t, filepath.Join(h.env.Bundles, "os_debs", "9", "debs", "curl.deb"), "EVIL")
	err := h.env.DoDebs(context.Background(), KindOS, 9, false)
	if err == nil || !strings.Contains(err.Error(), "did not verify") {
		t.Fatalf("err = %v", err)
	}
	if got := h.keptFiles(t, "os", "9"); !maps.Equal(got, before) {
		t.Fatalf("the kept copy changed: %v, was %v", got, before)
	}
	if got := strings.Join(h.keptOS(), ","); got != "9" {
		t.Fatalf("kept %s, want 9 alone", got)
	}
	if n := strings.Count(h.runner.seen(), "apply os"); n != 1 {
		t.Fatalf("the script ran %d times", n)
	}
}

// While an apt or dpkg runs, which can be the one an earlier killed run left behind, no kept copy is
// replaced or removed: the run is refused with nothing changed, for both kinds. Mutations caught: no
// look at the lock; the look after the swap; the older copies pruned before it.
func TestUpgradeDoesNotTouchKeptCopiesWhileAptHoldsThePackageLock(t *testing.T) {
	for _, k := range []DebsKind{KindOS, KindUnbound} {
		h := newDebsHost(t)
		if k == KindOS {
			h.publishOS(t, 9)
		} else {
			h.withPreviousNodeCopy(t)
			h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 9, goodFiles("v9"))
		}
		write(t, filepath.Join(h.env.KeepDir, k.Name, "9", "marker"), "of the run whose apt goes on")
		write(t, filepath.Join(h.env.KeepDir, k.Name, "8", "marker"), "of an older set")
		h.env.DpkgBusy = func() (bool, error) { return true, nil }
		h.env.DpkgWait = 3 * time.Second
		err := h.env.DoDebs(context.Background(), k, 9, false)
		if err == nil || !strings.Contains(err.Error(), "holds the package lock") {
			t.Fatalf("%s: err = %v", k.Name, err)
		}
		for _, v := range []string{"8", "9"} {
			if got := h.keptFiles(t, k.Name, v); len(got) != 1 || got["marker"] == "" {
				t.Errorf("%s: the copy of %s changed: %v", k.Name, v, got)
			}
		}
		if es, _ := os.ReadDir(filepath.Join(h.env.KeepDir, k.Name)); len(es) != 2 {
			t.Errorf("%s: %d entries under the copies, want 2", k.Name, len(es))
		}
		if strings.Contains(h.runner.seen(), "apply") {
			t.Errorf("%s: the script ran: %s", k.Name, h.runner.seen())
		}
	}
}

// An apt that ends within the wait is only waited for. Mutation caught: the first look deciding.
func TestUpgradeOSWaitsForAnotherAptToEnd(t *testing.T) {
	h := newDebsHost(t)
	h.publishOS(t, 9)
	looks := 0
	h.env.DpkgBusy = func() (bool, error) { looks++; return looks < 3, nil }
	if err := h.env.DoDebs(context.Background(), KindOS, 9, false); err != nil {
		t.Fatal(err)
	}
	if looks != 3 || h.number(t, "os_debs") != "9" {
		t.Fatalf("looked %d times, installed %s", looks, h.number(t, "os_debs"))
	}
}

// The command as installed looks at the lock. Mutation caught: DefaultDebs without it.
func TestDefaultDebsLooksAtThePackageLock(t *testing.T) {
	if DefaultDebs().DpkgBusy == nil {
		t.Fatal("no look at the package lock")
	}
}
