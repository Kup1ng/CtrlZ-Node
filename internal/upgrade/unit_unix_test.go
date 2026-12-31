//go:build unix

package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A link, a FIFO and a link to a directory in place of the request are refused, never followed and
// never waited for: the unit is root and the directory is the agent's.
func TestUnitDoesNotFollowOrWaitOnAnythingButARegularRequest(t *testing.T) {
	secret := filepath.Join(t.TempDir(), "secret")
	write(t, secret, "node 4\n")
	for name, mk := range map[string]func(p string) error{
		"symlink to a good request": func(p string) error { return os.Symlink(secret, p) },
		"dangling symlink":          func(p string) error { return os.Symlink(filepath.Join(filepath.Dir(p), "gone"), p) },
		"fifo":                      func(p string) error { return syscall.Mkfifo(p, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			uh := newUnitHost(t, 1)
			p := filepath.Join(uh.base, "upgrade", "request")
			if err := mk(p); err != nil {
				t.Skipf("not here: %v", err)
			}
			done := make(chan int, 1)
			go func() { done <- uh.run() }()
			select {
			case code := <-done:
				if code == 0 {
					t.Fatal("exit 0")
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the unit blocked on the request")
			}
			uh.wantResult(StateRefused, ErrBadRequest, 0)
			if uh.requestPresent() || uh.applied("upgrade") != 0 {
				t.Fatalf("present %v, calls %v", uh.requestPresent(), uh.runner.names())
			}
			if b, _ := os.ReadFile(secret); string(b) != "node 4\n" {
				t.Fatal("the target of the link was changed")
			}
		})
	}
}

// The upgrade directory itself replaced by a link to somewhere else: nothing there is read or removed.
func TestUnitDoesNotWalkThroughALinkedRequestDirectory(t *testing.T) {
	uh := newUnitHost(t, 1)
	elsewhere := t.TempDir()
	write(t, filepath.Join(elsewhere, "request"), "node 4\n")
	up := filepath.Join(uh.base, "upgrade")
	if err := os.RemoveAll(up); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, up); err != nil {
		t.Skip("no symlinks here")
	}
	uh.run()
	if _, err := os.Stat(filepath.Join(elsewhere, "request")); err != nil {
		t.Fatal("a file outside the agent's directory was removed")
	}
	if uh.applied("upgrade") != 0 {
		t.Fatal("a request behind a linked directory was installed")
	}
	// The link is gone and the start was counted: PathExists follows a link, so a link left in place would
	// start the unit again the moment it ended, and with systemd's limit off nothing else would stop it.
	if _, err := os.Lstat(up); err == nil {
		t.Fatal("the link stayed: the path unit would start the unit again at once")
	}
	if b, _ := os.ReadFile(uh.u.StartsFile); strings.Count(string(b), "\n") != 1 {
		t.Fatalf("starts %q: the refused start was not counted", b)
	}
	uh.wantResult(StateRefused, ErrBadRequest, 0)
	// With the link gone there is nothing to start for, and nothing more is counted.
	if uh.run() != 0 {
		t.Fatal("a start with no request directory failed")
	}
	if b, _ := os.ReadFile(uh.u.StartsFile); strings.Count(string(b), "\n") != 1 {
		t.Fatalf("starts %q", b)
	}
}

// The root unit reads the agent's NodeConfig for the zone and the address, and must not follow a link or
// wait on a pipe there (P7C2N-r1-4).
func TestServingFromDiskDoesNotFollowOrWaitOnTheAgentsFiles(t *testing.T) {
	for name, mk := range map[string]func(p string) error{
		"symlink to /dev/zero": func(p string) error { return os.Symlink("/dev/zero", p) },
		"fifo":                 func(p string) error { return syscall.Mkfifo(p, 0o600) },
	} {
		t.Run(name, func(t *testing.T) {
			d := t.TempDir()
			conf := filepath.Join(d, "agent.conf")
			write(t, conf, "dns_bind_ip=10.0.0.5\n")
			cfg := filepath.Join(d, "config")
			if err := os.MkdirAll(cfg, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := mk(filepath.Join(cfg, "current")); err != nil {
				t.Skipf("not here: %v", err)
			}
			done := make(chan Serving, 1)
			go func() {
				s, _ := servingFromDisk(cfg, conf)
				done <- s
			}()
			select {
			case s := <-done:
				// Neither file is a NodeConfig: the node is judged as one that serves plain only.
				if s.DNS.String() != "10.0.0.5" || len(s.Zones) != 0 {
					t.Fatalf("%+v", s)
				}
			case <-time.After(20 * time.Second):
				t.Fatal("the unit blocked on the agent's file")
			}
		})
	}
}

// The unit, `upgrade` and `rollback` take one lock: a second one by hand is refused, and the unit waits
// for it.
func TestNodeLockSerialisesTheRootRuns(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.u.LockFile = filepath.Join(uh.keep, "node.lock")
	uh.u.Env.LockFile = uh.u.LockFile
	unlock, err := uh.u.lockNode(context.Background(), false)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := uh.u.lockNode(context.Background(), false); err != errNodeBusy {
		t.Fatalf("a second run by hand got %v", err)
	}
	if err := uh.u.Env.Do(context.Background(), 4); err != errNodeBusy {
		t.Fatalf("upgrade by hand got %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	if _, err := uh.u.lockNode(ctx, true); err == nil {
		t.Fatal("the unit took a lock that is held")
	}
	unlock()
	u2, err := uh.u.lockNode(context.Background(), false)
	if err != nil {
		t.Fatalf("the lock was not released: %v", err)
	}
	u2()
}

func TestRunsBinaryNamesTheFileTheProcessRuns(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !runsBinary("/proc", os.Getpid(), self) {
		t.Fatal("this process runs its own executable")
	}
	other := filepath.Join(t.TempDir(), "other")
	write(t, other, "x")
	if runsBinary("/proc", os.Getpid(), other) {
		t.Fatal("another file was taken for the executable")
	}
	if runsBinary("/proc", 0, self) || runsBinary("/proc", 1<<30, self) {
		t.Fatal("no process was taken for one")
	}
}

// A count of resumes that cannot be written must not leave the unit running apply.sh in a loop: the note
// stays (the directory refuses root's removals too), the run changes nothing, and the start waits so that
// the loop the path unit drives costs nothing (P7C2N-r3-2, r3-5).
func TestUnitChangesNothingWhenTheCountOfAResumeCannotBeKept(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a directory that is read-only for others")
	}
	for _, phase := range []string{phaseRollback, phaseApply} {
		t.Run(phase, func(t *testing.T) {
			uh := newUnitHost(t, 1)
			write(t, uh.u.VersionFile, "4\n")
			write(t, uh.u.runningFile(), "4\n")
			note := inflight{Phase: phase, From: 4, To: 3}
			if phase == phaseApply {
				note = inflight{Phase: phase, From: 3, To: 4}
			}
			if err := uh.u.setInflight(note); err != nil {
				t.Fatal(err)
			}
			var slept []time.Duration
			uh.u.Sleep = func(d time.Duration) { slept = append(slept, d) }
			if err := os.Chmod(uh.keep, 0o500); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(uh.keep, 0o700) })
			if uh.run() == 0 {
				t.Fatal("a run whose count could not be kept ended well")
			}
			if n := len(uh.ur.rolled) + uh.applied("upgrade"); n != 0 {
				t.Fatalf("apply.sh ran %d times on a count that could not be kept", n)
			}
			if len(slept) != 1 || slept[0] != 10*time.Second {
				t.Fatalf("sleeps %v: the start must wait when the note cannot be removed", slept)
			}
			if _, ok := uh.u.readInflight(); !ok {
				t.Fatal("the note went from a directory that cannot be written")
			}
		})
	}
}
