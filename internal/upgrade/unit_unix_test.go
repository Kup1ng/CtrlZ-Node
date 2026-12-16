//go:build unix

package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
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
