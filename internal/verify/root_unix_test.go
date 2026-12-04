//go:build unix

package verify

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The chain directory is the agent's. A link in it must not lead root to read anything else,
// and a FIFO must not hang the one-shot.
func TestChainFileLinkIsRefused(t *testing.T) {
	d, rootPath, chain := oneStepRoot(t)
	// A good envelope outside the chain directory, reached by a link named like a chain file.
	raw, err := os.ReadFile(filepath.Join(chain, "2.json"))
	if err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(d, "outside.json")
	if err := os.WriteFile(outside, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(chain, "2.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(chain, "2.json")); err != nil {
		t.Skip("no symlinks here")
	}
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitChain || heldVersion(t, rootPath) != 1 {
		t.Fatalf("a link to a good envelope was followed: exit %d, version %d", code, heldVersion(t, rootPath))
	}
	// A link that stays inside the directory is a link too.
	if err := os.Remove(filepath.Join(chain, "2.json")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(chain, "real.dat"), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.dat", filepath.Join(chain, "2.json")); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitChain || heldVersion(t, rootPath) != 1 {
		t.Fatalf("a link inside the directory was followed: exit %d", code)
	}
}

func TestChainFileFIFODoesNotHang(t *testing.T) {
	_, rootPath, chain := oneStepRoot(t)
	if err := os.Remove(filepath.Join(chain, "2.json")); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(filepath.Join(chain, "2.json"), 0o644); err != nil {
		t.Skip("no fifo here")
	}
	done := make(chan int, 1)
	go func() {
		var out, errb bytes.Buffer
		done <- mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny)
	}()
	select {
	case code := <-done:
		if code != ExitChain || heldVersion(t, rootPath) != 1 {
			t.Fatalf("exit %d: a FIFO is no chain file", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the one-shot hangs on a FIFO in the agent's directory")
	}
}

// root.json is public and root-owned: 0644, whatever umask the one-shot runs under.
func TestWrittenFilesAre0644(t *testing.T) {
	old := syscall.Umask(0o077)
	defer syscall.Umask(old)
	d, rootPath, chain := oneStepRoot(t)
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitOK {
		t.Fatalf("exit %d %s", code, errb.String())
	}
	for _, p := range []string{rootPath, filepath.Join(d, "roots", "2.json")} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o644 {
			t.Errorf("%s: %v %v", strings.TrimPrefix(p, d), fi, err)
		}
	}
}

// The chain directory itself is the agent's too: a FIFO in its place must not hang root in
// open(2), and a link must not lead root to read a directory of the agent's choice, whether the
// link is the directory or a component above it (keys).
func TestChainDirFIFODoesNotHang(t *testing.T) {
	_, rootPath, chain := oneStepRoot(t)
	if err := os.RemoveAll(chain); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(chain, 0o644); err != nil {
		t.Skip("no fifo here")
	}
	done := make(chan int, 1)
	go func() {
		var out, errb bytes.Buffer
		done <- mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny)
	}()
	select {
	case code := <-done:
		if code != ExitChain || heldVersion(t, rootPath) != 1 {
			t.Fatalf("exit %d: a FIFO is no chain directory", code)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the one-shot hangs on a FIFO in place of the agent's directory")
	}
}

func TestChainDirLinkIsRefused(t *testing.T) {
	d, rootPath, chain := oneStepRoot(t)
	// The good chain lives outside the agent's path; the agent points its directory at it.
	outside := filepath.Join(d, "outside")
	if err := os.Rename(chain, outside); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, chain); err != nil {
		t.Skip("no symlinks here")
	}
	var out, errb bytes.Buffer
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitChain || heldVersion(t, rootPath) != 1 {
		t.Fatalf("a link in place of the chain directory was followed: exit %d, version %d", code, heldVersion(t, rootPath))
	}
	if !strings.HasSuffix(strings.TrimSpace(errb.String()), "check failed: chain-dir") {
		t.Errorf("stderr %q does not name the chain-dir step", errb.String())
	}
	// A link higher up the path is one too.
	keys := filepath.Join(d, "keys")
	if err := os.Remove(chain); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(keys); err != nil {
		t.Fatal(err)
	}
	real := filepath.Join(d, "realkeys")
	if err := os.MkdirAll(real, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(outside, filepath.Join(real, "roots")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, keys); err != nil {
		t.Fatal(err)
	}
	errb.Reset()
	if code := mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny); code != ExitChain || heldVersion(t, rootPath) != 1 {
		t.Fatalf("a link above the chain directory was followed: exit %d", code)
	}
}

// OpenHeldDir is the open that follows the Lstat: whatever is swapped in for the directory
// between the two is refused at once, a FIFO included.
func TestOpenHeldDirRefusesASwap(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "dir")
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	want, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	if r, err := OpenHeldDir(p, want); err != nil {
		t.Fatalf("the directory itself: %v", err)
	} else {
		_ = r.Close()
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(p, 0o644); err != nil {
		t.Skip("no fifo here")
	}
	done := make(chan error, 1)
	go func() {
		r, err := OpenHeldDir(p, want)
		if r != nil {
			_ = r.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a FIFO was opened as the directory")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("OpenHeldDir hangs on a FIFO")
	}
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(d, "other")
	if err := os.Mkdir(other, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, p); err != nil {
		t.Fatal(err)
	}
	if r, err := OpenHeldDir(p, want); err == nil {
		_ = r.Close()
		t.Fatal("a link was followed")
	}
	if r, err := OpenHeldDir(other, want); err == nil {
		_ = r.Close()
		t.Fatal("another directory was taken for the one the Lstat saw")
	}
}

// Two runs never interleave: a run that finds the lock held waits for it, and then reads the
// root.json the other one left, so an older result cannot be renamed over a newer one.
func TestAdvanceRootWaitsForTheLock(t *testing.T) {
	_, rootPath, chain := oneStepRoot(t)
	f, err := os.OpenFile(rootPath+".lock", os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Skip("no flock here")
	}
	done := make(chan int, 1)
	go func() {
		var out, errb bytes.Buffer
		done <- mainWith(rootCmd(rootPath, chain), &out, &errb, noDeny)
	}()
	select {
	case code := <-done:
		t.Fatalf("exit %d: the run went on while the lock was held", code)
	case <-time.After(300 * time.Millisecond):
	}
	if heldVersion(t, rootPath) != 1 {
		t.Fatal("root.json moved while the lock was held")
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	select {
	case code := <-done:
		if code != ExitOK || heldVersion(t, rootPath) != 2 {
			t.Fatalf("exit %d, version %d after the lock was released", code, heldVersion(t, rootPath))
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the run never got the lock")
	}
}
