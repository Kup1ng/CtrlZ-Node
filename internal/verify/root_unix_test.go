//go:build unix

package verify

import (
	"bytes"
	"errors"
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

// OpenPlainDir walks from a held descriptor: a link, a FIFO or a file at any step is refused
// at once (a FIFO must not block), a missing directory stays os.ErrNotExist, and a link above
// base (a root-owned prefix) is followed.
func TestOpenPlainDir(t *testing.T) {
	d := t.TempDir()
	if err := os.MkdirAll(filepath.Join(d, "base", "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	base := filepath.Join(d, "base")
	open := func(base string, below ...string) error {
		done := make(chan error, 1)
		go func() {
			r, err := OpenPlainDir(base, below...)
			if r != nil {
				_ = r.Close()
			}
			done <- err
		}()
		select {
		case err := <-done:
			return err
		case <-time.After(10 * time.Second):
			t.Fatal("OpenPlainDir hangs")
			return nil
		}
	}
	if err := open(base, "a", "b"); err != nil {
		t.Fatalf("a plain tree: %v", err)
	}
	if err := open(base, "a", "missing"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a missing directory: %v", err)
	}
	// A file, a FIFO and links in each position.
	if err := os.WriteFile(filepath.Join(base, "file"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := open(base, "file"); !errors.Is(err, errNotPlain) {
		t.Fatalf("a file: %v", err)
	}
	if err := syscall.Mkfifo(filepath.Join(base, "fifo"), 0o644); err != nil {
		t.Skip("no fifo here")
	}
	if err := open(base, "fifo"); !errors.Is(err, errNotPlain) {
		t.Fatalf("a FIFO: %v", err)
	}
	other := filepath.Join(d, "other")
	if err := os.MkdirAll(filepath.Join(other, "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(other, filepath.Join(base, "last")); err != nil {
		t.Skip("no symlinks here")
	}
	if err := open(base, "last"); !errors.Is(err, errNotPlain) {
		t.Fatalf("a link as the last directory: %v", err)
	}
	if err := os.Symlink(other, filepath.Join(base, "mid")); err != nil {
		t.Fatal(err)
	}
	if err := open(base, "mid", "b"); !errors.Is(err, errNotPlain) {
		t.Fatalf("a link as an intermediate directory: %v", err)
	}
	if err := os.Symlink(base, filepath.Join(d, "linkbase")); err != nil {
		t.Fatal(err)
	}
	if err := open(filepath.Join(d, "linkbase")); !errors.Is(err, errNotPlain) {
		t.Fatalf("a link as base: %v", err)
	}
	// A link above base belongs to root and is followed: /var/lib on another disk.
	up := filepath.Join(t.TempDir(), "up")
	if err := os.Symlink(d, up); err != nil {
		t.Fatal(err)
	}
	if err := open(filepath.Join(up, "base"), "a", "b"); err != nil {
		t.Fatalf("a link above base: %v", err)
	}
	// ".." and separators in a step are refused rather than resolved.
	if err := open(base, ".."); !errors.Is(err, errNotPlain) {
		t.Fatalf("..: %v", err)
	}
	if err := open(base, "a/b"); !errors.Is(err, errNotPlain) {
		t.Fatalf("a separator: %v", err)
	}
}

// The chain directory path may run through a link root owns (a data disk under /var/lib), and
// the chain still applies.
func TestChainDirBehindARootOwnedLink(t *testing.T) {
	d, rootPath, chain := oneStepRoot(t)
	// chain is d/keys/roots and d is the state directory. The link goes above d (a /var/lib on
	// another disk); a link that is d itself is the agent's side of the line and is refused.
	link := filepath.Join(t.TempDir(), "disk")
	if err := os.Symlink(filepath.Dir(d), link); err != nil {
		t.Skip("no symlinks here")
	}
	var out, errb bytes.Buffer
	via := filepath.Join(link, filepath.Base(d), "keys", filepath.Base(chain))
	if code := mainWith(rootCmd(rootPath, via), &out, &errb, noDeny); code != ExitOK || heldVersion(t, rootPath) != 2 {
		t.Fatalf("exit %d %s: a link above the agent's directories refused the chain", code, errb.String())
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
