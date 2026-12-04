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
