//go:build unix

package verify

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

// keptLayout puts the bundle of a world under <up>/node/<version> the way apply.sh keeps it, with
// the three directories 0700 or 0710, and returns the copy's path. The test is not root, so "root" is
// the test's own uid (KeptOptions.Owner).
func keptLayout(t *testing.T, w *world) string {
	t.Helper()
	up := t.TempDir()
	if err := os.Chmod(up, 0o710); err != nil {
		t.Fatal(err)
	}
	node := filepath.Join(up, "node")
	if err := os.Mkdir(node, 0o700); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(node, "4")
	copyTree(t, w.dir, dst)
	return dst
}

func copyTree(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o644)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func opts(dir string) KeptOptions {
	return KeptOptions{Dir: dir, Version: 4, Owner: uint32(os.Getuid())}
}

func TestKeptAcceptsACopyThatMatchesItsManifest(t *testing.T) {
	dir := keptLayout(t, newWorld(t, 4))
	m, err := Kept(opts(dir))
	if err != nil || m.Version != 4 {
		t.Fatalf("a good copy was refused: %v", err)
	}
}

// What the check is for: each of these is a copy that is not what ran, and each must fail with the
// code that names it. A check that ignored one of them would let a rollback install bytes root never
// installed.
func TestKeptRefusesACopyThatIsNotWhatRan(t *testing.T) {
	cases := []struct {
		name string
		do   func(t *testing.T, dir string)
		code int
	}{
		{"a file changed", func(t *testing.T, d string) { write(t, filepath.Join(d, "bin/ctrlz-node"), "EVIL") }, ExitFiles},
		{"an extra file", func(t *testing.T, d string) { write(t, filepath.Join(d, "bin/extra"), "x") }, ExitFiles},
		{"a file missing", func(t *testing.T, d string) {
			if err := os.Remove(filepath.Join(d, "bin/ctrlz-node")); err != nil {
				t.Fatal(err)
			}
		}, ExitFiles},
		{"a file writable by the group", func(t *testing.T, d string) {
			if err := os.Chmod(filepath.Join(d, "bin/ctrlz-node"), 0o664); err != nil {
				t.Fatal(err)
			}
		}, ExitKept},
		{"the copy writable by others", func(t *testing.T, d string) {
			if err := os.Chmod(d, 0o777); err != nil {
				t.Fatal(err)
			}
		}, ExitKept},
		{"the directory above writable by the group", func(t *testing.T, d string) {
			if err := os.Chmod(filepath.Dir(d), 0o770); err != nil {
				t.Fatal(err)
			}
		}, ExitKept},
		{"a file replaced by a link", func(t *testing.T, d string) {
			p := filepath.Join(d, "bin/ctrlz-node")
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Join(d, "manifest.json"), p); err != nil {
				t.Skip("no symlinks here")
			}
		}, ExitKept},
		{"the manifest cut", func(t *testing.T, d string) { write(t, filepath.Join(d, "manifest.json"), "{") }, ExitManifest},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := keptLayout(t, newWorld(t, 4))
			c.do(t, dir)
			_, err := Kept(opts(dir))
			if err == nil {
				t.Fatal("the copy passed")
			}
			if f, ok := err.(*Failure); !ok || f.Code != c.code {
				t.Fatalf("got %v, want exit code %d", err, c.code)
			}
		})
	}
}

func TestKeptRefusesTheWrongVersionAndAForeignOwner(t *testing.T) {
	dir := keptLayout(t, newWorld(t, 4))
	o := opts(dir)
	o.Version = 5
	if _, err := Kept(o); err == nil {
		t.Fatal("a copy of version 4 passed as version 5")
	}
	o = opts(dir)
	o.Owner = uint32(os.Getuid()) + 1
	if _, err := Kept(o); err == nil {
		t.Fatal("a copy owned by another user passed")
	}
}

// The command prints nothing on success and names the step, not a path, on failure.
func TestKeptCommandExitCodes(t *testing.T) {
	dir := keptLayout(t, newWorld(t, 4))
	var out, errb bytes.Buffer
	// The command checks against uid 0, so a non-root run of it fails at ownership: that is the
	// production rule, and the exit code is the one that names it.
	if os.Getuid() != 0 {
		if code := Main([]string{"kept", "--dir", dir, "--version", "4"}, &out, &errb); code != ExitKept {
			t.Fatalf("exit %d, want %d: %s", code, ExitKept, errb.String())
		}
		if bytes.Contains(errb.Bytes(), []byte(dir)) {
			t.Fatal("the message names a path")
		}
	}
	if code := Main([]string{"kept", "--dir", dir}, &out, &errb); code != ExitUsage {
		t.Fatalf("a missing version is a usage error: %d", code)
	}
}
