//go:build unix

package upgrade

import (
	"context"
	"crypto/sha256"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"testing"
	"time"
)

// G7 of T-073: `upgrade xray` changes no file but those of 7.7 (the binary of the release, the
// installed number, xray.allow, xray.failed and xray.candidate), whatever the agent's wanted.json
// is: a link, a FIFO or 4 MiB. Nothing below /var/lib/ctrlz is written, no file is followed out of
// the agent's directory, and no staging directory stays in root's space.

type state struct {
	typ  fs.FileMode
	sum  [32]byte
	link string
}

// snapshot records every entry below root without ever opening anything but a regular file (a
// FIFO read here would hang the test, as it would hang a careless root command).
func snapshot(t *testing.T, root string) map[string]state {
	t.Helper()
	out := map[string]state{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		info, err := d.Info()
		if err != nil {
			return err
		}
		s := state{typ: info.Mode().Type()}
		switch {
		case info.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			s.sum = sha256.Sum256(b)
		case info.Mode()&os.ModeSymlink != 0:
			s.link, _ = os.Readlink(p)
		}
		out[filepath.ToSlash(rel)] = s
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// changedPaths are the entries added, removed or altered between two snapshots.
func changedPaths(before, after map[string]state) []string {
	var out []string
	for p, a := range after {
		if b, ok := before[p]; !ok || b != a {
			out = append(out, p)
		}
	}
	for p := range before {
		if _, ok := after[p]; !ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// within says p is one of the files, or a directory above one of them (made to hold it).
func within(p string, allowed []string) bool {
	for _, a := range allowed {
		if p == a || strings.HasPrefix(a, p+"/") {
			return true
		}
	}
	return false
}

// relink moves p aside to p+".real" and puts a relative link to it in its place.
func relink(t *testing.T, p string) {
	t.Helper()
	if err := os.Rename(p, p+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Base(p)+".real", p); err != nil {
		t.Skip("no symlinks here")
	}
}

func TestUpgradeXrayChangesNoFileButThoseOfThe77(t *testing.T) {
	type variant struct {
		name  string
		setup func(t *testing.T, h *xhost)
		ok    bool // the upgrade finishes and writes the candidate
	}
	big := func(t *testing.T, h *xhost) {
		// Valid JSON of no configs, padded past the 3 MiB cap: only the size can stop it.
		write(t, h.env.Wanted, `{"configs":[]}`+strings.Repeat(" ", 4<<20))
	}
	variants := []variant{
		{"a plain wanted.json", func(*testing.T, *xhost) {}, true},
		{"wanted.json is a link", func(t *testing.T, h *xhost) {
			real := h.env.Wanted + ".real"
			if err := os.Rename(h.env.Wanted, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(real, h.env.Wanted); err != nil {
				t.Skip("no symlinks here")
			}
		}, false},
		{"wanted.json is a relative link", func(t *testing.T, h *xhost) {
			// os.Root follows a link whose target stays inside the directory, so this is the case
			// O_NOFOLLOW alone does not refuse.
			real := h.env.Wanted + ".real"
			if err := os.Rename(h.env.Wanted, real); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(filepath.Base(real), h.env.Wanted); err != nil {
				t.Skip("no symlinks here")
			}
		}, false},
		// G7 names links at every path below /var/lib/ctrlz: the bundle directory of the release
		// and the files in it. Each is a link to a copy that stays inside the same directory.
		{"the release directory is a link", func(t *testing.T, h *xhost) {
			relink(t, filepath.Join(h.d, "var/lib/ctrlz/bundles/xray", xrayTag))
		}, false},
		{"bundles/xray is a link", func(t *testing.T, h *xhost) {
			relink(t, filepath.Join(h.d, "var/lib/ctrlz/bundles/xray"))
		}, false},
		{"manifest.json is a link", func(t *testing.T, h *xhost) {
			relink(t, filepath.Join(h.d, "var/lib/ctrlz/bundles/xray", xrayTag, "manifest.json"))
		}, false},
		{"bin/xray is a link", func(t *testing.T, h *xhost) {
			relink(t, filepath.Join(h.d, "var/lib/ctrlz/bundles/xray", xrayTag, "bin", "xray"))
		}, false},
		{"bin is a link", func(t *testing.T, h *xhost) {
			relink(t, filepath.Join(h.d, "var/lib/ctrlz/bundles/xray", xrayTag, "bin"))
		}, false},
		{"wanted.json is a FIFO", func(t *testing.T, h *xhost) {
			if err := os.Remove(h.env.Wanted); err != nil {
				t.Fatal(err)
			}
			if err := syscall.Mkfifo(h.env.Wanted, 0o600); err != nil {
				t.Skipf("no FIFOs here: %v", err)
			}
		}, false},
		{"wanted.json is 4 MiB", big, false},
	}
	for _, v := range variants {
		t.Run(v.name, func(t *testing.T) {
			h := newXrayHost(t, "ok.example")
			v.setup(t, h)
			before := snapshot(t, h.d)

			done := make(chan error, 1)
			go func() { done <- h.env.DoXray(context.Background(), xrayTag) }()
			var err error
			select {
			case err = <-done:
			case <-time.After(20 * time.Second):
				t.Fatal("the upgrade blocked")
			}
			if (err == nil) != v.ok {
				t.Fatalf("upgrade returned %v, want success %v", err, v.ok)
			}

			rel := func(p string) string { r, _ := filepath.Rel(h.d, p); return filepath.ToSlash(r) }
			allowed := []string{rel(h.env.Layout.Binary(xrayTag)), rel(h.env.Layout.Allow()), rel(h.env.XrayVersion)}
			if v.ok {
				allowed = append(allowed, rel(h.env.Layout.Candidate()))
			}
			after := snapshot(t, h.d)
			for _, p := range changedPaths(before, after) {
				if !within(p, allowed) {
					t.Errorf("%s was changed", p)
				}
			}
			for p := range after {
				if strings.HasPrefix(p, "var/") && before[p] != after[p] {
					t.Errorf("%s below /var/lib/ctrlz was written", p)
				}
			}
			if _, ok := after[rel(h.env.Layout.Candidate())]; ok != v.ok {
				t.Errorf("candidate present %v, want %v", ok, v.ok)
			}
			if _, ok := after[rel(h.env.Layout.Failed())]; ok {
				t.Error("xray.failed was written although no config was judged")
			}
		})
	}
}
