package main

import (
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// A service role says why it stopped on standard output, because its unit drops standard
// error. Mutations caught: the role's error line or the log package left on standard error,
// and dns dropped from the service roles.
func TestAServiceRoleWritesToStandardOutput(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "none")
	t.Setenv("CTRLZ_ROOT", missing)
	t.Setenv("CTRLZ_AGENT_CONF", missing)
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old, oldLog := os.Stdout, log.Writer()
	os.Stdout = w
	defer func() { os.Stdout = old; log.SetOutput(oldLog) }()

	// dns with no configuration at all has no address to bind and ends at once.
	code := run([]string{"dns"})
	logTo := log.Writer()
	os.Stdout = old
	_ = w.Close()
	out, _ := io.ReadAll(r)
	if code != 1 || !strings.Contains(string(out), "ctrlz-node dns: ") {
		t.Errorf("exit %d, standard output %q", code, out)
	}
	if logTo != io.Writer(w) {
		t.Error("the log package does not write to standard output")
	}
	if serviceOutput("upgrade-unit") != io.Writer(os.Stderr) {
		t.Error("the upgrade unit's lines left standard error")
	}
}

// Nothing a service runs writes to standard error on its own: it would be lost. The packages
// listed are commands a person runs, the roles whose units do not use this program's output
// (Xray), and test helpers. Mutation caught: the agent's alert log, or a new logger, pointed
// at os.Stderr.
func TestNoServiceCodeWritesToStandardError(t *testing.T) {
	outside := map[string]bool{"field": true, "installtest": true, "testsink": true, "upgrade": true, "verify": true, "xrayrun": true}
	stderr := regexp.MustCompile(`\bos\.Stderr\b|^\s*(print|println)\(`)
	seen := 0
	err := filepath.WalkDir("../../internal", func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if outside[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		seen++
		for i, l := range strings.Split(string(b), "\n") {
			if !strings.HasPrefix(strings.TrimSpace(l), "//") && stderr.MatchString(l) {
				t.Errorf("%s:%s writes to standard error", filepath.ToSlash(p), strconv.Itoa(i+1))
			}
		}
		return nil
	})
	if err != nil || seen < 100 {
		t.Fatalf("read %d files: %v", seen, err)
	}
}

// What an earlier run left in a socket directory goes, files and sockets alike, and nothing
// outside it. Mutations caught: the sweep removed, stopping after one batch, or following a
// link out of the directory.
func TestClearRunDirEmptiesOnlyTheDirectory(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	kept := filepath.Join(outside, "kept")
	if err := os.WriteFile(kept, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	for i := range runDirBatch + 10 {
		if err := os.WriteFile(filepath.Join(dir, "f"+strconv.Itoa(i)), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// A link needs a privilege on Windows; on Linux, where the node runs, it is made.
	_ = os.Symlink(outside, filepath.Join(dir, "out"))
	clearRunDir(dir)
	left, err := os.ReadDir(dir)
	if err != nil || len(left) != 0 {
		t.Errorf("%d entries left, %v", len(left), err)
	}
	if _, err := os.Stat(kept); err != nil {
		t.Errorf("the sweep left the directory: %v", err)
	}
	clearRunDir(filepath.Join(dir, "none")) // a directory that is not there is not an error
}
