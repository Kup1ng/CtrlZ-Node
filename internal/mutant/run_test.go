package mutant_test

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/mutant"
)

// The runner decides whether a surviving mutant fails CI, so it gets the treatment it
// demands of the others: a tiny module with one test that checks something and one that
// only looks as if it did, and a mutant for each way the runner could be fooled.
// Follows internal/mutant/run_test.go of CtrlZ-Panel.

const fxGoMod = "module fx\n\ngo 1.22\n"

const fxSrc = `package p

func Add(a, b int) int { return a + b }

func Allowed(role string) bool { return role == "admin" }
`

// TestAllowedDecorative has its comparison deleted: it runs, passes, and can never fail.
const fxTest = `package p

import "testing"

func TestAdd(t *testing.T) {
	if Add(1, 2) != 3 {
		t.Fatal("sum")
	}
}

func TestAllowedDecorative(t *testing.T) {
	_ = Allowed("user")
}

func TestAllowedReal(t *testing.T) {
	if Allowed("user") {
		t.Fatal("a user is allowed")
	}
}

func TestBrokenOnItsOwn(t *testing.T) { t.Fatal("always") }

func TestSkipsItself(t *testing.T) { t.Skip("no probe") }
`

func fixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range map[string]string{"go.mod": fxGoMod, "p/p.go": fxSrc, "p/p_test.go": fxTest} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func mut(id, old, repl string, tests ...string) mutant.Mutant {
	return mutant.Mutant{
		ID: id, Rule: "R1", Why: "fixture",
		Edits:    []mutant.Edit{{File: "p/p.go", Old: old, New: repl}},
		MustFail: []mutant.Expected{{Pkg: "./p", Tests: tests}},
	}
}

func run(t *testing.T, dir string, only []string, ms ...mutant.Mutant) (map[string]mutant.Result, error) {
	t.Helper()
	reg := &mutant.Registry{Rules: []mutant.Rule{{ID: "R1", From: "fixture"}}, Mutants: ms}
	res, err := mutant.Run(context.Background(), reg, mutant.Options{Root: dir, Timeout: 2 * time.Minute, Jobs: 2, Only: only})
	out := map[string]mutant.Result{}
	for _, r := range res {
		out[r.ID] = r
	}
	return out, err
}

func TestRunnerCanFail(t *testing.T) {
	dir := fixture(t)
	// An edit that does not apply stops the run before any test starts, and so does an
	// id that names no mutant: neither may read as a pass.
	if res, err := run(t, dir, nil, mut("no-such-text", "a * b", "a - b", "TestAdd")); err == nil || len(res) != 0 {
		t.Fatalf("an edit that does not apply must stop the run, got %v %v", res, err)
	}
	if _, err := run(t, dir, []string{"nobody"}, mut("killed", "a + b", "a - b", "TestAdd")); err == nil {
		t.Fatal("an unknown id was ignored")
	}

	linux := mut("linux-only", "a + b", "a - b", "TestAdd")
	linux.Linux = true
	res, err := run(t, dir, nil,
		mut("killed", "a + b", "a - b", "TestAdd"),
		mut("killed-real-check", `role == "admin"`, `true`, "TestAllowedReal"),
		mut("decorative-survives", `role == "admin"`, `true`, "TestAllowedDecorative"),
		mut("one-of-two-survives", "a + b", "a - b", "TestAdd", "TestAllowedDecorative"),
		mut("does-not-compile", "a + b", "a +", "TestAdd"),
		mut("fails-before-the-edit", "a + b", "a - b", "TestBrokenOnItsOwn"),
		mut("skips", "a + b", "a - b", "TestSkipsItself"),
		linux,
	)
	if err == nil {
		t.Fatal("a run with survivors passed")
	}
	want := map[string]mutant.Status{
		"killed":                mutant.Killed,
		"killed-real-check":     mutant.Killed,
		"decorative-survives":   mutant.Survived,
		"one-of-two-survives":   mutant.Survived,
		"does-not-compile":      mutant.Invalid,
		"fails-before-the-edit": mutant.Invalid,
		"skips":                 mutant.Invalid,
		"linux-only":            mutant.Skipped,
	}
	if runtime.GOOS == "linux" {
		want["linux-only"] = mutant.Killed
	}
	for id, st := range want {
		if got := res[id].Status; got != st {
			t.Errorf("%s: status %q (%s), want %q", id, got, res[id].Detail, st)
		}
	}
	if !strings.Contains(res["does-not-compile"].Detail, "compile") {
		t.Errorf("a build failure must say so, got %q", res["does-not-compile"].Detail)
	}
	if !strings.Contains(res["one-of-two-survives"].Detail, "TestAllowedDecorative passed") {
		t.Errorf("the survivor must be named, got %q", res["one-of-two-survives"].Detail)
	}
	// The real tree is never written.
	if b, _ := os.ReadFile(filepath.Join(dir, "p", "p.go")); string(b) != fxSrc {
		t.Error("the real tree was written")
	}
}

// An edit whose Old text occurs twice would change a place nobody meant.
func TestApplyNeedsExactlyOneHit(t *testing.T) {
	src := []byte("a\r\nb\r\na\r\n")
	for _, old := range []string{"a", "c", ""} {
		if _, err := mutant.Apply(src, []mutant.Edit{{File: "f", Old: old, New: "x"}}); err == nil {
			t.Errorf("%q applied", old)
		}
	}
	// An edit written with \n applies to a checkout with \r\n, and keeps it.
	got, err := mutant.Apply(src, []mutant.Edit{{File: "f", Old: "a\nb", New: "a\nc"}})
	if err != nil || string(got) != "a\r\nc\r\na\r\n" {
		t.Fatalf("%q %v", got, err)
	}
}
