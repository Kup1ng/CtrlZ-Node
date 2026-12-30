package mutant_test

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/mutant"
)

// The registry of this tree: every edit still applies exactly once, every named test
// still exists and every rule has a mutant. It runs with the ordinary tests, so a change
// that moves the code under a mutant fails here in seconds and not only in the mutants
// job. Follows TestMutantRegistry of internal/lint/mutants_test.go in CtrlZ-Panel.
func TestMutantRegistry(t *testing.T) {
	root := filepath.Join("..", "..")
	reg, err := mutant.Load(filepath.Join(root, "mutants.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// A floor, so that a file cut short by a bad merge is not a registry that passes.
	if len(reg.Mutants) < 30 {
		t.Fatalf("only %d mutants: the registry lost entries", len(reg.Mutants))
	}
	for _, p := range mutant.Validate(reg, root) {
		t.Error(p)
	}
}

// Each defect the check above exists for is planted once, so the check cannot pass by
// looking at nothing.
func TestMutantLintCanFail(t *testing.T) {
	dir := fixture(t)
	good := mut("good", "a + b", "a - b", "TestAdd")
	reg := func(edit func(r *mutant.Registry)) []string {
		r := &mutant.Registry{Rules: []mutant.Rule{{ID: "R1", From: "fixture"}}, Mutants: []mutant.Mutant{good}}
		edit(r)
		return mutant.Validate(r, dir)
	}
	if p := reg(func(*mutant.Registry) {}); len(p) != 0 {
		t.Fatalf("the good registry: %v", p)
	}
	with := func(m mutant.Mutant) func(*mutant.Registry) {
		return func(r *mutant.Registry) { r.Mutants = []mutant.Mutant{m} }
	}
	shared := good
	shared.Edits = []mutant.Edit{{File: "shared/p.go", Old: "a", New: "b"}}
	outside := good
	outside.Edits = []mutant.Edit{{File: "../p.go", Old: "a", New: "b"}}
	noRule := good
	noRule.Rule = "R2"
	for name, c := range map[string]struct {
		edit func(*mutant.Registry)
		want string
	}{
		"text that moved":     {with(mut("good", "a * b", "a", "TestAdd")), "not found"},
		"text found twice":    {with(mut("good", "role", "r", "TestAdd")), "found 2 times"},
		"no change":           {with(mut("good", "a + b", "a + b", "TestAdd")), "changes nothing"},
		"a test that is gone": {with(mut("good", "a + b", "a - b", "TestSum")), "not a test function"},
		"a rule with none": {func(r *mutant.Registry) {
			r.Rules = append(r.Rules, mutant.Rule{ID: "R2", From: "fixture"})
		}, "rule R2: no mutant"},
		"a rule not listed": {with(noRule), "not listed"},
		"an id used twice": {func(r *mutant.Registry) {
			r.Mutants = append(r.Mutants, good)
		}, "used twice"},
		"an edit of shared":    {with(shared), "CtrlZ-Panel only"},
		"an edit outside root": {with(outside), "inside the repository"},
	} {
		got := strings.Join(reg(c.edit), "\n")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: %q, want a problem with %q", name, got, c.want)
		}
	}
	// A misspelt key must not switch a check off.
	if _, err := mutant.Parse([]byte("rules: []\nmutants:\n  - id: x\n    must_fial: []\n")); err == nil {
		t.Error("an unknown key was accepted")
	}
}
