// Package mutant is the registry and the runner of the Node's mutants. A test that has
// never been seen failing proves nothing: it may count a proxy, walk one case, or pass
// because its probe did not run. So each rule listed in mutants.yaml owns at least one
// mutant, a small edit of the source that breaks what the rule protects, and the tests
// that must fail under it. The runner applies each edit in a scratch copy of the tree and
// runs those tests; a mutant that survives, does not apply or does not compile is a
// failure.
//
// This package is the small form of the Panel's and follows these files of CtrlZ-Panel:
// internal/mutant/registry.go (the entry format and Apply), internal/mutant/run.go (the
// judgement), internal/mutant/run_test.go (the runner's own fault tests),
// tools/mutants/main.go and internal/lint/mutants_test.go (the registry tests). What the
// Node has no use for is left out: containers and -short, the workspace documents, the
// migration check, and the retry of a container that did not start. Two things differ.
// The rules live in mutants.yaml, since the Node has no rules.md, and `linux: true`
// stands where the Panel has `docker: true`.
package mutant

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"
)

// Registry is the content of mutants.yaml.
type Registry struct {
	// Rules are the statements the mutants prove a test for. A rule with no mutant is
	// refused: it would read as covered while nothing shows that a test sees it.
	Rules   []Rule   `yaml:"rules"`
	Mutants []Mutant `yaml:"mutants"`
}

// Rule is one statement and where it is written.
type Rule struct {
	ID string `yaml:"id"`
	// From names the spec section or plan row that states the rule.
	From string `yaml:"from"`
}

// Mutant is one source edit and the tests that must notice it.
type Mutant struct {
	ID   string `yaml:"id"`
	Rule string `yaml:"rule"`
	// Finding is the review finding the mutant stands for, when there is one.
	Finding string `yaml:"finding"`
	// Why says what the edit breaks, in a sentence, so a reader can judge the tests.
	Why string `yaml:"why"`
	// Linux marks a mutant whose tests only run on Linux (they skip elsewhere, and a
	// skipped test cannot kill anything). The runner leaves it out on other systems and
	// says so; CI runs on Linux, where nothing is left out.
	Linux    bool       `yaml:"linux"`
	Edits    []Edit     `yaml:"edits"`
	MustFail []Expected `yaml:"must_fail"`
}

// Edit replaces Old with New in File. Old has to occur exactly once, so an edit can
// neither miss (a refactor moved the code) nor hit two places.
type Edit struct {
	File string `yaml:"file"`
	Old  string `yaml:"old"`
	New  string `yaml:"new"`
}

// Expected is a package and the top-level tests in it that must fail under the mutant.
type Expected struct {
	Pkg   string   `yaml:"pkg"`
	Tests []string `yaml:"tests"`
}

// Load reads and strictly decodes the registry: an unknown key is an error, so a
// misspelt field cannot silently switch a check off.
func Load(file string) (*Registry, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Parse decodes registry text.
func Parse(b []byte) (*Registry, error) {
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var r Registry
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("mutants.yaml: %w", err)
	}
	return &r, nil
}

// lineEnd returns the line ending a file uses, so that an edit written with \n applies
// to a checkout that git converted to \r\n.
func lineEnd(b []byte) string {
	if bytes.Contains(b, []byte("\r\n")) {
		return "\r\n"
	}
	return "\n"
}

// Apply runs the edits of one file over its content, in order. It fails unless every
// Old occurs exactly once at its turn.
func Apply(content []byte, edits []Edit) ([]byte, error) {
	eol := lineEnd(content)
	s := string(content)
	for i, e := range edits {
		old, repl := e.Old, e.New
		if eol != "\n" {
			old = strings.ReplaceAll(old, "\n", eol)
			repl = strings.ReplaceAll(repl, "\n", eol)
		}
		if old == "" {
			return nil, fmt.Errorf("edit %d of %s: old is empty", i+1, e.File)
		}
		switch n := strings.Count(s, old); n {
		case 1:
			s = strings.Replace(s, old, repl, 1)
		case 0:
			return nil, fmt.Errorf("edit %d of %s: old text not found (the code moved, or an earlier edit removed it)", i+1, e.File)
		default:
			return nil, fmt.Errorf("edit %d of %s: old text found %d times, it must be unique", i+1, e.File, n)
		}
	}
	return []byte(s), nil
}

var (
	idRE   = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	ruleRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)
	testRE = regexp.MustCompile(`^Test[A-Za-z0-9_]+$`)
	funcRE = regexp.MustCompile(`(?m)^func (Test[A-Za-z0-9_]+)\(`)
)

// byFile groups the edits of a mutant by file, in the order the files first appear.
func byFile(edits []Edit) (files []string, of map[string][]Edit) {
	of = map[string][]Edit{}
	for _, e := range edits {
		if _, ok := of[e.File]; !ok {
			files = append(files, e.File)
		}
		of[e.File] = append(of[e.File], e)
	}
	return files, of
}

// Validate checks the registry against the tree at root without running anything: ids
// are unique, every rule has a mutant, every Old text is unique at its turn, and every
// named test is a top-level test function of the named package. It returns one problem
// per line.
func Validate(r *Registry, root string) []string {
	var problems []string
	add := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }

	rules := map[string]int{} // rule id -> mutants that name it
	for _, ru := range r.Rules {
		if !ruleRE.MatchString(ru.ID) {
			add("rule %q: not a rule id", ru.ID)
		}
		if _, dup := rules[ru.ID]; dup {
			add("rule %s: listed twice", ru.ID)
		}
		if strings.TrimSpace(ru.From) == "" {
			add("rule %s: no from, say where the rule is written", ru.ID)
		}
		rules[ru.ID] = 0
	}

	seen := map[string]bool{}
	for _, m := range r.Mutants {
		who := "mutant " + m.ID
		if !idRE.MatchString(m.ID) {
			add("mutant %q: the id must be lower case words joined by hyphens", m.ID)
			continue
		}
		if seen[m.ID] {
			add("%s: the id is used twice", who)
		}
		seen[m.ID] = true
		if _, ok := rules[m.Rule]; !ok {
			add("%s: rule %q is not listed under rules", who, m.Rule)
		} else {
			rules[m.Rule]++
		}
		if strings.TrimSpace(m.Why) == "" {
			add("%s: no why", who)
		}
		if len(m.Edits) == 0 {
			add("%s: no edits", who)
		}
		if len(m.MustFail) == 0 {
			add("%s: no tests that must fail", who)
		}

		files, of := byFile(m.Edits)
		for _, f := range files {
			if f == "" || path.IsAbs(f) || strings.Contains(f, "..") || strings.Contains(f, `\`) {
				add("%s: edit file %q must be a relative slash path inside the repository", who, f)
				continue
			}
			// The Panel's copy of shared/ is the canonical one, and its mutants are the Panel's.
			if strings.HasPrefix(f, "shared/") {
				add("%s: %s belongs to the shared module, which is changed and mutated in CtrlZ-Panel only", who, f)
			}
			for _, e := range of[f] {
				if e.Old == e.New {
					add("%s: an edit of %s changes nothing", who, f)
				}
			}
			b, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(f)))
			if err != nil {
				add("%s: %s cannot be read: %v", who, f, err)
				continue
			}
			if _, err := Apply(b, of[f]); err != nil {
				add("%s: %v", who, err)
			}
		}

		for _, ex := range m.MustFail {
			dir := strings.TrimPrefix(ex.Pkg, "./")
			if !strings.HasPrefix(ex.Pkg, "./") || strings.Contains(dir, "..") {
				add("%s: package %q must start with ./ and stay inside the repository", who, ex.Pkg)
				continue
			}
			if len(ex.Tests) == 0 {
				add("%s: package %s lists no tests", who, ex.Pkg)
			}
			have, err := testFuncs(filepath.Join(root, filepath.FromSlash(dir)))
			if err != nil {
				add("%s: package %s: %v", who, ex.Pkg, err)
				continue
			}
			dup := map[string]bool{}
			for _, tn := range ex.Tests {
				switch {
				case !testRE.MatchString(tn):
					add("%s: %q is not a top-level test name", who, tn)
				case dup[tn]:
					add("%s: %s listed twice for %s", who, tn, ex.Pkg)
				case !have[tn]:
					add("%s: %s is not a test function of %s", who, tn, ex.Pkg)
				}
				dup[tn] = true
			}
		}
	}
	for id, n := range rules {
		if n == 0 {
			add("rule %s: no mutant", id)
		}
	}
	sort.Strings(problems)
	return problems
}

// testFuncs lists the top-level test functions in the _test.go files of one directory.
func testFuncs(dir string) (map[string]bool, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, e := range ents {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		for _, m := range funcRE.FindAllSubmatch(b, -1) {
			out[string(m[1])] = true
		}
	}
	return out, nil
}
