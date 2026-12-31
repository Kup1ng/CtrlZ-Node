package mutant

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// Status is what became of one mutant.
type Status string

const (
	// Killed is the only good outcome: every named test failed under the edit.
	Killed Status = "killed"
	// Survived means a named test passed (or was skipped) with the code broken. The
	// test cannot see the thing it was written for.
	Survived Status = "SURVIVED"
	// Invalid means the mutant proved nothing: the edit did not apply, the tree did
	// not compile with it, a named test did not run, or the test failed before the
	// edit (so its failure under the edit says nothing).
	Invalid Status = "INVALID"
	// Skipped is a mutant left out on purpose (a linux mutant on another system). It is
	// reported, never counted as killed.
	Skipped Status = "skipped"
)

// Result is the outcome of one mutant.
type Result struct {
	ID     string
	Status Status
	Detail string
}

// Options configure a run.
type Options struct {
	// Root is the repository (the directory with go.mod and mutants.yaml).
	Root string
	// Only runs the mutants with these ids; empty runs all.
	Only []string
	// Timeout is the go test timeout of each package run.
	Timeout time.Duration
	// Log receives a line for each mutant. Diff lines are written to it too.
	Log io.Writer
	// Jobs is how many mutants run at once, each in its own scratch copy (default 1).
	Jobs int
	// ShowDiff prints the changed lines of every applied edit, as the proof that it applied.
	ShowDiff bool
}

// Run copies the tree to a scratch directory, and for each mutant applies its edits
// there, runs the named tests and puts the files back. The real tree is never written.
// The error is non-nil when any mutant is not Killed or Skipped; the results are
// returned either way.
func Run(ctx context.Context, reg *Registry, opt Options) ([]Result, error) {
	if opt.Log == nil {
		opt.Log = io.Discard
	}
	if opt.Timeout == 0 {
		opt.Timeout = 10 * time.Minute
	}
	if problems := Validate(reg, opt.Root); len(problems) > 0 {
		return nil, fmt.Errorf("mutants.yaml is not valid:\n  %s", strings.Join(problems, "\n  "))
	}
	todo, err := pick(reg, opt.Only)
	if err != nil {
		return nil, err
	}
	jobs := min(max(opt.Jobs, 1), len(todo))

	// One scratch copy per worker: a mutant rewrites files in its copy, so two cannot
	// share one. Each copy is the tree as it is now, uncommitted work included.
	base := &baselines{done: map[string]*baselineEntry{}}
	results := make([]Result, len(todo))
	var logMu sync.Mutex
	next := make(chan int)
	var wg sync.WaitGroup
	for range jobs {
		scratch, err := os.MkdirTemp("", "ctrlz-mutants-")
		if err != nil {
			return nil, err
		}
		defer os.RemoveAll(scratch)
		if err := copyTree(opt.Root, scratch); err != nil {
			return nil, fmt.Errorf("copy the tree: %w", err)
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				m := todo[i]
				var diff strings.Builder
				var r Result
				if m.Linux && runtime.GOOS != "linux" {
					r = Result{m.ID, Skipped, "its tests run on Linux only"}
				} else {
					r = runOne(ctx, m, scratch, opt, base, &diff)
				}
				results[i] = r
				logMu.Lock()
				fmt.Fprint(opt.Log, diff.String())
				fmt.Fprintf(opt.Log, "mutant %-60s %s %s\n", m.ID, r.Status, r.Detail)
				logMu.Unlock()
			}
		}()
	}
	for i := range todo {
		next <- i
	}
	close(next)
	wg.Wait()

	var bad []string
	for _, r := range results {
		if r.Status != Killed && r.Status != Skipped {
			bad = append(bad, fmt.Sprintf("%s: %s %s", r.ID, r.Status, r.Detail))
		}
	}
	if len(bad) > 0 {
		return results, fmt.Errorf("%d mutant(s) did not die:\n  %s", len(bad), strings.Join(bad, "\n  "))
	}
	return results, nil
}

// pick selects the mutants to run. An id that names none is an error: a run that
// silently judged fewer than it was asked for would read as a pass.
func pick(reg *Registry, only []string) ([]Mutant, error) {
	if len(only) == 0 {
		return reg.Mutants, nil
	}
	want := map[string]bool{}
	for _, id := range only {
		want[id] = true
	}
	var out []Mutant
	for _, m := range reg.Mutants {
		if want[m.ID] {
			out = append(out, m)
			delete(want, m.ID)
		}
	}
	for id := range want {
		return nil, fmt.Errorf("no mutant has the id %q", id)
	}
	return out, nil
}

// runOne applies a mutant in the scratch tree and always puts the files back.
func runOne(ctx context.Context, m Mutant, scratch string, opt Options, base *baselines, diff io.Writer) Result {
	// Every named test must pass before the edit. A test that fails on its own, or one
	// that skips, would "die" under every mutant and prove nothing.
	for _, ex := range m.MustFail {
		key := ex.Pkg + " " + strings.Join(sortedCopy(ex.Tests), ",")
		if err := base.check(ctx, key, scratch, ex, opt); err != nil {
			return Result{m.ID, Invalid, "before the edit: " + err.Error()}
		}
	}

	originals := map[string][]byte{}
	defer func() {
		for f, b := range originals {
			// A failed restore would poison every later mutant, so stop loudly.
			if err := os.WriteFile(filepath.Join(scratch, filepath.FromSlash(f)), b, 0o644); err != nil {
				panic("mutant: cannot restore " + f + ": " + err.Error())
			}
		}
	}()

	files, of := byFile(m.Edits)
	for _, f := range files {
		p := filepath.Join(scratch, filepath.FromSlash(f))
		orig, err := os.ReadFile(p)
		if err != nil {
			return Result{m.ID, Invalid, err.Error()}
		}
		mut, err := Apply(orig, of[f])
		if err != nil {
			return Result{m.ID, Invalid, err.Error()}
		}
		if bytes.Equal(orig, mut) {
			return Result{m.ID, Invalid, "the edit left " + f + " unchanged"}
		}
		originals[f] = orig
		if err := os.WriteFile(p, mut, 0o644); err != nil {
			return Result{m.ID, Invalid, err.Error()}
		}
		if opt.ShowDiff {
			fmt.Fprint(diff, changedLines(f, orig, mut))
		}
	}

	var survived, invalid []string
	for _, ex := range m.MustFail {
		out, err := goTest(ctx, scratch, ex, opt)
		if err != nil {
			return Result{m.ID, Invalid, err.Error()}
		}
		if out.buildFailed {
			invalid = append(invalid, ex.Pkg+" does not compile with the edit")
			continue
		}
		if out.timedOut {
			invalid = append(invalid, fmt.Sprintf("%s timed out after %s with the edit: run again with a larger -timeout", ex.Pkg, opt.Timeout))
			continue
		}
		for _, tn := range ex.Tests {
			switch out.tests[tn] {
			case "fail":
			case "pass":
				survived = append(survived, tn+" passed")
			case "skip":
				survived = append(survived, tn+" was skipped")
			default:
				invalid = append(invalid, tn+" did not run"+clue(out.pkgOutput))
			}
		}
	}
	switch {
	case len(invalid) > 0:
		return Result{m.ID, Invalid, strings.Join(invalid, "; ")}
	case len(survived) > 0:
		return Result{m.ID, Survived, strings.Join(survived, "; ")}
	}
	return Result{m.ID, Killed, ""}
}

func sortedCopy(s []string) []string {
	c := append([]string(nil), s...)
	sort.Strings(c)
	return c
}

func baseline(ctx context.Context, dir string, ex Expected, opt Options) error {
	out, err := goTest(ctx, dir, ex, opt)
	if err != nil {
		return err
	}
	if out.buildFailed {
		return fmt.Errorf("%s does not compile", ex.Pkg)
	}
	if out.timedOut {
		return fmt.Errorf("%s timed out after %s on the unchanged tree: the host is slower than the limit, run again with a larger -timeout", ex.Pkg, opt.Timeout)
	}
	for _, tn := range ex.Tests {
		if got := out.tests[tn]; got != "pass" {
			if got == "" {
				got = "not run"
			}
			// What the package printed outside any test is the only clue to a package that
			// died or was cut off.
			return fmt.Errorf("%s %s is %q, it must pass on the unchanged tree%s", ex.Pkg, tn, got, clue(out.pkgOutput))
		}
	}
	return nil
}

type testOutcome struct {
	tests       map[string]string // top-level test -> pass | fail | skip
	buildFailed bool
	// timedOut is set when go test killed the package at its -timeout, so that a slow
	// host is not reported as a defect of the mutant.
	timedOut bool
	// pkgOutput is the tail of what the package printed outside any test.
	pkgOutput []string
}

type event struct {
	Action string
	Test   string
	Output string
}

// goTest runs the named tests of one package and reads the JSON event stream. A test of
// a package that did not compile has no event of its own, which is how a broken build is
// told apart from a test that noticed the edit.
func goTest(ctx context.Context, dir string, ex Expected, opt Options) (testOutcome, error) {
	pat := "^(" + strings.Join(ex.Tests, "|") + ")$"
	cmd := exec.CommandContext(ctx, "go", "test", "-count=1", "-json", "-timeout", opt.Timeout.String(), "-run", pat, ex.Pkg)
	cmd.Dir = dir
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return testOutcome{}, err
	}
	if err := cmd.Start(); err != nil {
		return testOutcome{}, err
	}
	out := testOutcome{tests: map[string]string{}}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 1<<20), 16<<20)
	for sc.Scan() {
		var ev event
		if json.Unmarshal(sc.Bytes(), &ev) != nil {
			// Non JSON lines are the go tool's own build output.
			if strings.Contains(sc.Text(), "build failed") || strings.Contains(sc.Text(), "setup failed") {
				out.buildFailed = true
			}
			continue
		}
		if strings.Contains(ev.Output, "test timed out after") {
			out.timedOut = true
		}
		if strings.Contains(ev.Output, "[build failed]") || strings.Contains(ev.Output, "[setup failed]") {
			out.buildFailed = true
		}
		if ev.Test == "" || strings.Contains(ev.Test, "/") {
			if ev.Test == "" && ev.Action == "output" && strings.TrimSpace(ev.Output) != "" {
				out.pkgOutput = append(out.pkgOutput, strings.TrimRight(ev.Output, "\r\n"))
				if len(out.pkgOutput) > 12 {
					out.pkgOutput = out.pkgOutput[1:]
				}
			}
			continue
		}
		switch ev.Action {
		case "pass", "fail", "skip":
			out.tests[ev.Test] = ev.Action
		}
	}
	waitErr := cmd.Wait()
	var exit *exec.ExitError
	if waitErr != nil && !errors.As(waitErr, &exit) {
		return out, waitErr
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if stderr.Len() > 0 && len(out.tests) == 0 && strings.Contains(stderr.String(), "build failed") {
		out.buildFailed = true
	}
	return out, nil
}

// copyTree copies the files git would track or show as new (so a tree with uncommitted
// work is tested as it is) into dst. Outside a git work tree it walks the directory.
func copyTree(src, dst string) error {
	files, err := listFiles(src)
	if err != nil {
		return err
	}
	for _, f := range files {
		from := filepath.Join(src, filepath.FromSlash(f))
		info, err := os.Stat(from)
		if err != nil || info.IsDir() {
			continue // deleted in the work tree but still in the index
		}
		b, err := os.ReadFile(from)
		if err != nil {
			return err
		}
		to := filepath.Join(dst, filepath.FromSlash(f))
		if err := os.MkdirAll(filepath.Dir(to), 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(to, b, 0o644); err != nil {
			return err
		}
	}
	return nil
}

func listFiles(root string) ([]string, error) {
	cmd := exec.Command("git", "ls-files", "-z", "--cached", "--others", "--exclude-standard")
	cmd.Dir = root
	if b, err := cmd.Output(); err == nil && len(b) > 0 {
		var out []string
		for _, f := range strings.Split(string(b), "\x00") {
			if f != "" {
				out = append(out, f)
			}
		}
		return out, nil
	}
	var out []string
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".codegraph":
				return fs.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		out = append(out, filepath.ToSlash(rel))
		return nil
	})
	return out, err
}

// changedLines is a before and after block of the lines an edit changed. It is not a
// patch format, only enough to show that the edit applied.
func changedLines(file string, before, after []byte) string {
	a := strings.Split(string(before), "\n")
	b := strings.Split(string(after), "\n")
	i := 0
	for i < len(a) && i < len(b) && a[i] == b[i] {
		i++
	}
	ja, jb := len(a), len(b)
	for ja > i && jb > i && a[ja-1] == b[jb-1] {
		ja--
		jb--
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "--- a/%s\n+++ b/%s\n@@ line %d @@\n", file, file, i+1)
	for _, l := range a[i:ja] {
		sb.WriteString("-" + strings.TrimRight(l, "\r") + "\n")
	}
	for _, l := range b[i:jb] {
		sb.WriteString("+" + strings.TrimRight(l, "\r") + "\n")
	}
	return sb.String()
}

// baselines remembers, per package and test set, whether the tests pass on the tree as
// it is. Many mutants name the same tests; the answer is the same and costs a compile
// and a run, so it is computed once even when workers ask together.
type baselines struct {
	mu   sync.Mutex
	done map[string]*baselineEntry
}

type baselineEntry struct {
	once sync.Once
	err  error
}

func (b *baselines) check(ctx context.Context, key, dir string, ex Expected, opt Options) error {
	b.mu.Lock()
	e, ok := b.done[key]
	if !ok {
		e = &baselineEntry{}
		b.done[key] = e
	}
	b.mu.Unlock()
	e.once.Do(func() { e.err = baseline(ctx, dir, ex, opt) })
	return e.err
}

// clue renders the package output kept by goTest for an Invalid detail, bounded so one
// noisy package cannot fill the report.
func clue(lines []string) string {
	if len(lines) == 0 {
		return ""
	}
	s := strings.Join(lines, " | ")
	if len(s) > 600 {
		s = s[len(s)-600:]
	}
	return " (package output: " + s + ")"
}
