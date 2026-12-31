package upgrade

import (
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"testing"
)

// What a check writes is bounded, also through io.Copy (which os/exec uses), and reaches
// root's terminal as printable ASCII only. Mutants: an embedded buffer whose ReadFrom goes
// past the cap; the child's stderr passed on as it came.
func TestCheckOutputIsBoundedAndPrintable(t *testing.T) {
	c := &capped{left: 16}
	// A reader with no WriteTo, so that io.Copy looks for ReadFrom on the writer.
	n, err := io.Copy(c, struct{ io.Reader }{strings.NewReader(strings.Repeat("x", 4096))})
	if err != nil || n != 4096 || c.kept.Len() != 16 {
		t.Fatalf("copied %d, kept %d, %v", n, c.kept.Len(), err)
	}
	if got := string(printable([]byte("a\x1b]52;\x07\r\xc2\x9b b\n"))); got != "a?]52;???? b\n" {
		t.Fatalf("%q", got)
	}
}

type exitCode int

func (e exitCode) Error() string { return "exit status" }
func (e exitCode) ExitCode() int { return int(e) }

type checkAnswer struct {
	out string
	err error
}

// policyRunner answers `check-policy` for the staged and the installed build and hands every
// other command to the runner of the host.
type policyRunner struct {
	Runner
	installed    string
	staged, kept checkAnswer
	// again, when set, is what the staged build answers the second time: the image moved.
	again *checkAnswer
	asked []bool // true for the installed build, in the order they were asked
}

func (p *policyRunner) Run(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
	if len(args) != 1 || args[0] != "check-policy" {
		return p.Runner.Run(ctx, stdout, stderr, name, args...)
	}
	a := p.staged
	if p.again != nil && len(p.asked) > 1 {
		a = *p.again
	}
	if name == p.installed {
		a = p.kept
	}
	p.asked = append(p.asked, name == p.installed)
	_, _ = io.WriteString(stdout, a.out)
	return a.err
}

// Only what the new build alone refuses stops an install, before apply.sh runs, and the
// result names no profile and no Endpoint. A check that cannot run does not stop it.
// Mutants: the check is not asked; it is asked after apply.sh; any refusal stops the
// install; a crashed check stops it; the two builds' answers are compared although they read
// different images.
func TestUnitAsksTheNewBuildAboutThePolicyBeforeInstalling(t *testing.T) {
	const hash = "blob 1111111111111111111111111111111111111111111111111111111111111111\n"
	const rec = "record 22222222222222222222222222222222\n"
	refused := exitCode(3)
	for name, tc := range map[string]struct {
		staged, kept checkAnswer
		again        *checkAnswer
		refuse       bool
		asked        int
	}{
		"the new build reads all":         {asked: 1},
		"the new build alone refuses":     {staged: checkAnswer{hash, refused}, refuse: true, asked: 3},
		"one more than the installed one": {staged: checkAnswer{hash + rec, refused}, kept: checkAnswer{hash, refused}, refuse: true, asked: 3},
		"both refuse the same":            {staged: checkAnswer{hash, refused}, kept: checkAnswer{hash, refused}, asked: 2},
		"the record left the image":       {staged: checkAnswer{rec, refused}, again: &checkAnswer{}, asked: 3},
		"another thing is refused now":    {staged: checkAnswer{rec, refused}, again: &checkAnswer{hash, refused}, asked: 3},
		"the second look cannot run":      {staged: checkAnswer{hash, refused}, again: &checkAnswer{"", exitCode(1)}, refuse: true, asked: 3},
		"the new check crashes":           {staged: checkAnswer{hash, errors.New("signal: killed")}, asked: 1},
		"the new check judged nothing":    {staged: checkAnswer{"", exitCode(1)}, asked: 1},
		"a refusal that names nothing":    {staged: checkAnswer{"", refused}, asked: 1},
		"the installed check cannot run":  {staged: checkAnswer{hash, refused}, kept: checkAnswer{"", exitCode(2)}, asked: 2},
	} {
		t.Run(name, func(t *testing.T) {
			uh := newUnitHost(t, 1)
			pr := &policyRunner{Runner: uh.u.Runner, installed: "/installed/ctrlz-node", staged: tc.staged, kept: tc.kept, again: tc.again}
			uh.u.Runner, uh.u.CheckPolicy = pr, pr.installed
			uh.request("node 4\n")
			uh.run()
			if len(pr.asked) != tc.asked || pr.asked[0] || (tc.asked > 1 && !pr.asked[1]) || (tc.asked > 2 && pr.asked[2]) {
				t.Fatalf("asked %v", pr.asked)
			}
			if !tc.refuse {
				uh.wantResult(StateOK, "", 4)
				if uh.applied("upgrade") != 1 {
					t.Fatalf("calls %v", uh.runner.names())
				}
				return
			}
			uh.wantResult(StateRefused, ErrPolicy, 4)
			if uh.applied("upgrade") != 0 || uh.applied("rollback") != 0 {
				t.Fatalf("the host was changed: %v", uh.runner.names())
			}
			if uh.u.isFailed(4) {
				t.Fatal("the version is listed as failed: the host never ran it")
			}
			b, err := os.ReadFile(uh.u.ResultFile)
			if err != nil || strings.Contains(string(b), "1111") || strings.Contains(string(b), "2222") {
				t.Fatalf("%s %v", b, err)
			}
		})
	}
}
