//go:build linux && ctrlz_xraylab

package proxylab

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// report gathers the figures of one case and prints its one line. The line says pass only when the
// case ran to its end and nothing failed it, so a case that stopped half way never reads as green.
type report struct {
	t         testing.TB
	part      string
	name      string
	mu        sync.Mutex
	kv        []string
	completed bool
	failed    bool
	// ownChecks judges the line by the report's own checks and not by the test's state, for a test
	// that carries two cases: a check of one then does not colour the other's line. What ends such
	// a case early still fails it, because it never reaches done.
	ownChecks bool
	// emitted says the line is out, so that the watchdog prints no second one.
	emitted bool
}

// reports are the lines of the process that the watchdog prints when a case hangs.
var reports struct {
	sync.Mutex
	all []*report
}

func newReport(t testing.TB, part, name string) *report {
	r := &report{t: t, part: part, name: name}
	reports.Lock()
	reports.all = append(reports.all, r)
	reports.Unlock()
	t.Cleanup(r.emit)
	return r
}

// envCaseLimit is how long scripts/proxy-lab.sh lets the process of one case run before the case is
// called hung, a little under the limits at which the process is ended from outside.
const envCaseLimit = "CTRLZ_LAB_CASE_LIMIT"

// stackLimit is the most of the stacks a hung case prints.
const stackLimit = 200 << 10

// startWatchdog ends a case that runs too long with its line, verdict=fail reason=hung, and the
// stacks, identical ones once. Without it a hung case ends in a panic with every goroutine apart, and
// with no line of its own.
func startWatchdog() {
	d, err := time.ParseDuration(os.Getenv(envCaseLimit))
	if err != nil || d <= 0 {
		return
	}
	time.AfterFunc(d, func() {
		reports.Lock()
		all := slices.Clone(reports.all)
		reports.Unlock()
		for _, r := range all {
			r.hung()
		}
		fmt.Fprintf(os.Stdout, "proxylab: hung: still running after %v; no cleanup of the case runs\n", d)
		dumpStacks(os.Stdout, stackLimit)
		os.Exit(1)
	})
}

// hung prints the line of a case that did not end, with the figures it had.
func (r *report) hung() {
	r.mu.Lock()
	done := r.emitted
	r.failed, r.completed = true, false
	r.mu.Unlock()
	if done {
		return
	}
	r.add("reason", "hung")
	r.print("fail")
}

func (r *report) add(key string, v any) {
	var s string
	switch x := v.(type) {
	case time.Duration:
		s = fmt.Sprintf("%.1fms", float64(x.Microseconds())/1000)
	case float64:
		s = fmt.Sprintf("%.2f", x)
	default:
		s = fmt.Sprint(x)
	}
	s = strings.ReplaceAll(strings.ReplaceAll(s, " ", "_"), "\n", "_")
	r.mu.Lock()
	r.kv = append(r.kv, key+"="+s)
	r.mu.Unlock()
}

// check fails the case when ok is false. The text names the cap, the timer or the rule whose
// removal turns the case red.
func (r *report) check(ok bool, format string, args ...any) {
	if !ok {
		r.mu.Lock()
		r.failed = true
		r.mu.Unlock()
		r.t.Errorf("%s: "+format, append([]any{r.name}, args...)...)
	}
}

// done marks that the case ran to its end.
func (r *report) done() { r.completed = true }

func (r *report) emit() {
	r.mu.Lock()
	verdict := "pass"
	if !r.completed || r.failed || r.t.Skipped() || !r.ownChecks && r.t.Failed() {
		verdict = "fail"
	}
	r.mu.Unlock()
	r.print(verdict)
}

func (r *report) print(verdict string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.emitted {
		return
	}
	r.emitted = true
	fmt.Fprintf(os.Stdout, "PROXYLOAD part=%s case=%s verdict=%s %s\n", r.part, r.name, verdict, strings.Join(r.kv, " "))
}

// latencies keeps the times of a series and gives its percentiles.
type latencies struct {
	mu sync.Mutex
	d  []time.Duration
}

func (l *latencies) add(d time.Duration) {
	l.mu.Lock()
	l.d = append(l.d, d)
	l.mu.Unlock()
}

// q returns the q-th quantile (0 to 1) of what was added, or 0 when nothing was.
func (l *latencies) q(q float64) time.Duration {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.d) == 0 {
		return 0
	}
	s := slices.Clone(l.d)
	slices.Sort(s)
	i := int(q * float64(len(s)-1))
	return s[i]
}

func (l *latencies) n() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.d)
}
