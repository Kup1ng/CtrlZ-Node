package upgrade

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// unitRunner is the fakeRunner of the other tests plus what the unit adds: the verifier's `kept`
// (whose ownership rule is root's and cannot be met by a test) and the rollback script.
type unitRunner struct {
	*fakeRunner
	h        *unitHost
	keptFail map[string]bool
	rolled   []call
	// rollbackErr makes apply.sh rollback die before it writes node.running.
	rollbackErr error
	// onRollback sees the host at the moment apply.sh rollback starts.
	onRollback func()
}

func (r *unitRunner) Run(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
	if name == r.fakeRunner.verify && len(args) > 0 && args[0] == "kept" {
		r.fakeRunner.mu.Lock()
		r.fakeRunner.calls = append(r.fakeRunner.calls, call{name, args})
		r.fakeRunner.mu.Unlock()
		if r.keptFail[args[4]] {
			return errors.New("kept copy refused")
		}
		return nil
	}
	if name == "sh" && len(args) > 1 && args[1] == "rollback" {
		r.fakeRunner.mu.Lock()
		r.fakeRunner.calls = append(r.fakeRunner.calls, call{name, args})
		r.rolled = append(r.rolled, call{name, args})
		r.fakeRunner.mu.Unlock()
		if r.onRollback != nil {
			r.onRollback()
		}
		if r.rollbackErr != nil {
			return r.rollbackErr
		}
		// What apply.sh rollback writes: node.running alone, never the floor.
		write(r.h.t, r.h.env.runningFile(), args[5]+"\n")
		// ...and, last, the kept copy of the version it leaves (apply_rollback_version): the mark that a
		// rollback got to its end, which the resume of a cut one reads (P7C2N-r3-1).
		_ = os.RemoveAll(filepath.Join(r.h.keep, "node", args[7]))
		return nil
	}
	return r.fakeRunner.Run(ctx, stdout, stderr, name, args...)
}

// unitHost is a host at version 3 with a downloaded bundle of version 4 and the directories of the unit.
type unitHost struct {
	*host
	t      *testing.T
	u      UnitEnv
	ur     *unitRunner
	keep   string
	base   string
	tick   int
	states map[string]func(tick int) UnitState
	soa    func(network string) error
	// soaZone, when set, replaces soa and is told the zone each try asks for.
	soaZone func(network, zone string) error
	sv      Serving
	now     time.Time
}

func goodUnit(pid int) func(int) UnitState {
	return func(int) UnitState {
		return UnitState{Active: "active", Sub: "running", Result: "success", MainPID: pid}
	}
}

func newUnitHost(t *testing.T, minVersion uint64) *unitHost {
	t.Helper()
	h := newHostMin(t, 2, minVersion)
	d := h.env.StageParent
	uh := &unitHost{host: h, t: t, keep: filepath.Join(d, "var/lib/ctrlz-upgrade"), base: filepath.Join(d, "var/lib/ctrlz"),
		now: time.Unix(1_800_000_000, 0)}
	uh.ur = &unitRunner{fakeRunner: h.runner, h: uh, keptFail: map[string]bool{}}
	h.env.Runner = uh.ur
	h.runner.onApply = func(c call) error {
		// What apply.sh upgrade writes: the floor and then the running version.
		if c.args[1] == "upgrade" {
			write(t, h.env.VersionFile, c.args[5]+"\n")
			write(t, h.env.runningFile(), c.args[5]+"\n")
		}
		return nil
	}
	if err := os.MkdirAll(filepath.Join(uh.base, "upgrade"), 0o700); err != nil {
		t.Fatal(err)
	}
	// The kept copies as apply.sh leaves them: the running one and the one it replaced.
	if err := os.MkdirAll(filepath.Join(uh.keep, "node", "3"), 0o700); err != nil {
		t.Fatal(err)
	}
	copyDirForTest(t, h.src, filepath.Join(uh.keep, "node", "4"))
	uh.sv = Serving{Zones: []string{"ctrlz.test"}, DNS: mustAddr("127.0.0.1")}
	uh.states = map[string]func(int) UnitState{
		"ctrlz-dns.service": goodUnit(100), "ctrlz-unbound.service": goodUnit(101),
		"ctrlz-unbound-free.service": goodUnit(102), "ctrlz-agent.service": goodUnit(200),
	}
	uh.soa = func(string) error { return nil }
	h.env.ResultFile = filepath.Join(uh.keep, "result.json")
	h.env.InflightFile = filepath.Join(uh.keep, "inflight")
	uh.u = UnitEnv{
		Env: h.env, KeepDir: uh.keep, RequestBase: uh.base,
		StartsFile: filepath.Join(uh.keep, "starts"), Watch: 12, ServedWithin: 4, DNSPort: "53",
		Serving: func() (Serving, error) { return uh.sv, nil },
		Units: func(_ context.Context, name string) (UnitState, error) {
			f, ok := uh.states[name]
			if !ok {
				return UnitState{}, errors.New("no such unit")
			}
			return f(uh.tick), nil
		},
		RunsNew: func(int) bool { return true },
		SOA: func(_ context.Context, network, _, zone string) error {
			if uh.soaZone != nil {
				return uh.soaZone(network, zone)
			}
			return uh.soa(network)
		},
		Sleep: func(time.Duration) { uh.tick++ },
		Now:   func() time.Time { return uh.now },
	}
	return uh
}

func copyDirForTest(t *testing.T, src, dst string) {
	t.Helper()
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), b, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func (uh *unitHost) request(body string) {
	uh.t.Helper()
	write(uh.t, filepath.Join(uh.base, "upgrade", "request"), body)
}

func (uh *unitHost) requestPresent() bool {
	_, err := os.Lstat(filepath.Join(uh.base, "upgrade", "request"))
	return err == nil
}

func (uh *unitHost) result() Result {
	uh.t.Helper()
	b, err := os.ReadFile(uh.u.ResultFile)
	if err != nil {
		uh.t.Fatalf("no result.json: %v", err)
	}
	var r Result
	if err := json.Unmarshal(b, &r); err != nil {
		uh.t.Fatalf("result.json: %v", err)
	}
	return r
}

func (uh *unitHost) applied(mode string) int {
	n := 0
	for _, c := range uh.runner.calls {
		if c.name == "sh" && len(c.args) > 1 && c.args[1] == mode {
			n++
		}
	}
	return n
}

func (uh *unitHost) wantResult(state, word string, target uint64) {
	uh.t.Helper()
	r := uh.result()
	if r.State != state || r.Error != word || r.Target != target {
		uh.t.Fatalf("result %+v, want state %s error %q target %d", r, state, word, target)
	}
}

func (uh *unitHost) run() int { return uh.u.Run(context.Background()) }

func TestUnitInstallsTheRequestedVersionAndReportsOK(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.request("node 4\n")
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateOK, "", 4)
	if uh.requestPresent() {
		t.Fatal("the request was left in place: the path unit would start the unit again at once")
	}
	if uh.applied("upgrade") != 1 || uh.applied("rollback") != 0 {
		t.Fatalf("calls %v", uh.runner.names())
	}
	// The whole watch was looked at: 12 looks with 11 waits between them.
	if uh.tick != 11 {
		t.Fatalf("watched for %d waits, want 11", uh.tick)
	}
}

// The spec's list of what the unit refuses, each before anything is installed and each answered in
// result.json, with the request gone.
func TestUnitRefusesARequestThatIsNotTheOneExactForm(t *testing.T) {
	long := "node 4\n" + strings.Repeat("x", 1<<20)
	for name, body := range map[string]string{
		"no newline": "node 4", "leading zero": "node 04\n", "a sign": "node +4\n", "other word": "xray 4\n", "two lines": "node 4\nnode 5\n",
		"trailing space": "node 4 \n", "crlf": "node 4\r\n", "1 MiB": long, "empty": "", "huge": "node 99999999999999999999999\n",
	} {
		t.Run(name, func(t *testing.T) {
			uh := newUnitHost(t, 1)
			uh.request(body)
			if uh.run() == 0 {
				t.Fatal("exit 0 for a refused request")
			}
			uh.wantResult(StateRefused, ErrBadRequest, 0)
			if uh.requestPresent() || uh.applied("upgrade") != 0 {
				t.Fatalf("request present %v, calls %v", uh.requestPresent(), uh.runner.names())
			}
		})
	}
}

func TestUnitRefusesADirectoryInPlaceOfTheRequest(t *testing.T) {
	uh := newUnitHost(t, 1)
	p := filepath.Join(uh.base, "upgrade", "request")
	if err := os.MkdirAll(filepath.Join(p, "sub"), 0o700); err != nil {
		t.Fatal(err)
	}
	if uh.run() == 0 {
		t.Fatal("exit 0")
	}
	uh.wantResult(StateRefused, ErrBadRequest, 0)
	if uh.requestPresent() {
		t.Fatal("the directory was left in place")
	}
}

func TestUnitRefusesVersionsThatAreNotAllowed(t *testing.T) {
	cases := []struct {
		name  string
		setup func(uh *unitHost)
		body  string
		word  string
	}{
		{"the running version", func(*unitHost) {}, "node 3\n", ErrNotAbove},
		{"an older version", func(*unitHost) {}, "node 2\n", ErrNotAbove},
		{"below the floor", func(uh *unitHost) {
			// A rolled-back node: it runs 3, and the floor is 5, so 4 is below what was installed once.
			write(uh.t, uh.u.VersionFile, "5\n")
			write(uh.t, uh.u.runningFile(), "3\n")
		}, "node 4\n", ErrBelowFloor},
		{"a version of node.failed", func(uh *unitHost) { write(uh.t, uh.u.failedFile(), "2\n4\n") }, "node 4\n", ErrFailedBefore},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			uh := newUnitHost(t, 1)
			c.setup(uh)
			uh.request(c.body)
			if uh.run() == 0 {
				t.Fatal("exit 0 for a refused request")
			}
			v, _ := ParseRequest([]byte(c.body))
			uh.wantResult(StateRefused, c.word, v)
			if uh.requestPresent() || len(uh.runner.calls) != 0 {
				t.Fatalf("present %v, calls %v", uh.requestPresent(), uh.runner.names())
			}
		})
	}
}

// After a rollback the floor is the version that was left, and the version asked for may equal it
// (the agent was at fault, not the build): it is verified without --above, and installed.
func TestUnitTakesTheFloorVersionAgainAfterARollback(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "3\n")
	uh.request("node 4\n")
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateOK, "", 4)
	l := strings.Join(uh.runner.calls[0].args, " ")
	if !strings.Contains(l, "--installed 4") || strings.Contains(l, "--above") {
		t.Fatalf("the floor itself must be verified without --above: %s", l)
	}
}

func TestUnitTenStartsAnHour(t *testing.T) {
	uh := newUnitHost(t, 1)
	for i := 0; i < MaxStartsPerHour; i++ {
		uh.request("node 3\n") // refused as not above, but it is a start
		uh.now = uh.now.Add(time.Minute)
		uh.run()
		uh.wantResult(StateRefused, ErrNotAbove, 3)
	}
	uh.request("node 4\n")
	if uh.run() == 0 {
		t.Fatal("the 11th start in the hour ran")
	}
	uh.wantResult(StateRefused, ErrRateLimit, 4)
	if uh.applied("upgrade") != 0 {
		t.Fatal("something was installed over the limit")
	}
	// The hour passes: the starts of the first ten have aged out.
	uh.now = uh.now.Add(2 * time.Hour)
	uh.request("node 4\n")
	if uh.run() != 0 {
		t.Fatal("the unit stayed shut after the hour")
	}
	uh.wantResult(StateOK, "", 4)
}

func TestUnitWithNoRequestDoesNothing(t *testing.T) {
	uh := newUnitHost(t, 1)
	if uh.run() != 0 || len(uh.runner.calls) != 0 {
		t.Fatalf("calls %v", uh.runner.names())
	}
	if _, err := os.Stat(uh.u.ResultFile); err == nil {
		t.Fatal("a result was written for no request")
	}
}

func TestUnitNeedsRootAndTheDownloadedBundle(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.u.Geteuid = func() int { return 1000 }
	uh.request("node 4\n")
	if uh.run() == 0 || !uh.requestPresent() {
		t.Fatal("a non-root unit acted on the request")
	}
	uh = newUnitHost(t, 1)
	if err := os.RemoveAll(uh.src); err != nil {
		t.Fatal(err)
	}
	uh.request("node 4\n")
	uh.run()
	uh.wantResult(StateRefused, ErrNoBundle, 4)
}

func TestUnitReportsABundleThatDoesNotVerifyAsRefused(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, filepath.Join(uh.src, "bin/ctrlz-node"), "EVIL")
	uh.request("node 4\n")
	uh.run()
	uh.wantResult(StateRefused, ErrVerify, 4)
	if uh.applied("upgrade") != 0 {
		t.Fatal("a bundle that did not verify was installed")
	}
}

// apply.sh that fails before keep_copy has changed nothing: there is no kept copy of the new build to go
// back from, and the result is FAILED as it was.
func TestUnitReportsAnInstallThatFailedBeforeAnythingChangedAsFailed(t *testing.T) {
	uh := newUnitHost(t, 1)
	if err := os.RemoveAll(filepath.Join(uh.keep, "node", "4")); err != nil {
		t.Fatal(err)
	}
	uh.runner.onApply = func(call) error { return errors.New("apply.sh failed") }
	uh.request("node 4\n")
	uh.run()
	uh.wantResult(StateFailed, ErrApply, 4)
	if uh.applied("rollback") != 0 {
		t.Fatal("a rollback ran after an install that never changed the host")
	}
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note of the run was left behind")
	}
}

// apply.sh that fails after keep_copy may have changed binaries, units or files and restarted the units
// on the mix: both kept copies are whole, so the node goes back (p7C2N-r1-2).
func TestUnitRollsBackAnInstallThatFailedAfterTheCopyWasKept(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.runner.onApply = func(c call) error {
		if c.args[1] == "upgrade" {
			return errors.New("apply.sh died in apply_files")
		}
		return nil
	}
	uh.request("node 4\n")
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateRolledBack, ErrApply, 4)
	if uh.applied("rollback") != 1 {
		t.Fatalf("calls %v", uh.runner.names())
	}
	if uh.u.isFailed(4) {
		t.Fatal("a version was listed as failed for an install that died, which no unit judged")
	}
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note of the run was left behind")
	}
}

// ---- the judgement, in the unit

func (uh *unitHost) failAt(unit string, from int, st UnitState) {
	good := uh.states[unit]
	uh.states[unit] = func(tick int) UnitState {
		if tick >= from {
			return st
		}
		return good(tick)
	}
}

func (uh *unitHost) rolledBackTo3() {
	uh.t.Helper()
	if uh.applied("rollback") != 1 {
		uh.t.Fatalf("calls %v", uh.runner.names())
	}
	rb := uh.ur.rolled[0].args
	// The script of the build being left, given the kept copy of the one before, never the agent's directory.
	if rb[0] != filepath.Join(uh.keep, "node", "4", "packaging", "install", "apply.sh") ||
		strings.Join(rb[2:], " ") != "--stage "+filepath.Join(uh.keep, "node", "3")+" --version 3 --leaving 4" {
		uh.t.Fatalf("rollback arguments %v", rb)
	}
	if b, _ := os.ReadFile(uh.u.VersionFile); strings.TrimSpace(string(b)) != "4" {
		uh.t.Fatalf("the floor moved: %q", b)
	}
	if b, _ := os.ReadFile(uh.u.runningFile()); strings.TrimSpace(string(b)) != "3" {
		uh.t.Fatalf("running %q", b)
	}
}

func TestUnitRollsBackAndListsTheVersionWhenAUnitFailsByItself(t *testing.T) {
	uh := newUnitHost(t, 1)
	// The resolver crashes at the 5th second and systemd starts it again: running, with one restart.
	uh.failAt("ctrlz-unbound.service", 5, UnitState{Active: "active", Sub: "running", Result: "success", NRestarts: 1, MainPID: 101})
	uh.request("node 4\n")
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateRolledBack, ErrUnitFailed, 4)
	uh.rolledBackTo3()
	if !uh.u.isFailed(4) {
		t.Fatal("a version a unit failed on by itself is not in node.failed")
	}
	// The kept copies were both checked before anything changed.
	n := 0
	for _, c := range uh.runner.calls {
		if len(c.args) > 0 && c.args[0] == "kept" {
			n++
		}
	}
	if n != 2 {
		t.Fatalf("kept copies checked %d times", n)
	}
}

func TestUnitFailureOfDNSItselfAlsoCounts(t *testing.T) {
	for name, st := range map[string]UnitState{
		"failed state": {Active: "failed", Sub: "failed", Result: "exit-code"},
		"bad result":   {Active: "activating", Sub: "auto-restart", Result: "exit-code"},
		"restarted":    {Active: "active", Sub: "running", Result: "success", NRestarts: 2, MainPID: 100},
	} {
		t.Run(name, func(t *testing.T) {
			uh := newUnitHost(t, 1)
			uh.failAt("ctrlz-dns.service", 3, st)
			uh.request("node 4\n")
			uh.run()
			uh.wantResult(StateRolledBack, ErrUnitFailed, 4)
			if !uh.u.isFailed(4) {
				t.Fatal("not listed")
			}
		})
	}
}

// The agent alone starts the Unbounds (P4 7.3). A node whose agent did not start them has no DNS, so the
// build goes back, and as the build is not to blame for sure, the version is not listed.
func TestUnitRollsBackWithoutListingWhenAnUnboundWasNeverStarted(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.states["ctrlz-unbound.service"] = func(int) UnitState { return UnitState{Active: "inactive", Sub: "dead", Result: "success"} }
	uh.request("node 4\n")
	uh.run()
	uh.wantResult(StateRolledBack, ErrNotServing, 4)
	uh.rolledBackTo3()
	if uh.u.isFailed(4) {
		t.Fatal("a version that was merely not running was listed as failed")
	}
}

func TestUnitRollsBackWhenDNSStillRunsTheOldBinary(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.u.RunsNew = func(pid int) bool { return pid != 100 }
	uh.request("node 4\n")
	uh.run()
	uh.wantResult(StateRolledBack, ErrNotServing, 4)
}

// Up in one of the last ten seconds is enough, and up only before that is not: a resolver that was
// serving at second 2 and is down at the end is not a node that serves.
func TestUnitServedInTheTailOnly(t *testing.T) {
	uh := newUnitHost(t, 1)
	up := goodUnit(101)
	// Down for the first 6 seconds, up from the 7th: the last 4 of 12 show it.
	uh.states["ctrlz-unbound.service"] = func(tick int) UnitState {
		if tick < 6 {
			return UnitState{Active: "inactive", Sub: "dead", Result: "success"}
		}
		return up(tick)
	}
	uh.request("node 4\n")
	uh.run()
	uh.wantResult(StateOK, "", 4)

	uh = newUnitHost(t, 1)
	uh.states["ctrlz-unbound.service"] = func(tick int) UnitState {
		if tick < 6 {
			return up(tick)
		}
		return UnitState{Active: "inactive", Sub: "dead", Result: "success"}
	}
	uh.request("node 4\n")
	uh.run()
	uh.wantResult(StateRolledBack, ErrNotServing, 4)
}

func TestUnitFreeUnboundIsWatchedOnlyOnANodeThatHasTheFreeAddress(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.states["ctrlz-unbound-free.service"] = func(int) UnitState { return UnitState{Active: "inactive", Sub: "dead", Result: "success"} }
	uh.request("node 4\n")
	uh.run()
	uh.wantResult(StateOK, "", 4) // no free address: that unit is not the build's concern

	uh = newUnitHost(t, 1)
	uh.sv.Free = true
	uh.states["ctrlz-unbound-free.service"] = func(int) UnitState { return UnitState{Active: "inactive", Sub: "dead", Result: "success"} }
	uh.request("node 4\n")
	uh.run()
	uh.wantResult(StateRolledBack, ErrNotServing, 4)
}

// DNS runs and the agent is the sick one: serving comes first, so the build stays and FAILED is told.
func TestUnitKeepsTheBuildWhenOnlyTheAgentFails(t *testing.T) {
	for name, set := range map[string]func(uh *unitHost){
		"the agent crashed after the Unbounds started": func(uh *unitHost) {
			uh.failAt("ctrlz-agent.service", 8, UnitState{Active: "active", Sub: "running", Result: "success", NRestarts: 1, MainPID: 200})
		},
		"the agent was not restarted onto the new binary": func(uh *unitHost) {
			uh.u.RunsNew = func(pid int) bool { return pid != 200 }
		},
		"the agent is down at the end": func(uh *unitHost) {
			uh.failAt("ctrlz-agent.service", 8, UnitState{Active: "inactive", Sub: "dead", Result: "success"})
		},
	} {
		t.Run(name, func(t *testing.T) {
			uh := newUnitHost(t, 1)
			set(uh)
			uh.request("node 4\n")
			if uh.run() == 0 {
				t.Fatal("exit 0 for FAILED")
			}
			uh.wantResult(StateFailed, ErrAgent, 4)
			if uh.applied("rollback") != 0 || uh.u.isFailed(4) {
				t.Fatal("a build that serves DNS was taken back or listed")
			}
		})
	}
}

// Nothing a network decides rolls a build back: a missing SOA keeps it and says FAILED, and each of the
// two transports is asked.
func TestUnitSOAMissingKeepsTheBuild(t *testing.T) {
	for _, network := range []string{"udp", "tcp"} {
		t.Run(network, func(t *testing.T) {
			uh := newUnitHost(t, 1)
			var asked []string
			uh.soa = func(n string) error {
				asked = append(asked, n)
				if n == network {
					return errors.New("no answer")
				}
				return nil
			}
			uh.request("node 4\n")
			uh.run()
			uh.wantResult(StateFailed, ErrSOA, 4)
			if uh.applied("rollback") != 0 || uh.u.isFailed(4) {
				t.Fatal("a missing SOA rolled the build back")
			}
			if network == "tcp" && (len(asked) == 0 || asked[0] != "udp") {
				t.Fatalf("asked %v", asked)
			}
		})
	}
	uh := newUnitHost(t, 1)
	uh.request("node 4\n")
	uh.run()
	uh.wantResult(StateOK, "", 4)
}

func TestUnitSOANeedsTheZone(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.sv.Zones = nil
	uh.request("node 4\n")
	uh.run()
	uh.wantResult(StateFailed, ErrSOA, 4)
}

// ---- when the way back is closed

func TestUnitStaysOnTheNewBuildWhenTheWayBackIsClosed(t *testing.T) {
	cases := []struct {
		name  string
		setup func(uh *unitHost)
		min   uint64
		word  string
	}{
		{"the previous version is below min_version", func(*unitHost) {}, 4, ErrRollbackClosed},
		{"no kept copy of the previous version", func(uh *unitHost) {
			if err := os.RemoveAll(filepath.Join(uh.keep, "node", "3")); err != nil {
				t.Fatal(err)
			}
		}, 1, ErrNoKeptCopy},
		{"the kept copy of the previous version fails its check", func(uh *unitHost) { uh.ur.keptFail["3"] = true }, 1, ErrKeptCopy},
		{"the kept copy of the failed version fails its check", func(uh *unitHost) { uh.ur.keptFail["4"] = true }, 1, ErrKeptCopy},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			uh := newUnitHost(t, c.min)
			c.setup(uh)
			uh.failAt("ctrlz-dns.service", 2, UnitState{Active: "failed", Result: "exit-code"})
			uh.request("node 4\n")
			if uh.run() == 0 {
				t.Fatal("exit 0")
			}
			uh.wantResult(StateFailed, c.word, 4)
			if uh.applied("rollback") != 0 {
				t.Fatal("the rollback ran although it was closed")
			}
			if uh.u.isFailed(4) {
				t.Fatal("the version was listed although nothing was rolled back")
			}
		})
	}
}

func TestUnitInterruptDuringTheWatchLeavesTheBuildAndSaysSo(t *testing.T) {
	uh := newUnitHost(t, 1)
	ctx, cancel := context.WithCancel(context.Background())
	uh.u.Sleep = func(time.Duration) {
		uh.tick++
		if uh.tick == 3 {
			cancel()
		}
	}
	uh.request("node 4\n")
	uh.u.Run(ctx)
	uh.wantResult(StateFailed, ErrInterrupted, 4)
	if uh.applied("rollback") != 0 {
		t.Fatal("an interrupt rolled the build back")
	}
}

// ---- `ctrlz-node rollback`

func TestRollbackByHandTakesTheNewestKeptCopyBelowTheRunningOne(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	// An older copy as well: the previous version is the highest below the running one.
	if err := os.MkdirAll(filepath.Join(uh.keep, "node", "2"), 0o700); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	uh.u.Stdout = &out
	if err := uh.u.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	uh.rolledBackTo3()
	if !uh.u.isFailed(4) {
		t.Fatal("the version an operator rolled back from is not listed, so the agent would ask for it again")
	}
	uh.wantResult(StateRolledBack, ErrManual, 4)
	if !strings.Contains(out.String(), "ctrlz-node upgrade 4") {
		t.Fatalf("no word on how to go forward again: %q", out.String())
	}
}

func TestRollbackByHandRefusals(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.u.Geteuid = func() int { return 1 }
	if err := uh.u.Rollback(context.Background()); !errors.Is(err, ErrNotRoot) {
		t.Fatalf("got %v", err)
	}
	// Nothing below the running version is kept.
	uh = newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "3\n")
	if err := uh.u.Rollback(context.Background()); !errors.Is(err, errNoKept) {
		t.Fatalf("got %v", err)
	}
	// min_version closes it.
	uh = newUnitHost(t, 4)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	err := uh.u.Rollback(context.Background())
	if !errors.Is(err, errRollbackClosed) || uh.applied("rollback") != 0 {
		t.Fatalf("got %v, calls %v", err, uh.runner.names())
	}
}

// A second rollback must find nothing: apply.sh removes the copy of the version it leaves, and the
// previous copy of the one it went back to is below it, so after one rollback `previousKept` of the
// running version asks for what no longer exists.
func TestRollbackFindsNoCopyOnceTheLeftOneIsGone(t *testing.T) {
	uh := newUnitHost(t, 1)
	if err := os.RemoveAll(filepath.Join(uh.keep, "node", "3")); err != nil {
		t.Fatal(err)
	}
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	if _, ok := uh.u.previousKept(4); ok {
		t.Fatal("a kept copy was found where none is")
	}
}

// ---- upgrade by hand and the two version numbers

func TestUpgradeByHandTakesTheVersionOutOfNodeFailed(t *testing.T) {
	h := newHost(t, 2)
	write(t, h.env.failedFile(), "4\n9\n")
	h.runner.onApply = func(call) error { return nil }
	if err := h.env.Do(context.Background(), 4); err != nil {
		t.Fatal(err)
	}
	if l, _ := h.env.failedList(); len(l) != 1 || l[0] != 9 {
		t.Fatalf("node.failed is %v", l)
	}
	// A failed install leaves it listed.
	h = newHost(t, 2)
	write(t, h.env.failedFile(), "4\n")
	h.runner.onApply = func(call) error { return errors.New("no") }
	if err := h.env.Do(context.Background(), 4); err == nil {
		t.Fatal("install failed but Do succeeded")
	}
	if !h.env.isFailed(4) {
		t.Fatal("a failed install took the version off the list")
	}
}

func TestRunningVersionIsWhatInstalledMeans(t *testing.T) {
	h := newHost(t, 2)
	write(t, h.env.VersionFile, "5\n")
	if v, err := h.env.Installed(); err != nil || v != 5 {
		t.Fatalf("no node.running: %d %v", v, err)
	}
	write(t, h.env.runningFile(), "3\n")
	if v, err := h.env.Installed(); err != nil || v != 3 {
		t.Fatalf("node.running: %d %v", v, err)
	}
	if f, err := h.env.Floor(); err != nil || f != 5 {
		t.Fatalf("floor %d %v", f, err)
	}
	// By hand, version 4 is above the running 3 though below the floor 5: the verifier refuses it, the
	// version check does not.
	if err := h.env.Do(context.Background(), 4); err == nil || strings.Contains(err.Error(), "not above") {
		t.Fatalf("got %v", err)
	}
	write(t, h.env.runningFile(), "x\n")
	if _, err := h.env.Installed(); err == nil {
		t.Fatal("a running file that is not a number was accepted")
	}
}

func TestNodeFailedIsBoundedAndRoundTrips(t *testing.T) {
	h := newHost(t, 2)
	for i := 1; i <= maxFailed+10; i++ {
		if err := h.env.markFailed(uint64(i)); err != nil {
			t.Fatal(err)
		}
	}
	l, err := h.env.failedList()
	if err != nil || len(l) != maxFailed || l[len(l)-1] != maxFailed+10 {
		t.Fatalf("%d entries, last %v, %v", len(l), l[len(l)-1:], err)
	}
	if h.env.isFailed(1) || !h.env.isFailed(uint64(maxFailed+10)) {
		t.Fatal("the oldest entries are the ones that go")
	}
	if strconv.Itoa(len(l)) == "" {
		t.Fatal()
	}
}

func TestParseRequestAndItsFormatAgree(t *testing.T) {
	for _, v := range []uint64{1, 4, 123456, 1 << 52} {
		got, err := ParseRequest(FormatRequest(v))
		if err != nil || got != v {
			t.Fatalf("%d: %d %v", v, got, err)
		}
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }

// T345F D1: during a domain change the stored NodeConfig lists the retired zone too, sorted and
// unmarked, so the old zone is the first entry for half of all changes. The post-upgrade check needs a
// zone dns serves, not the current one: it asks every zone, and a network passes on the first that
// answers. Before the fix only zones[0] was asked, so a node whose dns already dropped the old zone
// reported FAILED soa on a healthy upgrade.
func TestCheckSOAAsksEveryZoneWithTheOldSortingFirst(t *testing.T) {
	const oldZone, newZone = "dns.example.ir", "dns.zulu.ir"
	for name, zs := range map[string][]string{"old first": {oldZone, newZone}, "new first": {newZone, oldZone}} {
		t.Run(name, func(t *testing.T) {
			// A stub that answers only the new zone passes.
			uh := newUnitHost(t, 1)
			uh.sv.Zones = zs
			asked := map[string]bool{}
			uh.soaZone = func(_, z string) error {
				asked[z] = true
				if z == newZone {
					return nil
				}
				return errors.New("no answer")
			}
			uh.request("node 4\n")
			uh.run()
			uh.wantResult(StateOK, "", 4)
			if !asked[newZone] {
				t.Fatalf("the new zone was never asked: %v", asked)
			}
		})
		t.Run(name+" none", func(t *testing.T) {
			// One that answers none gives FAILED soa and keeps the build.
			uh := newUnitHost(t, 1)
			uh.sv.Zones = zs
			asked := map[string]bool{}
			uh.soaZone = func(_, z string) error { asked[z] = true; return errors.New("no answer") }
			uh.request("node 4\n")
			uh.run()
			uh.wantResult(StateFailed, ErrSOA, 4)
			if !asked[oldZone] || !asked[newZone] || uh.applied("rollback") != 0 {
				t.Fatalf("asked %v, rollback %d", asked, uh.applied("rollback"))
			}
		})
	}
}
