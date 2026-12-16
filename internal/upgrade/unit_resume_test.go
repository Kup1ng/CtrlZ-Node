package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A request that does not parse is a start like any other: with systemd's own start limit off, the count is
// the only brake on an agent that writes one in a loop (P7C2N-r1-1).
func TestUnitMalformedRequestsCountAgainstTheHourlyLimit(t *testing.T) {
	uh := newUnitHost(t, 1)
	for i := 0; i < MaxStartsPerHour; i++ {
		uh.request("node 0x\n")
		uh.run()
		uh.wantResult(StateRefused, ErrBadRequest, 0)
	}
	// The eleventh start is a good request, and is over the limit.
	uh.request("node 4\n")
	if uh.run() == 0 {
		t.Fatal("the eleventh start in the hour ran")
	}
	uh.wantResult(StateRefused, ErrRateLimit, 4)
	if uh.applied("upgrade") != 0 {
		t.Fatal("something was installed over the limit")
	}
}

// A request with no target must not wipe what the agent reads to stay away from a version that failed.
func TestUnitMalformedRequestKeepsTheRecordOfARealTarget(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.u.writeResult(Result{Target: 4, State: StateRolledBack, Error: ErrNotServing, At: uh.now.Unix()})
	uh.request("garbage")
	uh.run()
	uh.wantResult(StateRolledBack, ErrNotServing, 4)
	// A request that names a target does replace it, and so does a malformed one over a refusal.
	uh.request("node 3\n")
	uh.run()
	uh.wantResult(StateRefused, ErrNotAbove, 3)
	uh.request("garbage")
	uh.run()
	uh.wantResult(StateRefused, ErrBadRequest, 0)
}

// A run that was cut during the watch is judged by the next start of the unit, with no request needed
// (P7C2N-r1-5): a build that was never judged would otherwise stay.
func TestUnitResumesAWatchThatWasCut(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4}); err != nil {
		t.Fatal(err)
	}
	uh.failAt("ctrlz-dns.service", 2, UnitState{Active: "failed", Result: "exit-code"})
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateRolledBack, ErrUnitFailed, 4)
	uh.rolledBackTo3()
	if !uh.u.isFailed(4) {
		t.Fatal("the version a unit failed on is not listed")
	}
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note was left behind")
	}
	// A second start finds nothing to do.
	n := len(uh.runner.calls)
	if uh.run() != 0 || len(uh.runner.calls) != n {
		t.Fatal("a start with no note and no request did something")
	}
}

func TestUnitResumedWatchOfAGoodBuildEndsOK(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4}); err != nil {
		t.Fatal(err)
	}
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateOK, "", 4)
	if uh.applied("rollback") != 0 {
		t.Fatal("a good build was rolled back")
	}
}

// apply.sh cut after keep_copy and before node.running: the host may be a mix, and both copies are whole.
func TestUnitResumesAnInstallThatWasCutInTheMiddle(t *testing.T) {
	uh := newUnitHost(t, 1)
	if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4}); err != nil {
		t.Fatal(err)
	}
	// node.running still says 3.
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateRolledBack, ErrApply, 4)
	if uh.applied("rollback") != 1 {
		t.Fatalf("calls %v", uh.runner.names())
	}
}

// Cut before keep_copy: nothing was changed, nothing is undone, and the note goes.
func TestUnitResumeOfAnInstallThatNeverChangedTheHost(t *testing.T) {
	uh := newUnitHost(t, 1)
	if err := os.RemoveAll(filepath.Join(uh.keep, "node", "4")); err != nil {
		t.Fatal(err)
	}
	if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4}); err != nil {
		t.Fatal(err)
	}
	uh.run()
	uh.wantResult(StateFailed, ErrInterrupted, 4)
	if uh.applied("rollback") != 0 {
		t.Fatal("a rollback ran for a host that was not changed")
	}
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note was left behind")
	}
}

// A rollback that was cut is run again from the kept copies; one that got to its last step only needs its
// result.
func TestUnitResumesARollbackThatWasCut(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	if err := uh.u.setInflight(inflight{Phase: phaseRollback, From: 4, To: 3, BySelf: true, Word: ErrUnitFailed}); err != nil {
		t.Fatal(err)
	}
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateRolledBack, ErrUnitFailed, 4)
	uh.rolledBackTo3()
	if !uh.u.isFailed(4) {
		t.Fatal("the version of a unit that failed by itself is not listed")
	}
}

func TestUnitResumeOfARollbackThatFinished(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "3\n")
	if err := uh.u.setInflight(inflight{Phase: phaseRollback, From: 4, To: 3, Word: ErrNotServing}); err != nil {
		t.Fatal(err)
	}
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateRolledBack, ErrNotServing, 4)
	if uh.applied("rollback") != 0 {
		t.Fatal("a finished rollback was run again")
	}
}

// An interrupt in the watch leaves the note, and the next start finishes the judgement; an interrupted
// resume stops and leaves it too, without touching the request.
func TestUnitInterruptedWatchIsResumedByTheNextStart(t *testing.T) {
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
	if _, ok := uh.u.readInflight(); !ok {
		t.Fatal("the note of an interrupted run is gone: nothing would judge the build")
	}
	// Interrupted again while resuming: still there, and a request that arrived meanwhile stays.
	uh.request("node 5\n")
	ctx2, cancel2 := context.WithCancel(context.Background())
	uh.u.Sleep = func(time.Duration) { cancel2() }
	if uh.u.Run(ctx2) == 0 {
		t.Fatal("an interrupted resume ended well")
	}
	if _, ok := uh.u.readInflight(); !ok || !uh.requestPresent() {
		t.Fatal("an interrupted resume lost the note or took the request")
	}
	// A start that is not interrupted judges the build.
	uh.u.Sleep = func(time.Duration) { uh.tick++ }
	uh.u.Run(context.Background())
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note stayed after the judgement")
	}
	uh.wantResult(StateRefused, ErrNoBundle, 5)
}

func TestInflightNoteRoundTripsAndIsStrict(t *testing.T) {
	for _, f := range []inflight{
		{Phase: phaseApply, From: 3, To: 4},
		{Phase: phaseRollback, From: 4, To: 3, BySelf: true, Word: ErrUnitFailed},
	} {
		got, err := parseInflight(f.encode())
		if err != nil || got != f {
			t.Fatalf("%+v: %+v %v", f, got, err)
		}
	}
	for _, bad := range []string{"", "apply 3 4 0\n", "apply 3 3 0 -\n", "apply x 4 0 -\n", "other 3 4 0 -\n", "apply 3 4 2 -\n", "apply 3 4 0 A\n", "apply 3 4 0 -  extra\n"} {
		if _, err := parseInflight([]byte(bad)); err == nil {
			t.Errorf("%q parsed", bad)
		}
	}
}

// `ctrlz-node upgrade N` by hand records that N is running and ends a cut run's note.
func TestUpgradeByHandWritesTheResultAndClearsTheNote(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.u.writeResult(Result{Target: 4, State: StateRolledBack, Error: ErrNotServing, At: 1})
	if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4}); err != nil {
		t.Fatal(err)
	}
	if err := uh.u.Env.Do(context.Background(), 4); err != nil {
		t.Fatal(err)
	}
	r := uh.result()
	if r.Target != 4 || r.State != StateOK || r.Error != "" {
		t.Fatalf("result %+v: the agent would go on reporting the old end of this version", r)
	}
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note stayed after an install by hand")
	}
	// A failed install writes none.
	uh = newUnitHost(t, 1)
	uh.u.writeResult(Result{Target: 4, State: StateRolledBack, Error: ErrNotServing, At: 1})
	uh.runner.onApply = func(call) error { return os.ErrInvalid }
	if uh.u.Env.Do(context.Background(), 4) == nil {
		t.Fatal("install failed but Do succeeded")
	}
	if r := uh.result(); r.State != StateRolledBack {
		t.Fatalf("a failed install by hand changed the result: %+v", r)
	}
}

func TestRollbackByHandEndsTheNote(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4}); err != nil {
		t.Fatal(err)
	}
	if err := uh.u.Rollback(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note stayed after a rollback by hand")
	}
}
