package upgrade

import (
	"context"
	"errors"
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
	// apply.sh rollback removes the kept copy of the version it leaves as its very last step.
	if err := os.RemoveAll(filepath.Join(uh.keep, "node", "4")); err != nil {
		t.Fatal(err)
	}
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
		{Phase: phaseRollback, From: 4, To: 3, Word: ErrNotServing, Tries: 2},
	} {
		got, err := parseInflight(f.encode())
		if err != nil || got != f {
			t.Fatalf("%+v: %+v %v", f, got, err)
		}
	}
	for _, bad := range []string{"", "apply 3 4 0\n", "apply 3 3 0 -\n", "apply x 4 0 -\n", "other 3 4 0 -\n", "apply 3 4 2 -\n", "apply 3 4 0 A\n", "apply 3 4 0 -  extra\n", "apply 3 4 0 - 0\n", "apply 3 4 0 - -1\n", "apply 3 4 0 - 1 2\n"} {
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

// ---- round 2 of the review of P7 C2 (node half)

func (uh *unitHost) failRollbackScript() { uh.ur.rollbackErr = os.ErrInvalid }

// apply.sh rollback that dies part way may have changed the host: the note stays, every start tries the way
// back again, and after maxResumes retries the unit gives the run up and removes the note, so that the path
// unit (which starts the unit for as long as a note is there) does not loop (P7C2N-r2-2).
func TestUnitRetriesARollbackThatFailedPartWayAndThenGivesUp(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	uh.failRollbackScript()
	if err := uh.u.setInflight(inflight{Phase: phaseRollback, From: 4, To: 3, Word: ErrNotServing}); err != nil {
		t.Fatal(err)
	}
	for i := 1; i < maxResumes; i++ {
		if uh.run() == 0 {
			t.Fatalf("start %d: a rollback that failed ended well", i)
		}
		uh.wantResult(StateFailed, ErrRollbackFailed, 4)
		f, ok := uh.u.readInflight()
		if !ok || f.Tries != i {
			t.Fatalf("start %d: the note is %+v %v, it must stay with the count of starts", i, f, ok)
		}
	}
	// The start that is the maxResumes-th resume is the last: it fails too and the note goes.
	if uh.run() == 0 {
		t.Fatal("the last retry ended well")
	}
	uh.wantResult(StateFailed, ErrRollbackFailed, 4)
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note was kept for ever: the path unit would start the unit in a loop")
	}
	if got := uh.applied("rollback"); got != maxResumes {
		t.Fatalf("%d rollbacks, want %d", got, maxResumes)
	}
}

// The count of resumes goes on when a cut install turns into a rollback.
func TestUnitKeepsTheCountAcrossThePhases(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.failRollbackScript()
	if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4, Tries: maxResumes}); err != nil {
		t.Fatal(err)
	}
	// node.running still says 3: the install was cut after keep_copy, so the way back is taken, and fails.
	if uh.run() == 0 {
		t.Fatal("a rollback that failed ended well")
	}
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the count began again at the change of phase and the note stayed")
	}
	uh.wantResult(StateFailed, ErrRollbackFailed, 4)
}

// A note that was resumed many times without settling is given up, whatever it was doing.
func TestUnitGivesUpANoteThatNeverSettles(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	// With no kept copy of the build that ran before there is no way back to take (with one, the build
	// goes back, see TestUnitGivingUpANoteRollsAnUnjudgedBuildBack).
	if err := os.RemoveAll(filepath.Join(uh.keep, "node", "3")); err != nil {
		t.Fatal(err)
	}
	if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4, Tries: 2 * maxResumes}); err != nil {
		t.Fatal(err)
	}
	uh.run()
	uh.wantResult(StateFailed, ErrInterrupted, 4)
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note stayed")
	}
	if uh.applied("rollback") != 0 {
		t.Fatal("something ran for a note that was given up")
	}
}

// A refusal that changed nothing (no kept copy) still ends the run, with its own word.
func TestUnitDoesNotRetryARollbackThatChangedNothing(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	if err := os.RemoveAll(filepath.Join(uh.keep, "node", "3")); err != nil {
		t.Fatal(err)
	}
	if err := uh.u.setInflight(inflight{Phase: phaseRollback, From: 4, To: 3, Word: ErrNotServing}); err != nil {
		t.Fatal(err)
	}
	uh.run()
	uh.wantResult(StateFailed, ErrNoKeptCopy, 4)
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note stayed for a refusal that trying again cannot change")
	}
}

// A write of the note that fails refuses with a word that says nothing about the version, and the agent
// asks again (P7C2N-r2-3).
func TestUnitRefusesWithoutANoteInAWordThatIsNotAVerdict(t *testing.T) {
	uh := newUnitHost(t, 1)
	// The note's path is a directory: the rename over it fails.
	if err := os.MkdirAll(uh.u.InflightFile, 0o700); err != nil {
		t.Fatal(err)
	}
	uh.request("node 4\n")
	if uh.run() == 0 {
		t.Fatal("a run with no note ended well")
	}
	uh.wantResult(StateRefused, ErrNoNote, 4)
	if uh.applied("upgrade") != 0 {
		t.Fatal("the host was changed with no note to finish the run from")
	}
}

// A cut between the last result and the removal of the note must not judge the build again (P7C2N-r2-6).
func TestUnitResumeDoesNotWatchABuildThatWasAlreadyReported(t *testing.T) {
	for _, c := range []struct {
		name  string
		res   Result
		code  int
		judge bool
	}{
		{"ok", Result{Target: 4, State: StateOK, At: 1}, 0, false},
		{"soa", Result{Target: 4, State: StateFailed, Error: ErrSOA, At: 1}, 1, false},
		{"agent", Result{Target: 4, State: StateFailed, Error: ErrAgent, At: 1}, 1, false},
		// A watch that was cut is not an end.
		{"interrupted", Result{Target: 4, State: StateFailed, Error: ErrInterrupted, At: 1}, 0, true},
		{"another target", Result{Target: 5, State: StateOK, At: 1}, 0, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			uh := newUnitHost(t, 1)
			write(t, uh.u.VersionFile, "4\n")
			write(t, uh.u.runningFile(), "4\n")
			uh.u.writeResult(c.res)
			if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4}); err != nil {
				t.Fatal(err)
			}
			// A build that would fail a new watch: if it is judged again the result changes.
			uh.failAt("ctrlz-dns.service", 0, UnitState{Active: "failed", Result: "exit-code"})
			if got := uh.run(); got != c.code {
				t.Fatalf("exit %d, want %d", got, c.code)
			}
			if _, ok := uh.u.readInflight(); ok {
				t.Fatal("the note stayed")
			}
			if c.judge {
				if uh.result() == c.res {
					t.Fatal("the build was not judged")
				}
				return
			}
			if uh.result() != c.res || uh.applied("rollback") != 0 {
				t.Fatalf("a build that was reported was judged again: %+v", uh.result())
			}
		})
	}
}

// ---- round 3 of the review of P7 C2 (node half)

// After a bad apply.sh upgrade node.running never left the version the rollback restores, so a rollback
// that fails or is cut is not over because running already names the target: the next start runs apply.sh
// rollback again, and only a kept copy that is gone shows it finished (P7C2N-r3-1, r3-3).
func TestUnitRedoesARollbackAfterABadApplyThatFailedPartWay(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.runner.onApply = func(c call) error {
		if c.args[1] == "upgrade" {
			return errors.New("apply.sh died in apply_services")
		}
		return nil
	}
	uh.failRollbackScript()
	uh.request("node 4\n")
	if uh.run() == 0 {
		t.Fatal("a rollback that failed ended well")
	}
	uh.wantResult(StateFailed, ErrRollbackFailed, 4)
	if _, ok := uh.u.readInflight(); !ok {
		t.Fatal("the note went with a rollback that did not finish")
	}
	// The path unit starts the unit again; apply.sh rollback works this time.
	uh.ur.rollbackErr = nil
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateRolledBack, ErrApply, 4)
	if got := uh.applied("rollback"); got != 2 {
		t.Fatalf("%d rollbacks, want the one that failed and the one that was redone", got)
	}
	if _, err := os.Lstat(filepath.Join(uh.keep, "node", "4")); err == nil {
		t.Fatal("the kept copy of the version that was left stayed")
	}
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note stayed")
	}
}

// The same cut at the other end: a note that says rollback, node.running at the target, the left copy still
// there. Nothing proves apply.sh rollback finished.
func TestUnitRedoesARollbackWhoseLeftCopyIsStillThere(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "3\n")
	if err := uh.u.setInflight(inflight{Phase: phaseRollback, From: 4, To: 3, Word: ErrApply}); err != nil {
		t.Fatal(err)
	}
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateRolledBack, ErrApply, 4)
	if uh.applied("rollback") != 1 {
		t.Fatal("a rollback with nothing to show it finished was taken for finished")
	}
}

// A build that was installed and never judged is not kept because the note was resumed too often: it goes
// back (P7C2N-r3-4).
func TestUnitGivingUpANoteRollsAnUnjudgedBuildBack(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4, Tries: 2 * maxResumes}); err != nil {
		t.Fatal(err)
	}
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateRolledBack, ErrInterrupted, 4)
	uh.rolledBackTo3()
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note stayed")
	}
}

// ...and when that rollback fails too, the run ends at once: no further loop.
func TestUnitGivingUpANoteEndsEvenWhenTheRollbackFails(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	uh.failRollbackScript()
	if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4, Tries: 2 * maxResumes}); err != nil {
		t.Fatal(err)
	}
	if uh.run() == 0 {
		t.Fatal("a rollback that failed ended well")
	}
	uh.wantResult(StateFailed, ErrRollbackFailed, 4)
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note stayed: the path unit would start the unit in a loop")
	}
}

// ---- round 1 of the review of P7C2N4

// A note whose rename happened and whose directory sync failed is a valid note: the refusal must take it
// away, or the path unit starts the unit again for a run that never began (P7C2N4-r1-2).
func TestUnitRefusalRemovesANoteThatWasLeftByAFailedWrite(t *testing.T) {
	uh := newUnitHost(t, 1)
	uh.u.writeNote = func(path string, b []byte) error {
		if err := os.WriteFile(path, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return errors.New("sync of the directory failed")
	}
	uh.request("node 4\n")
	if uh.run() == 0 {
		t.Fatal("a run with no note ended well")
	}
	uh.wantResult(StateRefused, ErrNoNote, 4)
	if _, ok := uh.u.readInflight(); ok {
		t.Fatal("the note that the failed write left stayed")
	}
	if uh.applied("upgrade") != 0 {
		t.Fatal("the host was changed with no note to finish the run from")
	}
}

// A count that cannot be written must not turn a result that was already reported into a failure
// (P7C2N4-r1-1, r1-5).
func TestUnitResumeKeepsAReportedResultWhenTheCountCannotBeWritten(t *testing.T) {
	for _, c := range []struct {
		name string
		res  Result
		code int
	}{
		{"ok", Result{Target: 4, State: StateOK, At: 1}, 0},
		{"soa", Result{Target: 4, State: StateFailed, Error: ErrSOA, At: 1}, 1},
		{"agent", Result{Target: 4, State: StateFailed, Error: ErrAgent, At: 1}, 1},
	} {
		t.Run(c.name, func(t *testing.T) {
			uh := newUnitHost(t, 1)
			write(t, uh.u.VersionFile, "4\n")
			write(t, uh.u.runningFile(), "4\n")
			uh.u.writeResult(c.res)
			if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4}); err != nil {
				t.Fatal(err)
			}
			uh.u.writeNote = func(string, []byte) error { return errors.New("read-only") }
			if got := uh.run(); got != c.code {
				t.Fatalf("exit %d, want %d", got, c.code)
			}
			if uh.result() != c.res {
				t.Fatalf("the reported result was replaced: %+v", uh.result())
			}
			if _, ok := uh.u.readInflight(); ok {
				t.Fatal("the note stayed")
			}
		})
	}
}

// The rollback that giving up starts keeps one resume for a cut inside it, and a failure of it still
// ends the run (P7C2N4-r1-4).
func TestUnitGivingUpANoteLeavesItsRollbackOneResume(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	var during inflight
	uh.ur.onRollback = func() { during, _ = uh.u.readInflight() }
	if err := uh.u.setInflight(inflight{Phase: phaseApply, From: 3, To: 4, Tries: 2 * maxResumes}); err != nil {
		t.Fatal(err)
	}
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if during.Phase != phaseRollback || during.Tries >= 2*maxResumes {
		t.Fatalf("the note of the rollback was %+v: a cut inside it would be given up at once", during)
	}
}

// ...so a rollback that was cut is run again once, and not given up.
func TestUnitResumeRunsACutRollbackThatGivingUpStarted(t *testing.T) {
	uh := newUnitHost(t, 1)
	write(t, uh.u.VersionFile, "4\n")
	write(t, uh.u.runningFile(), "4\n")
	if err := uh.u.setInflight(inflight{Phase: phaseRollback, From: 4, To: 3, Word: ErrInterrupted, Tries: 2*maxResumes - 1}); err != nil {
		t.Fatal(err)
	}
	if code := uh.run(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	uh.wantResult(StateRolledBack, ErrInterrupted, 4)
	if uh.applied("rollback") != 1 {
		t.Fatal("the cut rollback was not run again")
	}
}
