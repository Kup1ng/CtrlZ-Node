package xray

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// What a pass decides before it looks at the process, a slot file that cannot be written, and the
// debts and holds around them. Each test names the mutation it catches.

// blockSlotFile puts a directory where the slot's file goes, so that a write fails as on a full
// disk, and returns what takes it away again.
func (r *rig) blockSlotFile(slot string) func() {
	r.t.Helper()
	path := r.layout.SlotJSON(slot)
	_ = os.Remove(path)
	if err := os.MkdirAll(path, 0o700); err != nil {
		r.t.Fatal(err)
	}
	return func() {
		r.t.Helper()
		if err := os.Remove(path); err != nil {
			r.t.Fatal(err)
		}
	}
}

// stopSpy sees the agent's own stops of a slot, and can refuse them. It is for a manager in hand,
// which is one goroutine.
type stopSpy struct {
	*fakeUnits
	onStop      func()
	refuse      bool
	refuseStart bool
	// blind: systemd answers no read of the unit. late: the stop job is carried out and the
	// caller is told it failed, as when it is given up on.
	blind, late bool
	asked       int
}

func (u *stopSpy) Status(ctx context.Context, slot string) (UnitStatus, error) {
	if u.blind {
		return UnitStatus{}, errors.New("systemd did not answer")
	}
	return u.fakeUnits.Status(ctx, slot)
}

func (u *stopSpy) Start(ctx context.Context, slot string) error {
	if u.refuseStart {
		return errors.New("start job refused")
	}
	return u.fakeUnits.Start(ctx, slot)
}

func (u *stopSpy) Stop(ctx context.Context, slot string) error {
	u.asked++
	if u.onStop != nil {
		u.onStop()
	}
	if u.refuse {
		return errors.New("stop job refused")
	}
	if u.late {
		_ = u.fakeUnits.Stop(ctx, slot)
		return errors.New("stop job timed out")
	}
	return u.fakeUnits.Stop(ctx, slot)
}

func (r *rig) spied() *stopSpy {
	u := &stopSpy{fakeUnits: r.units}
	r.opts.Units = u
	r.m = r.newManager()
	return u
}

// Mutation: the pass decides about a config, looks at the process, and adds it on what held before
// the look. An end that only this look counts starts the crash search, or puts the last good set
// back, and the change then goes in with no running exit to answer against.
func TestAnEndSeenJustBeforeTheAddStopsIt(t *testing.T) {
	const next = "198.51.100.9"
	for name, c := range map[string]struct{ held, owed bool }{
		"a held edit and the search":                {held: true},
		"a new edit and the search":                 {},
		"a held edit and a good fragment left owed": {held: true, owed: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour })
			m, ctx := r.inHand()
			r.failExit(next)
			running := runOf(1, 1, FirstPort, vless("198.51.100.7"))
			good := running
			if c.owed {
				// The third end has something to put back, and the ctl misses its test once.
				good = runOf(1, 1, FirstPort, vless("198.51.100.6"))
				var missed atomic.Bool
				r.ctl.onCall = func(call sock.CtlRun) error {
					if call.Op == sock.OpTest && bytes.Contains(call.Stdin, named("198.51.100.6")) && missed.CompareAndSwap(false, true) {
						return errors.New("ctl.sock did not answer")
					}
					return nil
				}
			}
			m.writeGood(good)
			e := wantedRecOf(1, vless(next))
			m.want(e)
			m.st.Running = []runRec{running}
			m.st.Gens[e.hex] = 1
			if c.held {
				m.holds[e.hex] = &holdRec{hash: e.hash, text: notAnsweringText, tries: 1, until: time.Now().Add(-time.Second), over: true}
			}
			m.ends = 2
			r.units.crash("a", "signal", 9) // the third end, which only the pass itself sees

			m.reconcile(ctx)
			if n := r.addsOf(next); n != 0 || m.running(e.hex) != nil {
				t.Fatalf("added %d times with no exit to answer against, running %+v", n, m.running(e.hex))
			}
			if m.st.Restore[e.hex] != good.Hash {
				t.Fatalf("owed %v, want the good fragment", m.st.Restore)
			}

			if !c.owed {
				m.onEnd(ctx) // all out and the process ends once more: none is the cause
			}
			m.reconcile(ctx)
			if run := m.running(e.hex); run == nil || run.Hash != good.Hash {
				t.Fatalf("the exit that worked is not back: %+v", run)
			}
			if n := r.addsOf(next); n != 1 || m.held(e) == nil {
				t.Errorf("the edit was not judged against it: added %d times, held %v", n, m.held(e) != nil)
			}
		})
	}
}

// Mutations: the set is changed although the file cannot be written, or a change that could not be
// made leaves its marks, its debts or its search behind.
func TestNothingIsDroppedWhileTheFileCannotBeWritten(t *testing.T) {
	for name, drop := range map[string]func(*Manager, context.Context){
		"the search's step": func(m *Manager, ctx context.Context) { m.replaceSet(ctx, func() bool { return m.searchStep(ctx) }) },
		"the third end": func(m *Manager, ctx context.Context) {
			m.ends = 2
			m.onEnd(ctx)
		},
		"a failed start": func(m *Manager, ctx context.Context) {
			m.onStartFail(ctx)
			m.onStartFail(ctx)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, noForcedRestart)
			m, ctx := r.inHand()
			one := runOf(1, 1, FirstPort, vless("198.51.100.7"))
			two := runOf(2, 1, FirstPort+1, vless("198.51.100.8"))
			m.writeGood(two) // the other one has its good file and stays in
			a, b := wantedRecOf(1, vless("198.51.100.7")), wantedRecOf(2, vless("198.51.100.8"))
			m.want(a, b)
			m.st.Running = []runRec{one, two}
			m.st.Gens[a.hex], m.st.Gens[b.hex] = 1, 1
			r.blockSlotFile("a")
			stops := r.units.get("a").stops

			drop(m, ctx)
			if m.running(a.hex) == nil || m.running(b.hex) == nil {
				t.Fatalf("running %+v", m.st.Running)
			}
			if n := r.units.get("a").stops; n != stops {
				t.Fatalf("stopped %d times", n-stops)
			}
			if r.called(sock.OpRmIn, "a", a.hex) || len(m.st.Leaving) != 0 {
				t.Errorf("taken out: %+v", m.st.Leaving)
			}
			if len(m.st.Crashed) != 0 || len(m.st.Restore) != 0 || len(m.status) != 0 || m.searching() {
				t.Errorf("left behind: marks %v, owed %v, states %v, search %v", m.st.Crashed, m.st.Restore, m.status, m.searchOut)
			}
		})
	}
}

// Mutation: a put back keeps the records of the older generations, which ended with the process.
func TestAPutBackEndsTheOlderGenerationsToo(t *testing.T) {
	r := newRig(t, noForcedRestart)
	m, ctx := r.inHand()
	good := runOf(1, 1, FirstPort, vless("198.51.100.6"))
	m.writeGood(good)
	m.want(wantedRecOf(1, vless("198.51.100.7")))
	m.st.Running = []runRec{runOf(1, 2, FirstPort+1, vless("198.51.100.7"))}
	m.st.Retired = []retiredRec{{Rec: good, Until: time.Now().Add(time.Hour).UnixNano()}}
	stops := r.units.get("a").stops
	m.ends = 2
	m.onEnd(ctx)
	if run := m.running(hexID(1)); run == nil || run.Hash != good.Hash || len(m.st.Retired) != 0 {
		t.Fatalf("running %+v, retired %+v", m.st.Running, m.st.Retired)
	}
	if r.units.get("a").stops != stops+1 || !strings.Contains(r.slotJSON("a"), "198.51.100.6") || strings.Contains(r.slotJSON("a"), "198.51.100.7") {
		t.Errorf("not started again from the good set: %d stops", r.units.get("a").stops-stops)
	}
}

// Mutation: a good fragment goes back into the running set although its file cannot be written.
// Nothing brings it into the process, which shows it for a dark exit, and the debt that would have
// done so is gone.
func TestARestoreWaitsForASlotFileThatCanBeWritten(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	good := runOf(1, 1, FirstPort, vless("198.51.100.7"))
	m.writeGood(good)
	failed := wantedRecOf(1, vless("198.51.100.9"))
	m.want(failed)
	m.owe(failed.hex, good.Hash, failed.hash, "")
	writable := r.blockSlotFile("a")
	stops := r.units.get("a").stops

	m.reconcile(ctx)
	if m.running(failed.hex) != nil || m.st.Restore[failed.hex] != good.Hash || r.units.get("a").stops != stops {
		t.Fatalf("running %+v, owed %v, %d stops", m.running(failed.hex), m.st.Restore, r.units.get("a").stops-stops)
	}
	if m.retryAt.IsZero() {
		t.Error("nothing asks again")
	}

	writable()
	m.rewriteStale()
	m.reconcile(ctx)
	if run := m.running(failed.hex); run == nil || run.Hash != good.Hash || len(m.st.Restore) != 0 {
		t.Fatalf("running %+v, owed %v", run, m.st.Restore)
	}
	if r.units.get("a").stops != stops+1 || !strings.Contains(r.slotJSON("a"), "198.51.100.7") {
		t.Errorf("not brought into the process: %d stops", r.units.get("a").stops-stops)
	}
}

// Mutation: a start of a unit that is up, which does nothing, records the base as rendered, and
// the process keeps the older one for good.
func TestAStartFromAWrittenFileRecordsItsBase(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	look := func() {
		m.slotUp, m.st.BaseSig = false, "older"
		m.ensureActive(ctx)
	}
	look() // the unit is up, only not taken for up
	if m.st.BaseSig != "older" {
		t.Errorf("a start that did nothing recorded base %q", m.st.BaseSig)
	}
	for name, down := range map[string]func(){
		"down": func() { _ = r.units.Stop(ctx, "a") },
		// Between two lives the next process has yet to read the file.
		"between two lives": func() { r.units.crashWindow("a", "signal", 9) },
	} {
		down()
		look()
		if m.st.BaseSig == "older" {
			t.Errorf("%s: the base of the new process is not recorded", name)
		}
	}
}

// Mutation: an edit counts as running before a file names it. systemd starts the slot from the
// older file, so the edit that state.json calls applied is not in the process.
func TestAnEditWaitsForASlotFileThatCanBeWritten(t *testing.T) {
	r := newRig(t, noForcedRestart)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	stops, old := r.units.get("a").stops, r.hashOf(1)
	writable := r.blockSlotFile("a")
	r.config(xc(1, 7, 1, vless("198.51.100.8")))
	r.reaches(1, kLastGood)
	if _, text := r.stateOf(1); text != diskText {
		t.Errorf("shown %q", text)
	}
	if r.hashOf(1) != old {
		t.Fatal("the edit counts as running")
	}
	r.units.crash("a", "signal", 9) // systemd starts it from the file, which holds what runs
	writable()
	r.within("the edit is in", func() bool { return r.hashOf(1) != old })
	r.reaches(1, kApplied)
	if r.units.get("a").stops != stops || !strings.Contains(r.slotJSON("a"), "198.51.100.8") {
		t.Errorf("%d stops of the agent's own", r.units.get("a").stops-stops)
	}
}

// Mutation: a config that the search holds shows no state once it was disabled and enabled again.
func TestASearchedConfigThatIsEnabledAgainShowsAState(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	c := wantedRecOf(1, vless("198.51.100.7"))
	m.searchOut = []searchRec{{id: c.hex, hash: c.hash}}
	m.setStatus(c.hex, kRefused, "crash_suspect", c.hash)
	m.reconcile(ctx) // disabled
	m.want(c)
	m.reconcile(ctx)
	if s := m.status[c.hex]; s == nil || s.kind != kRefused || s.err != "crash_suspect" || s.hash != c.hash {
		t.Errorf("shown %+v", s)
	}
	if m.running(c.hex) != nil {
		t.Error("it went in during the search")
	}
}

// Mutation: a rebuild counts a held change that it keeps out as tried, and puts its next try off by
// a whole back-off.
func TestARebuildThatKeepsAHeldChangeOutLeavesItsTime(t *testing.T) {
	for name, keep := range map[string]func(*Manager, *cfgRec){
		"its good fragment is owed": func(m *Manager, c *cfgRec) { m.owe(c.hex, "good", "other", "") },
		"the search holds it":       func(m *Manager, c *cfgRec) { m.searchOut = []searchRec{{id: c.hex}} },
	} {
		t.Run(name, func(t *testing.T) {
			m, ctx := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour }).inHand()
			c := wantedRecOf(1, vless("198.51.100.9"))
			m.want(c)
			due := time.Now().Add(-time.Second)
			m.holds[c.hex] = &holdRec{hash: c.hash, text: notAnsweringText, tries: 1, until: due}
			keep(m, c)
			m.queueRebuild(rbBase, "")
			m.runRebuild(ctx)
			if m.rb != nil || m.st.Slot != "b" {
				t.Fatalf("the rebuild did not switch: %+v in slot %s", m.rb, m.st.Slot)
			}
			if h := m.held(c); h == nil || !h.until.Equal(due) {
				t.Errorf("held %+v, want its time unmoved", h)
			}
		})
	}
}

// Mutation: the cause that a quiet hour names keeps its debt, and the pass puts the fragment that
// was just marked back under an edit made meanwhile.
func TestTheCauseOfASearchIsNotPutBack(t *testing.T) {
	m, ctx := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour }).inHand()
	cause := runOf(1, 1, FirstPort, vless("198.51.100.7"))
	m.writeGood(cause)
	m.st.Running = []runRec{cause}
	e := wantedRecOf(1, vless("198.51.100.9"))
	m.want(e)
	m.holds[e.hex] = &holdRec{hash: e.hash, text: notAnsweringText, tries: 1, until: time.Now().Add(time.Hour), over: true}
	m.ends = 2
	m.onEnd(ctx) // the search takes it out
	m.quiet(ctx) // and the quiet hour names it the cause
	m.reconcile(ctx)
	if run := m.running(e.hex); run != nil && run.Hash == cause.Hash {
		t.Error("the suspected fragment was put back")
	}
	if len(m.st.Restore) != 0 {
		t.Errorf("owed %v", m.st.Restore)
	}
}

// Mutation: discard leaves its record with no process. While the slot file is stale the record
// stays, an end of the process before the first look is not seen, and the calls are not made again.
func TestADiscardedAddIsTiedToItsProcess(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	m.st.Stale = true
	m.discard(ctx, "a", m.version, runOf(1, 1, FirstPort, vless("198.51.100.7")))
	if len(m.st.Leaving) != 1 || !m.st.Leaving[0].Cut {
		t.Fatalf("records %+v", m.st.Leaving)
	}
	r.units.crash("a", "signal", 9)
	m.sweepLeaving(ctx)
	if len(m.st.Leaving) != 1 || m.st.Leaving[0].Cut {
		t.Errorf("the new process is not asked: %+v", m.st.Leaving)
	}
}

// Mutation: the good file of a removed exit, which holds its credential, is deleted only when the
// pass reaches it, and the pass stops at the first test that gets no verdict.
func TestARemovedExitsGoodFileDoesNotWaitForAnothersTest(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	one, two := runOf(1, 1, FirstPort, vless("198.51.100.7")), runOf(2, 1, FirstPort+1, vless("198.51.100.8"))
	m.writeGood(one)
	m.writeGood(two)
	m.want(wantedRecOf(1, vless("198.51.100.9")))
	m.owe(one.ID, one.Hash, "other", "")
	m.owe(two.ID, two.Hash, "other", "")
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpTest {
			return errors.New("ctl.sock did not answer")
		}
		return nil
	}
	m.retestRestored(ctx)
	if _, ok := r.good(two.ID); ok || m.st.Restore[two.ID] != "" {
		t.Errorf("the removed exit's good file is kept, owed %v", m.st.Restore)
	}
	if m.st.Restore[one.ID] != one.Hash {
		t.Errorf("owed %v, want the one that got no verdict", m.st.Restore)
	}
}
