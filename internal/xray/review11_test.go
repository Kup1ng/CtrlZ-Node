package xray

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// A slot whose process does not hold the running set: its file cannot be written, or a restart of
// it cannot be made. Each test names the mutation it catches.

// Mutations: a config goes in while its good fragment cannot be written, or another config goes in
// although no file can name it; an edit over an owed config needs no answer and takes the good
// one's place for good; the debts behind the first one are not held.
func TestAGoodFragmentThatCannotBeWrittenKeepsItsConfigOut(t *testing.T) {
	const silent, other = "198.51.100.9", "198.51.100.10"
	r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour })
	m, ctx := r.inHand()
	r.failExit(silent)
	first := wantedRecOf(1, vless("198.51.100.8")) // owes nothing
	e, f := wantedRecOf(2, vless(silent)), wantedRecOf(3, vless(other))
	m.want(first, e, f)
	good, second := runOf(2, 1, FirstPort, vless("198.51.100.7")), runOf(3, 1, FirstPort+1, vless("198.51.100.6"))
	m.writeGood(good)
	m.writeGood(second)
	m.owe(e.hex, good.Hash, "the fragment that failed", "")
	m.owe(f.hex, second.Hash, "the fragment that failed", "")
	writable := r.blockSlotFile("a")

	m.reconcile(ctx)
	if n := r.addsOf(silent) + r.addsOf(other) + r.addsOf("198.51.100.8"); n != 0 || len(m.st.Running) != 0 {
		t.Fatalf("added %d times with no file to name it, running %+v", n, m.st.Running)
	}
	if m.st.Restore[e.hex] != good.Hash || m.st.Restore[f.hex] != second.Hash {
		t.Fatalf("owed %v", m.st.Restore)
	}
	m.refreshView()
	if k, text := r.stateOf(2); k != kRefused || text != diskText {
		t.Errorf("shown %v %q", k, text)
	}

	writable()
	m.rewriteStale()
	m.reconcile(ctx)
	if m.running(first.hex) == nil {
		t.Fatal("the config that owes nothing is not in")
	}
	if run := m.running(e.hex); run == nil || run.Hash != good.Hash {
		t.Fatalf("the exit that worked is not back: %+v", run)
	}
	if n := r.addsOf(silent); n != 1 || m.held(e) == nil {
		t.Errorf("the edit was not judged against it: added %d times, held %v", n, m.held(e) != nil)
	}
}

// Mutation: the pass forgets that the file was behind when it began, so with a ctl that misses the
// good fragment's test and is back for the edit, the edit goes in over nothing.
func TestAGoodFragmentIsWaitedForWhenTheFileWasBehindBeforeThePass(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	good, e := runOf(1, 1, FirstPort, vless("198.51.100.7")), wantedRecOf(1, vless("198.51.100.9"))
	m.writeGood(good)
	m.want(e)
	m.owe(e.hex, good.Hash, "the fragment that failed", "")
	m.st.Stale = true
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpTest && bytes.Contains(c.Stdin, named("198.51.100.7")) {
			return errors.New("ctl.sock did not answer")
		}
		return nil
	}
	m.reconcile(ctx)
	if n := r.addsOf("198.51.100.9"); n != 0 || m.st.Restore[e.hex] != good.Hash {
		t.Errorf("added %d times, owed %v", n, m.st.Restore)
	}
}

// Mutation: a rebuild that fails stamps its refusal on a config that only waits for its good
// fragment, which then shows the node's text and waits out its timer.
func TestAFailedRebuildLeavesAConfigThatWaitsForItsGoodFragment(t *testing.T) {
	m, _ := newRig(t, nil).inHand()
	e := wantedRecOf(1, vless("198.51.100.9"))
	m.want(e)
	m.owe(e.hex, "good", "the fragment that failed", "")
	m.setStatus(e.hex, kPending, "", e.hash)
	m.queueRebuild(rbBase, "")
	for range 3 {
		m.rbFail(m.rb, "files")
	}
	if s := m.status[e.hex]; s.kind != kPending {
		t.Errorf("shown %+v", s)
	}
}

// Mutation: a good fragment goes into the running set although the process that does not hold it
// could not be ended. It is then listed with nothing there, and the debt that would bring it in is
// gone.
func TestARestoreWaitsWhileTheStopIsRefused(t *testing.T) {
	r := newRig(t, nil)
	u := r.spied()
	m, ctx := r.inHand()
	good := runOf(1, 1, FirstPort, vless("198.51.100.7"))
	m.writeGood(good)
	m.want(wantedRecOf(1, vless("198.51.100.9")))
	m.owe(good.ID, good.Hash, "the fragment that failed", "")
	u.refuse = true
	m.retestRestored(ctx)
	if m.running(good.ID) != nil || m.st.Restore[good.ID] != good.Hash || m.retryAt.IsZero() {
		t.Fatalf("running %+v, owed %v", m.running(good.ID), m.st.Restore)
	}
	u.refuse = false
	m.retestRestored(ctx)
	if m.running(good.ID) == nil || len(m.st.Restore) != 0 || !strings.Contains(r.slotJSON("a"), "198.51.100.7") {
		t.Errorf("running %+v, owed %v", m.running(good.ID), m.st.Restore)
	}
}

// Mutations: a third end that cannot change the set marks an exit all the same, or drops it, or
// starts the search, which then takes a healthy one out; after the file can be written, the ends
// that follow put back another exit than the one that was edited.
func TestEndsWhileTheFileCannotBeWrittenBlameNothing(t *testing.T) {
	r := newRig(t, noForcedRestart)
	m, ctx := r.inHand()
	x, y := wantedRecOf(1, vless("198.51.100.7")), wantedRecOf(2, vless("198.51.100.8"))
	m.want(x, y)
	good := runOf(1, 1, FirstPort, vless("198.51.100.6"))
	edit, healthy := runOf(1, 2, FirstPort+1, vless("198.51.100.7")), runOf(2, 1, FirstPort+2, vless("198.51.100.8"))
	m.writeGood(good)
	m.writeGood(healthy)
	m.st.Running = []runRec{edit, healthy}
	m.st.Gens[x.hex], m.st.Gens[y.hex] = 2, 1
	if err := m.writeActive(); err != nil {
		t.Fatal(err)
	}
	writable := r.blockSlotFile("a")
	stops := r.units.get("a").stops
	end := func() {
		r.units.crash("a", "signal", 9)
		m.supervise(ctx)
	}

	for range 7 {
		end()
	}
	if len(m.st.Crashed) != 0 || m.searching() || len(m.st.Running) != 2 || r.units.get("a").stops != stops {
		t.Fatalf("marks %v, search %v, running %+v", m.st.Crashed, m.searchOut, m.st.Running)
	}

	writable()
	m.rewriteStale()
	for range 3 {
		end()
	}
	if run := m.running(x.hex); run == nil || run.Hash != good.Hash || m.st.Crashed[x.hex] != x.hash {
		t.Errorf("the good fragment is not back: %+v, marks %v", run, m.st.Crashed)
	}
	if m.running(y.hex) == nil || m.st.Crashed[y.hex] != "" || m.searching() {
		t.Errorf("the healthy exit: running %+v, marked %v", m.running(y.hex), m.st.Crashed)
	}
}

// Mutations: a failed start with a file that cannot be written takes the edit out of the record,
// although no new file can leave it out; once the file can be written the good fragment does not
// come back; a held change goes on naming previous settings that no longer run.
func TestAFailedStartWithABlockedFileChangesNothing(t *testing.T) {
	r := newRig(t, noForcedRestart)
	m, ctx := r.inHand()
	good := runOf(1, 1, FirstPort, vless("198.51.100.6"))
	m.writeGood(good)
	held := wantedRecOf(1, vless("198.51.100.9"))
	m.want(held)
	edit := runOf(1, 2, FirstPort+1, vless("198.51.100.7"))
	m.st.Running = []runRec{edit}
	m.hold(held, kLastGood, notAnsweringText)
	writable := r.blockSlotFile("a")
	m.onStartFail(ctx)
	m.onStartFail(ctx)
	if run := m.running(good.ID); run == nil || run.Hash != edit.Hash || len(m.st.Restore) != 0 {
		t.Fatalf("running %+v, owed %v", m.st.Running, m.st.Restore)
	}
	writable()
	m.rewriteStale()
	m.onStartFail(ctx)
	m.onStartFail(ctx)
	if run := m.running(good.ID); run == nil || run.Hash != good.Hash || !strings.Contains(r.slotJSON("a"), "198.51.100.6") {
		t.Fatalf("running %+v", m.st.Running)
	}
	m.refreshView()
	if k, text := r.stateOf(1); k != kLastGood || text != notAnsweringText {
		t.Errorf("shown %v %q", k, text)
	}
}

// Mutations: an end that no step of the search followed counts for the config taken out last,
// which the quiet hour then names; an hour in which an end may have been unseen is judged.
func TestAQuietHourNamesNoCauseAfterAnEndThatNoStepFollowed(t *testing.T) {
	r := newRig(t, nil)
	u := r.spied()
	m, ctx := r.inHand()
	out, run := wantedRecOf(1, vless("198.51.100.7")), runOf(2, 1, FirstPort, vless("198.51.100.8"))
	m.want(out, wantedRecOf(2, vless("198.51.100.8")))
	m.st.Running = []runRec{run}
	m.searchOut = []searchRec{{id: out.hex, hash: out.hash}}
	u.refuse = true
	m.onEnd(ctx)
	if len(m.searchOut) != 1 || m.running(run.ID) == nil {
		t.Fatalf("the search took a step: out %+v", m.searchOut)
	}

	m.unread = true
	m.quiet(ctx)
	if !m.searching() {
		t.Fatal("judged while the unit cannot be read")
	}
	if _, ok := r.good(run.ID); ok {
		t.Error("called good while an end may be unseen")
	}

	m.unread = false
	m.quiet(ctx)
	if m.st.Crashed[out.hex] != "" || m.searching() {
		t.Errorf("a cause was named: %v, search %v", m.st.Crashed, m.searchOut)
	}
	if _, ok := r.good(run.ID); !ok {
		t.Error("what ran for the hour is not called good")
	}
}

// Mutations: a refused stop job is taken for a restart, which resets the health of every exit at
// each try, so that every location goes to Bypass again and again; nobody is told, or at each try; a
// unit that cannot be read is taken as proof that the process is gone, and with the start failing
// too every location goes to Bypass while the process serves on.
func TestARefusedStopRestartsNothingAndResetsNothing(t *testing.T) {
	for name, c := range map[string]struct{ noStart, blind bool }{
		"stop refused":                      {},
		"stop and start refused":            {noStart: true},
		"stop, start and read of it failed": {noStart: true, blind: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(tm *Timing) { tm.Tick = time.Hour })
			u := r.spied()
			m, ctx := r.inHand()
			run := runOf(1, 1, FirstPort, vless("198.51.100.7"))
			m.want(wantedRecOf(1, vless("198.51.100.7")))
			m.st.Running = []runRec{run}
			m.hl[run.ID] = &health{}
			m.hl[run.ID].observe(true, time.Millisecond)
			m.publish()
			sent := r.pub.n
			u.refuse, u.refuseStart, u.blind = true, c.noStart, c.blind
			try := func() bool {
				made := m.restartSlot(ctx)
				m.publish()
				return made
			}

			for range 3 {
				if try() {
					t.Fatal("taken for a restart")
				}
			}
			if !m.hl[run.ID].healthy || !m.slotUp || r.pub.n != sent {
				t.Errorf("healthy %v, slot up %v, the list went out %d more times", m.hl[run.ID].healthy, m.slotUp, r.pub.n-sent)
			}
			if n := r.alerts.Count("xray_slot_stop_failed"); n != 1 {
				t.Errorf("told %d times", n)
			}

			// A restart that takes ends the stretch.
			u.refuse, u.refuseStart, u.blind = false, false, false
			if !try() || m.hl[run.ID].healthy {
				t.Fatalf("healthy %v after the restart", m.hl[run.ID].healthy)
			}
			u.refuse = true
			try()
			if n := r.alerts.Count("xray_slot_stop_failed"); n != 2 {
				t.Errorf("told %d times over two stretches", n)
			}
		})
	}
}

// Mutation: the records of what was leaving the slot outlive a restart from a written file. One
// with no process yet is tied to the new one, which never had it, and a stateful one then asks for
// a rebuild that cuts every exit a second time.
func TestARestartFromAWrittenFileEndsWhatWasLeaving(t *testing.T) {
	gone := runOf(2, 1, FirstPort+1, vless("198.51.100.8"))
	gone.Stateful = true
	for name, restart := range map[string]func(*rig, *Manager, context.Context){
		"a restart for a removal": func(_ *rig, m *Manager, ctx context.Context) {
			m.noteLeaving("a", gone)
			m.tieLeaving(ctx)
			m.restartForRemoval(ctx)
		},
		// Between two lives the unit has no process to tie a record to.
		"between two lives": func(r *rig, m *Manager, ctx context.Context) {
			r.units.crashWindow("a", "signal", 9)
			m.noteLeaving("a", gone)
			m.tieLeaving(ctx)
			m.restartSlot(ctx)
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, noForcedRestart)
			m, ctx := r.inHand()
			m.st.Gens[gone.ID] = 1
			restart(r, m, ctx)
			if l := r.persisted(); len(l.Leaving) != 0 || len(l.Gens) != 0 {
				t.Fatalf("leaving %+v, generations %v", l.Leaving, l.Gens)
			}
			m.settleLeaving(ctx)
			if m.rb != nil {
				t.Errorf("a rebuild was asked for: %+v", m.rb)
			}
		})
	}
}
