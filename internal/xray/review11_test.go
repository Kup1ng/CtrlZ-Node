package xray

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// A slot whose process does not hold the running set: its file cannot be written, or a restart of
// it cannot be made. Each test names the mutation it catches.

// Mutations: only the fragment that failed waits while its good one cannot be written, so a new
// edit goes in over nothing, needs no answer and takes the good one's place for good; a write that
// works later in the same pass lets it in; the debts behind the first one are not held.
func TestAGoodFragmentThatCannotBeWrittenKeepsItsConfigOut(t *testing.T) {
	const silent, other = "198.51.100.9", "198.51.100.10"
	for name, healsInPass := range map[string]bool{"the file stays blocked": false, "a later write of the pass works": true} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour })
			m, ctx := r.inHand()
			r.failExit(silent)
			first := wantedRecOf(1, vless("198.51.100.8")) // applied ahead of the others, owed nothing
			e, f := wantedRecOf(2, vless(silent)), wantedRecOf(3, vless(other))
			m.want(first, e, f)
			good, second := runOf(2, 1, FirstPort, vless("198.51.100.7")), runOf(3, 1, FirstPort+1, vless("198.51.100.6"))
			m.writeGood(good)
			m.writeGood(second)
			m.owe(e.hex, good.Hash, "the fragment that failed", "")
			m.owe(f.hex, second.Hash, "the fragment that failed", "")
			writable := r.blockSlotFile("a")
			if healsInPass {
				var healed atomic.Bool
				r.ctl.onCall = func(c sock.CtlRun) error {
					if c.Op == sock.OpAddOut && bytes.Contains(c.Stdin, named("198.51.100.8")) && healed.CompareAndSwap(false, true) {
						writable()
					}
					return nil
				}
			}

			m.reconcile(ctx)
			if m.running(first.hex) == nil {
				t.Fatal("the config that owes nothing is not in")
			}
			if n := r.addsOf(silent) + r.addsOf(other); n != 0 || m.running(e.hex) != nil || m.running(f.hex) != nil {
				t.Fatalf("added %d times over nothing, running %+v", n, m.st.Running)
			}
			if m.st.Restore[e.hex] != good.Hash || m.st.Restore[f.hex] != second.Hash {
				t.Fatalf("owed %v", m.st.Restore)
			}
			if s := m.status[e.hex]; s == nil || s.hash != e.hash || s.kind != kPending {
				t.Errorf("shown %+v", s)
			}

			if !healsInPass {
				writable()
			}
			m.reconcile(ctx)
			if run := m.running(e.hex); run == nil || run.Hash != good.Hash {
				t.Fatalf("the exit that worked is not back: %+v", run)
			}
			if n := r.addsOf(silent); n != 1 || m.held(e) == nil {
				t.Errorf("the edit was not judged against it: added %d times, held %v", n, m.held(e) != nil)
			}
		})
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
	m.unwritten = true
	m.setStatus(e.hex, kPending, "", e.hash)
	m.queueRebuild(rbBase, "")
	for range 3 {
		m.rbFail(m.rb, "files")
	}
	if s := m.status[e.hex]; s.kind != kPending {
		t.Errorf("shown %+v", s)
	}
}

// Mutation: a restored exit keeps what was known of the config before. With a refused stop job
// it is not in the process, and it is listed healthy.
func TestARestoredExitIsNotHealthyBeforeItsRestart(t *testing.T) {
	r := newRig(t, nil)
	u := r.spied()
	m, ctx := r.inHand()
	good := runOf(1, 1, FirstPort, vless("198.51.100.7"))
	m.writeGood(good)
	m.want(wantedRecOf(1, vless("198.51.100.9")))
	m.owe(good.ID, good.Hash, "the fragment that failed", "")
	m.hl[good.ID] = &health{}
	m.hl[good.ID].observe(true, time.Millisecond)
	u.refuse = true
	m.retestRestored(ctx)
	if m.running(good.ID) == nil || !m.st.RestartOwed || m.hl[good.ID].healthy {
		t.Errorf("running %+v, owed %v, healthy %v", m.running(good.ID), m.st.RestartOwed, m.hl[good.ID].healthy)
	}
}

// Mutations: a good fragment that no written file names goes into the running set, so the edit
// that ends the process serves on under its record with nothing to take it out; the search takes
// out exits while the process does not hold the running set, and the quiet hour then marks one of
// them; the dropped exit is still listed when the first call is made for it, or its record has no
// process.
func TestEndsWhileARestartIsOwedBlameNoOtherExit(t *testing.T) {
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
	m.publish()
	listed := false // the list that dns had at the first call still named the exit
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpRmRules && !r.called(sock.OpRmIn, "a", x.hex) {
			listed = slices.ContainsFunc(r.pub.get().Configs, func(l sock.LocationConfig) bool { return hex.EncodeToString(l.ID) == x.hex })
		}
		return nil
	}
	writable := r.blockSlotFile("a")
	end := func() {
		r.units.crash("a", "signal", 9)
		m.supervise(ctx)
	}

	for range 3 {
		end()
	}
	if m.running(x.hex) != nil || m.st.Restore[x.hex] != good.Hash || m.st.RestoreStart[x.hex] {
		t.Fatalf("running %+v, owed %v", m.st.Running, m.st.Restore)
	}
	if l := r.leavingOf(1); !r.called(sock.OpRmIn, "a", x.hex+".2") || len(l) != 1 || l[0].PID != r.units.get("a").pid {
		t.Fatalf("the edit is not taken out and on record with its process: %+v", l)
	}
	if listed {
		t.Error("the exit was still listed when its first removal call was made")
	}
	m.refreshView()
	if s := m.status[x.hex]; s == nil || s.kind != kRefused || s.err != "crashed" {
		t.Errorf("shown %+v", s)
	}
	for range 3 {
		end()
	}
	if m.running(y.hex) == nil || m.searching() {
		t.Fatalf("a healthy exit was taken out: %+v", m.searchOut)
	}

	writable()
	m.rewriteStale(ctx)
	m.reconcile(ctx)
	m.quiet(ctx)
	if m.running(y.hex) == nil || m.st.Crashed[y.hex] != "" {
		t.Errorf("the healthy exit: running %+v, marked %v", m.running(y.hex), m.st.Crashed)
	}
	if run := m.running(x.hex); run == nil || run.Hash != good.Hash || !bytes.Contains([]byte(r.slotJSON("a")), named("198.51.100.6")) {
		t.Errorf("the good fragment is not back: %+v", run)
	}
}

// Mutations: a failed start keeps a good fragment that no written file names in the running set;
// a held change goes on naming previous settings that no longer run.
func TestAFailedStartWithABlockedFileOwesTheGoodFragment(t *testing.T) {
	r := newRig(t, noForcedRestart)
	m, ctx := r.inHand()
	good := runOf(1, 1, FirstPort, vless("198.51.100.6"))
	m.writeGood(good)
	held := wantedRecOf(1, vless("198.51.100.9"))
	m.want(held)
	m.st.Running = []runRec{runOf(1, 2, FirstPort+1, vless("198.51.100.7"))}
	m.hold(held, kLastGood, notAnsweringText)
	r.blockSlotFile("a")
	m.onStartFail(ctx)
	m.onStartFail(ctx)
	if m.running(good.ID) != nil || m.st.Restore[good.ID] != good.Hash || !m.st.RestoreStart[good.ID] {
		t.Fatalf("running %+v, owed %v, of a failed start %v", m.st.Running, m.st.Restore, m.st.RestoreStart)
	}
	if !r.called(sock.OpRmIn, "a", good.ID+".2") {
		t.Error("what ran was not taken out")
	}
	m.refreshView()
	if s := m.status[good.ID]; s == nil || s.kind != kRefused || s.err != newSilentText {
		t.Errorf("shown %+v", s)
	}
}

// Mutations: while a restart is owed, a search under way goes on taking exits out, or the quiet
// hour names a cause or calls what was never run good.
func TestAQuietHourNamesNoCauseWhileARestartIsOwed(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	out, run := wantedRecOf(1, vless("198.51.100.7")), runOf(2, 1, FirstPort, vless("198.51.100.8"))
	m.want(out, wantedRecOf(2, vless("198.51.100.8")))
	m.st.Running = []runRec{run}
	m.searchOut = []searchRec{{id: out.hex, hash: out.hash}}
	m.st.RestartOwed = true

	m.onEnd(ctx)
	if len(m.searchOut) != 1 || m.running(run.ID) == nil {
		t.Fatalf("the search took a step: out %+v", m.searchOut)
	}
	m.quiet(ctx)
	if m.st.Crashed[out.hex] != "" || !m.searching() {
		t.Errorf("a cause was named: %v", m.st.Crashed)
	}
	if _, ok := r.good(run.ID); ok {
		t.Error("a fragment that the process may not hold is called good")
	}

	m.st.RestartOwed = false // made
	m.quiet(ctx)
	if _, ok := r.good(run.ID); !ok || m.st.Crashed[out.hex] != out.hash {
		t.Errorf("marked %v, good file %v", m.st.Crashed, ok)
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
			m.st.RestartOwed = true
			try := func() {
				m.owedNext = time.Time{}
				m.rewriteStale(ctx)
				m.publish()
			}

			for range 3 {
				try()
			}
			if u.asked != 3 || !m.st.RestartOwed {
				t.Fatalf("asked %d times, owed %v", u.asked, m.st.RestartOwed)
			}
			if !m.hl[run.ID].healthy || !m.slotUp || r.pub.n != sent {
				t.Errorf("healthy %v, slot up %v, the list went out %d more times", m.hl[run.ID].healthy, m.slotUp, r.pub.n-sent)
			}
			if n := r.alerts.Count("xray_slot_stop_failed"); n != 1 {
				t.Errorf("told %d times", n)
			}

			// A restart that takes ends the stretch.
			u.refuse, u.refuseStart, u.blind = false, false, false
			try()
			if m.st.RestartOwed || m.hl[run.ID].healthy {
				t.Fatalf("owed %v, healthy %v after the restart", m.st.RestartOwed, m.hl[run.ID].healthy)
			}
			u.refuse, m.st.RestartOwed = true, true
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
		// The write that works again asks for the calls of each record once more.
		"the owed restart": func(_ *rig, m *Manager, ctx context.Context) {
			m.st.Stale, m.st.RestartOwed = true, true
			m.noteLeaving("a", gone)
			m.tieLeaving(ctx)
			m.rewriteStale(ctx)
		},
		// Between two lives the unit has no process to tie a record to.
		"between two lives": func(r *rig, m *Manager, ctx context.Context) {
			r.units.crashWindow("a", "signal", 9)
			m.rewriteAndRestart(ctx, []runRec{gone})
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, noForcedRestart)
			m, ctx := r.inHand()
			m.st.Gens[gone.ID] = 1
			restart(r, m, ctx)
			if l := r.persisted(); len(l.Leaving) != 0 || l.RestartOwed || len(l.Gens) != 0 {
				t.Fatalf("leaving %+v, owed %v, generations %v", l.Leaving, l.RestartOwed, l.Gens)
			}
			m.settleLeaving(ctx)
			if m.rb != nil {
				t.Errorf("a rebuild was asked for: %+v", m.rb)
			}
		})
	}
}

// Mutation: a restart that the agent makes from a file that could not be written, for a hang,
// owes nothing. What that file does not name stays out of the process for good.
func TestAHangRestartFromAStaleFileStillOwesOne(t *testing.T) {
	r := newRig(t, noForcedRestart)
	m, ctx := r.inHand()
	m.st.Running = []runRec{runOf(1, 1, FirstPort, vless("198.51.100.7"))}
	writable := r.blockSlotFile("a")
	if m.writeActive() == nil {
		t.Fatal("the file is not blocked")
	}
	r.pr.setFail(r.pr.failGreet, socksAddr("a", DirectPort), true)
	stops := r.units.get("a").stops
	for i := range 3 {
		m.hangCheck(ctx, time.Now().Add(time.Duration(i+1)*time.Hour))
	}
	if r.units.get("a").stops != stops+1 || !m.st.RestartOwed {
		t.Fatalf("%d stops, owed %v", r.units.get("a").stops-stops, m.st.RestartOwed)
	}
	writable()
	m.rewriteStale(ctx)
	if r.units.get("a").stops != stops+2 || m.st.RestartOwed {
		t.Errorf("%d stops, owed %v after the write", r.units.get("a").stops-stops, m.st.RestartOwed)
	}
}
