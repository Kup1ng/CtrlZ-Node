package xray

import (
	"bytes"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// What a state may still say when the exit is gone, what a restart that did not happen may claim,
// and whom an end may blame while the slot file cannot be written. Each test names the mutation it
// catches.

// Mutations: applied stands with nothing running, or over the good fragment that took the place of
// the one it was about; last_good stands with nothing running.
func TestNoStateNamesAnExitThatDoesNotRun(t *testing.T) {
	for name, c := range map[string]struct {
		good, blocked, refused bool
		want                   hubv1.XrayConfigStateKind
	}{
		"applied, a good file that cannot be written": {good: true, blocked: true, want: kPending},
		"applied, no good file":                       {blocked: true, want: kPending},
		"applied, the good fragment is back":          {good: true, want: kPending},
		"last_good, no good file":                     {blocked: true, refused: true, want: kRefused},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, noForcedRestart)
			m, ctx := r.inHand()
			e := wantedRecOf(1, vless("198.51.100.7"))
			m.want(e)
			if c.good {
				m.writeGood(runOf(1, 1, FirstPort, vless("198.51.100.6")))
			}
			run := runOf(1, 2, FirstPort+1, vless("198.51.100.7"))
			if c.refused {
				run = runOf(1, 2, FirstPort+1, vless("198.51.100.5"))
			}
			m.st.Running = []runRec{run}
			m.st.Gens[e.hex] = 2
			if c.refused {
				m.refuse(e, &run, "refused by the binary")
			} else {
				m.setStatus(e.hex, kApplied, "", e.hash)
			}
			if c.blocked {
				r.blockSlotFile("a")
			}
			if c.blocked || !c.good {
				r.units.crashWindow("a", "exit-code", 23) // it goes on failing to start
			}
			m.onStartFail(ctx)
			m.onStartFail(ctx)
			check := func(when string) {
				t.Helper()
				m.refreshView()
				if k, text := r.stateOf(1); k != c.want {
					t.Errorf("%s: state %v (%q), running %+v", when, k, text, m.running(e.hex))
				}
			}
			check("after the failed starts")
			if !c.blocked {
				return // the next pass puts the wanted fragment in again
			}
			for range 3 {
				m.reconcile(ctx)
			}
			if m.running(e.hex) != nil {
				t.Fatalf("running %+v", m.st.Running)
			}
			check("after three more passes")
		})
	}
}

// Mutations: a removal whose stop was refused says the slot was started again, and drops the
// rebuild that would still take the exit out; it says nothing at the next limit.
func TestARemovalThatCouldNotRestartTheSlotSaysSo(t *testing.T) {
	r := newRig(t, nil)
	u := r.spied()
	m, ctx := r.inHand()
	gone := runOf(2, 1, FirstPort+1, vless("198.51.100.8"))
	gone.Stateful = true
	m.st.Gens[gone.ID] = 1
	m.noteLeaving("a", gone)
	m.tieLeaving(ctx)
	m.queueRebuild(rbRemove, "")
	u.refuse = true

	m.restartForRemoval(ctx)
	told := r.alerts.Count("xray_slot_stop_failed")
	m.restartForRemoval(ctx)
	if n := r.alerts.Count("xray_removal_forced"); n != 0 {
		t.Errorf("claimed %d restarts", n)
	}
	if m.rb == nil || m.rb.reason != rbRemove || len(m.st.Leaving) != 1 {
		t.Fatalf("rebuild %+v, leaving %+v", m.rb, m.st.Leaving)
	}
	if r.alerts.Count("xray_slot_stop_failed") != told+1 || r.alerts.Last("xray_slot_stop_failed") != removalStuckText {
		t.Errorf("not said at the next limit: %d then %d, %q", told, r.alerts.Count("xray_slot_stop_failed"), r.alerts.Last("xray_slot_stop_failed"))
	}

	u.refuse = false
	m.restartForRemoval(ctx)
	if r.alerts.Count("xray_removal_forced") != 1 || m.rb != nil || len(m.st.Leaving) != 0 {
		t.Errorf("forced %d, rebuild %+v, leaving %+v", r.alerts.Count("xray_removal_forced"), m.rb, m.st.Leaving)
	}
}

// Mutation: nothing starts the active slot again when a stop that was given up on ends it later.
func TestAStopThatLandsLateIsFollowedByAStart(t *testing.T) {
	r := newRig(t, nil)
	u := r.spied()
	m, ctx := r.inHand()
	m.st.Running = []runRec{runOf(1, 1, FirstPort, vless("198.51.100.7"))}
	u.refuse, u.refuseStart, u.blind = true, true, true
	if m.restartSlot(ctx) || !m.slotUp {
		t.Fatal("a unit that answers nothing was taken for down")
	}

	_ = r.units.Stop(ctx, "a") // the job is carried out after all
	u.refuse, u.refuseStart, u.blind = false, false, false
	m.supervise(ctx)
	if m.slotUp || m.retryAt.IsZero() {
		t.Fatalf("slot up %v, nothing asks again", m.slotUp)
	}
	m.step(ctx) // the look that was asked for
	if !r.units.get("a").active || !m.slotUp {
		t.Error("the active slot was not started again")
	}
}

// Mutation: a restart whose stop job reports a failure although it ended the process owes nothing
// for the older file that the new process read.
func TestAStopThatFailsButEndsTheProcessStillOwesFromAStaleFile(t *testing.T) {
	r := newRig(t, noForcedRestart)
	u := r.spied()
	m, ctx := r.inHand()
	m.st.Running = []runRec{runOf(1, 1, FirstPort, vless("198.51.100.7"))}
	writable := r.blockSlotFile("a")
	if m.writeActive() == nil {
		t.Fatal("the file is not blocked")
	}
	u.late = true
	if !m.restartSlot(ctx) || !m.st.RestartOwed {
		t.Fatalf("owed %v", m.st.RestartOwed)
	}
	writable()
	u.late = false
	stops := r.units.get("a").stops
	m.rewriteStale(ctx)
	if r.units.get("a").stops != stops+1 || m.st.RestartOwed {
		t.Errorf("%d stops, owed %v after the write", r.units.get("a").stops-stops, m.st.RestartOwed)
	}
}

// Mutations: only the agent's own starts pay the owed restart, so with a stop job that is always
// refused the search never takes another step; the end of the process that did not hold the set
// counts for the search; a process that may have started before the last write pays.
func TestASystemdRestartPaysTheOwedRestart(t *testing.T) {
	r := newRig(t, noForcedRestart)
	u := r.spied()
	m, ctx := r.inHand()
	x, y := wantedRecOf(1, vless("198.51.100.7")), wantedRecOf(2, vless("198.51.100.8"))
	z := wantedRecOf(3, vless("198.51.100.9"))
	m.want(x, y, z)
	for i, c := range []*cfgRec{x, y, z} {
		run := runOf(byte(i+1), 1, FirstPort+i, string(c.Fragment))
		m.writeGood(run)
		m.st.Running = append(m.st.Running, run)
		m.st.Gens[c.hex] = 1
	}
	u.refuse = true
	end := func() {
		r.units.crash("a", "signal", 9)
		m.supervise(ctx)
	}

	for range 3 {
		end()
	}
	if len(m.searchOut) != 1 || !m.st.RestartOwed {
		t.Fatalf("out %+v, owed %v", m.searchOut, m.st.RestartOwed)
	}
	end() // of the process that still held what was taken out
	if m.st.RestartOwed || len(m.searchOut) != 1 {
		t.Fatalf("owed %v, out %+v", m.st.RestartOwed, m.searchOut)
	}
	end()
	if len(m.searchOut) != 2 || !m.st.RestartOwed {
		t.Fatalf("out %+v, owed %v", m.searchOut, m.st.RestartOwed)
	}

	// A process that nobody has looked at yet, then a write: what that one read is not known.
	r.units.crash("a", "signal", 9)
	if err := m.writeActive(); err != nil {
		t.Fatal(err)
	}
	m.supervise(ctx)
	if !m.st.RestartOwed {
		t.Error("paid by a process that may have read the file before this write")
	}
}

// Mutation: the pid written down while an end is handled is compared with the process that the
// look before it saw, so a process that started before the write pays the debt and keeps the older
// file for good.
func TestAProcessStartedBeforeTheWriteDoesNotPay(t *testing.T) {
	r := newRig(t, noForcedRestart)
	u := r.spied()
	m, ctx := r.inHand()
	e := wantedRecOf(1, vless("198.51.100.7"))
	m.want(e)
	m.writeGood(runOf(1, 1, FirstPort, vless("198.51.100.6")))
	m.st.Running = []runRec{runOf(1, 2, FirstPort+1, vless("198.51.100.7"))}
	m.st.Gens[e.hex] = 2
	u.refuse = true
	// It ends once more while the good fragment is tested, before the file is written.
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpTest {
			r.units.crash("a", "signal", 9)
		}
		return nil
	}
	for range 3 {
		r.units.crash("a", "signal", 9)
		m.supervise(ctx)
	}
	if m.unstopped == 0 || !m.st.RestartOwed {
		t.Errorf("seen %d, owed %v", m.unstopped, m.st.RestartOwed)
	}
}

// Mutations: while the file cannot be written, a third end marks what went in through the API and
// is in no process that systemd starts; it marks nothing, also what the written file names.
func TestAnEndBlamesOnlyWhatAWrittenFileNames(t *testing.T) {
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
	if m.writeActive() == nil {
		t.Fatal("the file is not blocked")
	}
	end := func() {
		r.units.crash("a", "signal", 9)
		m.supervise(ctx)
	}

	for range 3 {
		end()
	}
	if m.st.Crashed[x.hex] != x.hash || m.running(x.hex) != nil {
		t.Fatalf("the edit that the file names is not put back: %v, running %+v", m.st.Crashed, m.st.Running)
	}

	next, n := wantedRecOf(2, vless("198.51.100.18")), wantedRecOf(3, vless("198.51.100.19"))
	m.wanted[y.hex] = next
	m.want(n)
	m.reconcile(ctx)
	runs := func(when string) {
		t.Helper()
		ry, rn := m.running(next.hex), m.running(n.hex)
		if ry == nil || ry.Hash != next.hash || rn == nil || rn.Hash != n.hash || m.st.Crashed[next.hex] != "" || m.st.Crashed[n.hex] != "" {
			t.Fatalf("%s: running %+v and %+v, marks %v", when, ry, rn, m.st.Crashed)
		}
	}
	runs("added through the API")
	for range 3 {
		end()
	}
	runs("after three more ends")

	writable()
	m.rewriteStale(ctx)
	m.reconcile(ctx)
	m.refreshView()
	runs("after the file was written")
	for _, id := range []byte{2, 3} {
		if k, text := r.stateOf(id); k != kApplied {
			t.Errorf("config %d: state %v (%q)", id, k, text)
		}
	}
	if f := []byte(r.slotJSON("a")); !bytes.Contains(f, named("198.51.100.18")) || !bytes.Contains(f, named("198.51.100.19")) {
		t.Error("the file does not name what runs")
	}
}

// Mutations: the hour goes on from before the owed restart, by the agent or by a switch, so that an
// edit is called good a moment after the process first held it.
func TestTheQuietHourStartsWithTheProcessThatHoldsTheSet(t *testing.T) {
	r := newRig(t, noForcedRestart)
	now := time.Now()
	start := now
	r.opts.Now = func() time.Time { return now }
	r.m = New(r.opts)
	m, ctx := r.inHand()
	e := wantedRecOf(1, vless("198.51.100.9"))
	m.want(e)
	good := runOf(1, 1, FirstPort, vless("198.51.100.7"))
	m.writeGood(good)
	m.st.Running = []runRec{runOf(1, 2, FirstPort+1, vless("198.51.100.9"))}
	m.lastQuiet, m.lastEnd = start, start // the process ended once, with the edit not in it
	m.st.RestartOwed = true

	now = start.Add(59 * time.Minute)
	m.rewriteStale(ctx)
	if m.st.RestartOwed {
		t.Fatal("still owed")
	}
	now = start.Add(61 * time.Minute)
	m.tick(ctx)
	if g, _ := r.good(e.hex); g.Hash != good.Hash {
		t.Error("the edit is called good two minutes after the process got it")
	}
	now = start.Add(120 * time.Minute)
	m.tick(ctx)
	if g, _ := r.good(e.hex); g.Hash != e.hash {
		t.Error("the hour never comes")
	}

	m.st.RestartOwed = true
	now = now.Add(time.Minute)
	m.switchTo(ctx, &rebuildReq{reason: rbAdd}, "b", m.version, "sig", nil, nil)
	if m.st.RestartOwed || !m.lastQuiet.Equal(now) {
		t.Errorf("after a switch: owed %v, the hour from %v", m.st.RestartOwed, m.lastQuiet.Sub(start))
	}
}
