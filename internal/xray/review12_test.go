package xray

import (
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// What a state may still say when the exit is gone, and what a restart that did not happen or did
// may claim. Each test names the mutation it catches.

// Mutations: applied stands with nothing running, or over the good fragment that took the place of
// the one it was about; last_good stands with nothing running; a change that could not be made
// moves a state.
func TestNoStateNamesAnExitThatDoesNotRun(t *testing.T) {
	for name, c := range map[string]struct {
		good, blocked, refused bool
		want                   hubv1.XrayConfigStateKind
	}{
		"applied, no good file":                 {want: kPending},
		"applied, the good fragment is back":    {good: true, want: kPending},
		"last_good, no good file":               {refused: true, want: kRefused},
		"applied, the file cannot be written":   {good: true, blocked: true, want: kApplied},
		"last_good, the file cannot be written": {blocked: true, refused: true, want: kLastGood},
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
			if !c.good {
				r.units.crashWindow("a", "exit-code", 23) // it goes on failing to start
			}
			m.onStartFail(ctx)
			m.onStartFail(ctx)
			m.refreshView()
			if k, text := r.stateOf(1); k != c.want {
				t.Errorf("state %v (%q), running %+v", k, text, m.running(e.hex))
			}
			if (m.running(e.hex) != nil) != (c.good || c.blocked) {
				t.Errorf("running %+v", m.st.Running)
			}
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

// Mutation: a stop job that reports a failure although it ended the process is taken for refused,
// and the slot is left down.
func TestAStopThatFailsButEndsTheProcessCountsAsMade(t *testing.T) {
	r := newRig(t, noForcedRestart)
	u := r.spied()
	m, ctx := r.inHand()
	m.st.Running = []runRec{runOf(1, 1, FirstPort, vless("198.51.100.7"))}
	u.late = true
	stops := r.units.get("a").stops
	if !m.restartSlot(ctx) || r.units.get("a").stops != stops+1 || !r.units.get("a").active || !m.slotUp {
		t.Fatalf("%d stops, active %v", r.units.get("a").stops-stops, r.units.get("a").active)
	}
	if n := r.alerts.Count("xray_slot_stop_failed"); n != 0 {
		t.Errorf("told %d times of a stop that was made", n)
	}
}
