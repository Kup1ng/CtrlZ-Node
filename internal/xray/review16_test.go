package xray

import "testing"

// Catches: a third end that gave way to a removal asked again as a search. The removal took the exit
// that ended the process, so the search would take out one that works, and the quiet hour would mark it.
func TestThirdEndAfterTheRemovalOfTheCulpritBlamesNobody(t *testing.T) {
	r := newRig(t, noForcedRestart)
	m, ctx := r.inHand()
	culprit, healthy := wantedRecOf(1, vless("198.51.100.8")), wantedRecOf(2, vless("198.51.100.9"))
	m.want(culprit, healthy)
	runs := runOf(2, 1, FirstPort+1, vless("198.51.100.9"))
	m.writeGood(runOf(1, 1, FirstPort, vless("198.51.100.7"))) // its edit is what ends the process
	m.writeGood(runs)
	m.st.Running = []runRec{runOf(1, 1, FirstPort, vless("198.51.100.8")), runs}
	m.st.Gens[culprit.hex], m.st.Gens[healthy.hex] = 1, 1
	m.ends = 2
	// The admin disables the culprit, and that NodeConfig still waits at the third end.
	m.mu.Lock()
	m.snap, m.fresh = &snapshot{configs: []*cfgRec{healthy}}, true
	m.mu.Unlock()
	r.units.crash("a", "signal", 9)
	m.supervise(ctx)
	if !m.endDue {
		t.Fatal("the third end did not give way to the removal, so this test judges nothing")
	}
	m.step(ctx)
	if m.running(culprit.hex) != nil {
		t.Error("the removed exit still runs")
	}
	m.quiet(ctx)
	m.reconcile(ctx)
	if m.running(healthy.hex) == nil || m.st.Crashed[healthy.hex] != "" {
		t.Errorf("the healthy exit was blamed: running %v, crashed %q, status %+v",
			m.running(healthy.hex) != nil, m.st.Crashed[healthy.hex], m.status[healthy.hex])
	}
}
