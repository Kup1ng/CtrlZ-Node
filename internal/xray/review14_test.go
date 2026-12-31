package xray

import "testing"

// XF-S9-1: a rebuild waits for its probes up to SwitchWait, and a removal does not wait for that.
// The walk's probes answer at once, so no sequence of it has a removal arrive inside that wait:
// here an exit that answers nothing is taken for healthy, and the new slot waits for it.
func TestARebuildGivesWayToARemoval(t *testing.T) {
	w := newWorld(false, false)
	w.want(3, "198.51.100.131")
	w.config()
	w.step()
	w.m.hl[hexID(3)] = &health{healthy: true}
	w.midOff = true
	w.do(evRebuild)
	if w.midOff {
		t.Fatal("the rebuild waited for nothing, so no removal arrived in it")
	}
	if rb := w.m.rb; rb != nil && rb.tries != 0 {
		t.Errorf("the rebuild that gave way cost %d tries", rb.tries)
	}
	w.finish()
	if w.fail != "" {
		t.Error(w.fail)
	}
}

// XF-S9-1: nor does the pass that puts good settings back go on over a removal. What it has not
// tested waits for the next pass, which takes the removal first.
func TestTheRestoreOfGoodSettingsGivesWayToARemoval(t *testing.T) {
	w := newWorld(false, false)
	// Exit 1 is out of the slot and owed its good settings, as a failed start leaves it.
	g, ok := w.m.readGood(hexID(1))
	if !ok {
		t.Fatal("no good file")
	}
	w.m.oweAfterStart(hexID(1), g.Hash, g.Hash, "")
	w.m.dropRunning(hexID(1))
	w.disable(2) // sent, and not yet taken by the loop
	w.m.retestRestored(t.Context())
	if w.m.running(hexID(1)) != nil {
		t.Error("the restore went on while a removal waits")
	}
	w.step()
	w.finish()
	if w.fail != "" {
		t.Error(w.fail)
	}
}
