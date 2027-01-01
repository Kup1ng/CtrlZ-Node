package xray

import (
	"context"
	"testing"
)

// A drain that a tick ends on another path than its own (here the guard turning off) leaves no
// port behind. Mutation caught: the call at the end of tick left out.
func TestCalledPortsAfterATickHasEndedADrain(t *testing.T) {
	r := newRig(t, nil)
	m := r.m
	m.loadState()
	m.guardOn = true
	m.st.Drain = &drainRec{Slot: "b", Running: []runRec{{ID: "a", Frag: []byte(vlessOn(2001))}}}
	m.notePorts()
	if !calledOn(m, 2001) {
		t.Fatal("the draining exit's port was not told")
	}
	m.guardNow.Store(false)
	m.tick(context.Background())
	if m.st.Drain != nil || calledOn(m, 2001) {
		t.Errorf("after the tick: drain %v, port still told %v", m.st.Drain != nil, calledOn(m, 2001))
	}
}
