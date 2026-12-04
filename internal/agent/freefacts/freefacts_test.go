package freefacts

import "testing"

// A fresh run has no ServerTime and no floor, so (c) is false.
func TestAFreshRunIsNotReady(t *testing.T) {
	s := New().State()
	if s.ServerTimeSeen || s.Ready() || s.OffFloor != 0 {
		t.Fatalf("fresh state %+v", s)
	}
}

// (c) is the first ServerTime alone: heads and the applied seq play no part any more
// (SC 5.2b), and a second ServerTime changes nothing.
func TestTheFirstServerTimeIsEnough(t *testing.T) {
	f := New()
	f.ServerTime()
	if s := f.State(); !s.Ready() || !s.ServerTimeSeen {
		t.Fatalf("after ServerTime %+v", s)
	}
	f.ServerTime()
	if !f.State().Ready() {
		t.Fatal("a second ServerTime changed the state")
	}
}

// The off floor only rises, and a version of 0 is refused.
func TestTheFloorOnlyRises(t *testing.T) {
	f := New()
	if f.FreeDNSOff(0) {
		t.Fatal("version 0 was taken")
	}
	f.FreeDNSOff(7)
	f.FreeDNSOff(3)
	if got := f.State().OffFloor; got != 7 {
		t.Fatalf("floor %d, want 7", got)
	}
	f.FreeDNSOff(9)
	if got := f.State().OffFloor; got != 9 {
		t.Fatalf("floor %d, want 9", got)
	}
}
