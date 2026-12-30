package grant

import (
	"net/netip"
	"testing"
	"time"
)

// Catches: NewTable or NewConns keeping the clock it was handed, so that Unix seconds
// follow a node clock that is set. A wall-only step cannot be made from a test, so what
// is asserted is the thing that survives one: the monotonic reading (Round(0) strips it,
// which changes the value only when there was one).
func TestSteadyKeepsTheMonotonicReading(t *testing.T) {
	for label, now := range map[string]func() time.Time{"nil": nil, "time.Now": time.Now} {
		if got := steady(now)(); got == got.Round(0) {
			t.Fatalf("%s: the clock lost its monotonic reading", label)
		}
	}
	// A clock with no monotonic reading (a test's) is passed through as it is.
	c := newClock()
	s := steady(c.now)
	c.advance(-time.Hour)
	if got := s(); !got.Equal(c.t) {
		t.Fatalf("got %v, want %v", got, c.t)
	}
}

// Fills the opened-lately window until it refuses and returns how many got in.
func openUntilRefused(t *testing.T, cs *Conns, from uint64) int {
	t.Helper()
	h := hit(nameX, srcA, outL1, holder(1, 1))
	for i := 0; i < 1000; i++ {
		id := from + uint64(i)
		if _, _, why := cs.Admit(id, srcA, h, []string{"e1"}, "s"); why != "" {
			if why != "opened_rate" {
				t.Fatalf("setup: refused for %q", why)
			}
			return i
		}
		cs.Closed([]uint64{id}, nil) // only the window is to fill
	}
	t.Fatal("setup: the window never refused")
	return 0
}

// Catches: tickLocked popping only entries older than the window. Entries dated after
// now stay at the front for as long as the step, and every connection is opened_rate.
func TestOpenedWindowAfterAClockSetBack(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, func(l *Limits) { l.OpenedLast30s = 16 })
	first := openUntilRefused(t, cs, 1)
	c.advance(-3 * time.Hour)
	if again := openUntilRefused(t, cs, 10_000); again != first {
		t.Fatalf("after the step %d connections got in, %d before it", again, first)
	}
}

// Catches: a hold released only when its end is reached, which after a step back is as
// far off as the step, so the exit and node pools stay taken.
func TestDialHoldsAfterAClockSetBack(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	cs.SetExits(map[string]string{"s1": "e1", "s2": "e2"})
	cs.Admit(1, srcA, hit(nameX, srcA, outL1, holder(1, 1)), []string{"e1", "e2"}, "s1")
	cs.Moved(1, "s2", true, 0)
	cs.Closed(nil, []Pending{{ID: 1, StartMS: 5000}})
	if cs.Held() != 2 {
		t.Fatalf("setup: held=%d", cs.Held())
	}
	c.advance(-3 * time.Hour)
	cs.Tick()
	if cs.Held() != 0 || cs.ExitOpen("e1") != 0 || cs.ExitOpen("e2") != 0 || cs.NodeOpen() != 0 {
		t.Fatalf("held=%d e1=%d e2=%d node=%d", cs.Held(), cs.ExitOpen("e1"), cs.ExitOpen("e2"), cs.NodeOpen())
	}
}

// Catches: Full comparing only `age < 60`, which a refusal from before a step back
// meets for the whole step.
func TestFullAfterAClockSetBack(t *testing.T) {
	c := newClock()
	lim := DefaultLimits()
	lim.NodeHolders, lim.DefaultEndpointCap = 9, 100000
	tb := NewTable(lim, c.now)
	for i := 0; i < 20; i++ {
		tb.Put(&PutReq{Name: nameX, Source: netip.AddrFrom4([4]byte{10, 0, byte(i), 1}), Out: outL1, Validated: true,
			Privileged: true, EndpointCap: 100000, Holder: Holder{Endpoint: ep(1), Account: ep(1)}})
	}
	if !tb.Full() {
		t.Fatal("setup: the table is not full")
	}
	c.advance(-time.Hour)
	if tb.Full() {
		t.Fatal("a refusal dated an hour ahead still reads as full")
	}
}

// Catches: Expire looking only at `now.Sub(sentAt) > d`, which keeps the unanswered
// places taken for as long as the step.
func TestForwardExpiryAfterAClockSetBack(t *testing.T) {
	q := NewFwdQueue(DefaultLimits())
	now := newClock().t
	if !q.Offer(&FwdItem{ID: ep(1), Account: ep(1)}) {
		t.Fatal("setup")
	}
	if _, ok := q.Next(now); !ok {
		t.Fatal("setup")
	}
	if got := q.Expire(now.Add(-time.Hour), 15*time.Second); len(got) != 1 {
		t.Fatalf("%d expired", len(got))
	}
}
