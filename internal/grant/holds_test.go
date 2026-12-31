package grant

import (
	"net/netip"
	"testing"
	"time"
)

// roomy makes every cap too large to meet, so that a test sets the one it is about.
func roomy(l *Limits) {
	l.EntryPerEndpoint, l.EndpointSource, l.EndpointOpen = 1<<20, 1<<20, 1<<20
	l.ExitOpen, l.NodeOpen, l.OpenedLast30s = 1<<20, 1<<20, 1<<20
}

// T404-SEC-1: holds live 90 s and there may be as many as the node has places, and every admission,
// a refused one too, runs under the lock that DNS answers with a Grant share. So it looks at what
// is due and at no more. The work is counted, not timed.
//
// Mutation: every hold looked at on an admission.
func TestARefusedAdmissionLooksAtOnlyTheDueHolds(t *testing.T) {
	const n = 30_000
	c := newClock()
	cs, counts := newConns(c, func(l *Limits) { roomy(l); l.EndpointOpen = n })
	h := hit(nameX, srcA, outL1, holder(1, 1))
	pending := make([]Pending, 0, n)
	for id := uint64(1); id <= n; id++ {
		if _, _, why := cs.Admit(id, srcA, h, []string{"e1"}, "s1"); why != "" {
			t.Fatalf("setup %d: %s", id, why)
		}
		pending = append(pending, Pending{ID: id})
	}
	cs.Closed(nil, pending)
	if cs.Held() != n || cs.NodeOpen() != n {
		t.Fatalf("setup: held=%d node=%d", cs.Held(), cs.NodeOpen())
	}
	c.advance(time.Second) // none is due
	before := cs.holdsLooked
	if _, _, why := cs.Admit(n+1, srcA, h, []string{"e1"}, "s1"); why != "endpoint_open" || counts["endpoint_open"] != 1 {
		t.Fatalf("an account at its cap: %q", why)
	}
	if looked := cs.holdsLooked - before; looked > 2 {
		t.Fatalf("a refused admission looked at %d holds of %d", looked, n)
	}
	before = cs.holdsLooked
	cs.Tick()
	if looked := cs.holdsLooked - before; looked > 2 {
		t.Fatalf("a tick with nothing due looked at %d holds", looked)
	}
}

// A place that is free refuses nobody: the due holds are given back before the caps are judged, at
// an admission and at a move, with no Tick in between.
//
// Mutations: the caps judged before the due holds are taken off; the move judged the same way.
func TestAHoldThatIsDueRefusesNeitherAnAdmissionNorAMove(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, func(l *Limits) { roomy(l); l.EndpointOpen = 1 })
	h := hit(nameX, srcA, outL1, holder(1, 1))
	cs.Admit(1, srcA, h, []string{"e1"}, "s1")
	cs.Closed(nil, []Pending{{ID: 1}})
	if _, _, why := cs.Admit(2, srcA, h, []string{"e1"}, "s1"); why != "endpoint_open" {
		t.Fatalf("setup: the held place is not counted: %q", why)
	}
	c.advance(DefaultLimits().DialHold)
	if _, _, why := cs.Admit(2, srcA, h, []string{"e1"}, "s1"); why != "" {
		t.Fatalf("a hold that has ended refused an admission: %q", why)
	}

	// Exit e2 is full of one held place, the account's share of it.
	c = newClock()
	cs, _ = newConns(c, func(l *Limits) { roomy(l); l.ExitOpen = 8 })
	cs.SetExits(map[string]string{"s1": "e1", "s2": "e2"})
	cs.Admit(1, srcA, h, []string{"e2"}, "s2")
	cs.Closed(nil, []Pending{{ID: 1}})
	c.advance(DefaultLimits().DialHold - time.Second)
	if _, _, why := cs.Admit(2, srcA, h, []string{"e1"}, "s1"); why != "" {
		t.Fatal(why)
	}
	c.advance(time.Second)
	if cs.Moved(2, "s2", true, 0) {
		t.Fatal("a hold that has ended refused a move")
	}
	if cs.ExitOpen("e2") != 1 || cs.ExitOpen("e1") != 1 || cs.Held() != 1 {
		t.Fatalf("e1=%d e2=%d held=%d", cs.ExitOpen("e1"), cs.ExitOpen("e2"), cs.Held())
	}
}

var holdSrcB = netip.MustParseAddr("192.0.2.11")

// held is what the test expects of one counted place.
type held struct {
	ep          byte
	exit        string
	src         netip.Addr
	made, until time.Time // zero until for an open connection
}

func checkPlaces(t *testing.T, cs *Conns, at string, model []held) {
	t.Helper()
	exit, eps, epSrcs := map[string]int{}, map[[16]byte]int{}, map[epSrc]int{}
	holds := 0
	for _, m := range model {
		exit[m.exit]++
		eps[ep(m.ep)]++
		epSrcs[epSrc{ep(m.ep), m.src}]++
		if !m.until.IsZero() {
			holds++
		}
	}
	if cs.Held() != holds || cs.NodeOpen() != len(model) {
		t.Fatalf("%s: held=%d node=%d, want %d and %d", at, cs.Held(), cs.NodeOpen(), holds, len(model))
	}
	for _, x := range []string{"e1", "e2", "e3"} {
		if cs.ExitOpen(x) != exit[x] {
			t.Fatalf("%s: exit %s counts %d, want %d", at, x, cs.ExitOpen(x), exit[x])
		}
	}
	for e := byte(1); e <= 3; e++ {
		if cs.epOpen[ep(e)] != eps[ep(e)] {
			t.Fatalf("%s: endpoint %d counts %d, want %d", at, e, cs.epOpen[ep(e)], eps[ep(e)])
		}
		for _, src := range []netip.Addr{srcA, holdSrcB} {
			if k := (epSrc{ep(e), src}); cs.epSrcN[k] != epSrcs[k] {
				t.Fatalf("%s: endpoint %d source %s counts %d, want %d", at, e, src, cs.epSrcN[k], epSrcs[k])
			}
		}
	}
}

// still drops from the model what ends at or before now, and what was held after it.
func still(model []held, now time.Time) []held {
	var out []held
	for _, m := range model {
		if m.until.IsZero() || m.until.After(now) && !now.Before(m.made) {
			out = append(out, m)
		}
	}
	return out
}

// Every count stays exact while holds that were taken in another order than they end run out one by
// one, also the two of a connection that moved, after a clock that went back took some of them
// away, and after a rebuild.
//
// Mutations: the heap ordered by when the hold was taken; a hold taken without the clock noted; the
// heap not made again after the pass of a clock that went back.
func TestHoldsOfMixedEndsKeepEveryCountExact(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, roomy)
	cs.SetExits(map[string]string{"s1": "e1", "s2": "e2", "s3": "e3"})
	dialHold := DefaultLimits().DialHold
	ms := func(sec int) uint32 { return uint32(sec) * 1000 }
	var model []held
	next := uint64(0)
	// take admits a connection and holds its place: its last dial began startSec after the open.
	// With moved it has left the dial of s1, begun at the open, for s3.
	take := func(startSec int, moved bool) {
		t.Helper()
		next++
		e := byte(next%3 + 1)
		src := srcA
		if next%2 == 0 {
			src = holdSrcB
		}
		exit := []string{"e1", "e2"}[next%2]
		h := hit(nameX, src, outL1, holder(e, 1))
		if _, _, why := cs.Admit(next, src, h, []string{exit}, "s"+exit[1:]); why != "" {
			t.Fatalf("setup %d: %s", next, why)
		}
		opened := c.now()
		if moved {
			if cs.Moved(next, "s3", true, ms(startSec)) {
				t.Fatal("setup: the move was refused")
			}
			// Moved is told when the dial it leaves began, and holds that place from then.
			model = append(model, held{e, exit, src, opened, opened.Add(time.Duration(startSec)*time.Second + dialHold)})
			exit, startSec = "e3", startSec+5
		}
		cs.Closed(nil, []Pending{{ID: next, StartMS: ms(startSec)}})
		model = append(model, held{e, exit, src, opened, opened.Add(time.Duration(startSec)*time.Second + dialHold)})
	}
	for i := 0; i < 60; i++ {
		take(i*37%41, i%7 == 3)
	}
	checkPlaces(t, cs, "taken", model)

	// A clock that goes back: what was held after the time it now reads is given back, what was
	// held before it stays, in order.
	c.advance(20 * time.Second)
	cs.Tick()
	for i := 0; i < 30; i++ {
		take(i*23%31, i%11 == 5)
	}
	c.advance(-10 * time.Second)
	cs.Tick()
	model = still(model, c.now())
	checkPlaces(t, cs, "clock back", model)
	if len(model) == 0 {
		t.Fatal("setup: nothing was held before the step")
	}

	// A hold taken after the last look is dated after it all the same.
	next++
	if _, _, why := cs.Admit(next, srcA, hit(nameX, srcA, outL1, holder(1, 1)), []string{"e1"}, "s1"); why != "" {
		t.Fatal(why)
	}
	c.advance(10 * time.Second)
	cs.Closed(nil, []Pending{{ID: next, StartMS: ms(10)}})
	c.advance(-5 * time.Second)
	cs.Tick()
	checkPlaces(t, cs, "clock back after a hold", model)

	for sec := 0; len(model) > 0; sec++ {
		if sec > 300 {
			t.Fatalf("%d places never ended", len(model))
		}
		c.advance(time.Second)
		cs.Tick()
		model = still(model, c.now())
		checkPlaces(t, cs, c.now().Format(time.TimeOnly), model)
	}

	for i := 0; i < 20; i++ {
		take(i*13%17, i%5 == 0)
	}
	cs.Rebuild(nil)
	model = nil
	checkPlaces(t, cs, "rebuilt", model)
	for i := 0; i < 20; i++ {
		take(i*11%19, i%5 == 0)
	}
	c.advance(dialHold)
	cs.Tick()
	model = still(model, c.now())
	checkPlaces(t, cs, "after a rebuild", model)
}

// Every answer with a Grant says the width, and it changes only with the node's config: saying it
// again takes no lock, so it does not wait behind the verdicts.
//
// Mutation: the lock taken whether the width changed or not.
func TestAnUnchangedWidthTakesNoLock(t *testing.T) {
	asn := func(netip.Addr) uint32 { return 1 }
	cs, _ := newConns(newClock(), nil)
	cs.SetWidth(WidthCarrier, asn)
	cs.mu.Lock()
	defer cs.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		cs.SetWidth(WidthCarrier, asn)
	}()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("SetWidth waits for the table's lock with nothing to change")
	}
}

// A change is taken: of the width, and of a lookup where there was none.
//
// Mutation: the width alone compared.
func TestAChangedWidthIsTaken(t *testing.T) {
	cs, _ := newConns(newClock(), nil)
	cs.SetWidth(WidthCarrier, nil)
	cs.SetWidth(WidthCarrier, func(netip.Addr) uint32 { return 7 })
	if cs.asnOf == nil || cs.width != WidthCarrier {
		t.Fatal("the lookup was not taken")
	}
	cs.SetWidth(WidthPrefix24, cs.asnOf)
	if cs.width != WidthPrefix24 {
		t.Fatal("the width was not taken")
	}
	cs.SetWidth(WidthExact, nil)
	if cs.width != WidthExact || cs.asnOf != nil {
		t.Fatal("the way back was not taken")
	}
}
