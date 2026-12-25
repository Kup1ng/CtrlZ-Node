package dns

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	peerv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// hangUpstream is a name server that does not answer: a lookup ends when its context does, or
// when the test lets all of them go.
type hangUpstream struct {
	mu      sync.Mutex
	asked   []string
	release chan struct{}
}

func (h *hangUpstream) Lookup(ctx context.Context, n names.Name, _ uint16, _ sharedpolicy.ResolveParams) (*sharedpolicy.TrueAnswer, error) {
	h.mu.Lock()
	h.asked = append(h.asked, string(n.Wire()))
	h.mu.Unlock()
	select {
	case <-ctx.Done():
	case <-h.release:
	}
	return &sharedpolicy.TrueAnswer{RCode: sharedpolicy.RCodeServFail, Failed: true, Chain: []names.Name{n}}, nil
}

func (h *hangUpstream) names() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.asked...)
}

func within(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); !cond(); time.Sleep(2 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal(what)
		}
	}
}

// rejudged waits for the offers that a pass handed out to be judged.
func rejudged(t *testing.T, g *Grants) {
	t.Helper()
	within(t, "the offers judged again did not end", func() bool {
		g.mu.Lock()
		defer g.mu.Unlock()
		return len(g.judging) == 0
	})
}

// returns fails when f waits for something that the test has not let go.
func returns(t *testing.T, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal(what + " waits for another tenant's lookups")
	}
}

// acceptForward takes one forward as the newest one to arrive, as OnAgent numbers them.
func (g *Grants) acceptForward(b []byte, sender [16]byte) bool {
	return g.acceptForwardAt(b, sender, g.arrivals.Add(1))
}

// oneAccount makes Endpoint b one of a's account and gives it a's rules, so that both ask a
// name server for the same names.
func oneAccount(t *testing.T, g *Grants, a, b byte) {
	t.Helper()
	img := g.h.srv.Load().img
	ea, okA := img.ByEndpointID(eid(a))
	eb, okB := img.ByEndpointID(eid(b))
	if !okA || !okB {
		t.Fatal("setup: no such endpoint")
	}
	eb.Record.AccountHash, eb.Record.Base = ea.Record.AccountHash, ea.Record.Base
}

// pairForward is a forward of the pair node: the id tells the forwards of a test apart.
func pairForward(w *world, id int, ep byte, name string, seq uint64) []byte {
	gid := make([]byte, 16)
	gid[0], gid[1] = byte(id), byte(id>>8)
	e := make([]byte, 16)
	for i := range e {
		e[i] = ep
	}
	b, _ := proto.Marshal(&peerv1.GrantForward{GrantId: gid, EndpointId: e,
		SourcePrefix: append(srcLocal.AsSlice(), 32), NameWire: wn(name), Location: 5, GrantKind: 1,
		ExpiresAt: w.now().Add(time.Hour).Unix(), SenderConfigSeq: seq})
	return b
}

// 4.5: two tenants. The offers that waited for the image are judged beside the worker, so one
// tenant's name server that does not answer holds neither a pass, nor LinkUp, nor the other
// tenant's offer. It fails when redecide judges them itself (under passMu or not), when one
// account may take every place, when the places are counted for each Endpoint of an account and
// not for the account, when two offers of one holder are judged at once, and when an offer whose
// time has passed is still judged.
func TestOffersJudgedAgainDoNotWaitForAnotherTenant(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	g.redecideFor = time.Minute // only the test ends a lookup here
	killUpstream(w, g)          // the decisions at arrival fail at once
	peer := [16]byte(storetest.NodeID(1))
	// epDef's Default Rule stands beside another rule, so each of its decisions looks its
	// name up. P1's rule names the site and asks nothing.
	mine := []string{"a.example.com", "a.example.com", "b.example.com", "c.example.com", "d.example.com",
		"e.example.com", "f.example.com"}
	oneAccount(t, g, epDef, epGeo)
	for i, n := range mine {
		ep := byte(epDef) // the two offers of a.example.com are of one holder
		if i >= 2 && i%2 == 0 {
			ep = epGeo
		}
		g.acceptForward(pairForward(w, i, ep, n, 99), peer)
	}
	g.acceptForward(pairForward(w, 100, epP1, "pub.example.com", 99), peer)
	g.mu.Lock()
	if len(g.waiting) != len(mine)+1 {
		t.Fatalf("setup: %d waiting", len(g.waiting))
	}
	for i := range g.waiting {
		g.waiting[i].fwd.SenderConfigSeq = 7 // stands for the image that has caught up
	}
	g.mu.Unlock()
	hang := &hangUpstream{release: make(chan struct{})}
	w.h.cfg.Resolver = hang
	free := sync.OnceFunc(func() { close(hang.release) })
	t.Cleanup(func() { free(); rejudged(t, g) })

	long := func() bool {
		h, ok := g.Table().Lookup(srcLocal, 64500, wn("pub.example.com"), grant.WidthExact)
		return ok && h.Holders[0].Expires-w.now().Unix() > 60
	}
	if long() {
		t.Fatal("setup: the copy taken behind the image is short")
	}
	returns(t, "a pass", g.pass)
	returns(t, "the next pass", g.pass)
	returns(t, "LinkUp", func() { g.LinkUp(1, nil) })
	within(t, "the other tenant's offer is not judged", long)
	within(t, "the offers are not judged", func() bool { return len(hang.names()) >= redecideShare })
	time.Sleep(50 * time.Millisecond)
	got := hang.names()
	seen := map[string]bool{}
	for _, n := range got {
		seen[n] = true
	}
	if len(got) != redecideShare || len(seen) != redecideShare {
		t.Fatalf("one account has %d lookups for %d names at once", len(got), len(seen))
	}

	// The time of the newest offer passes before its turn: it is dropped, the others are judged.
	g.mu.Lock()
	if left := len(g.waiting); left != len(mine)-redecideShare {
		t.Fatalf("%d left waiting", left)
	}
	g.waiting[len(g.waiting)-1].until = g.h.steady()
	g.mu.Unlock()
	free()
	rejudged(t, g)
	g.mu.Lock()
	left := len(g.waiting)
	g.mu.Unlock()
	if n := len(hang.names()); left != 0 || n != len(mine)-1 {
		t.Fatalf("%d left waiting, %d lookups", left, n)
	}
}

// 4.5: two tenants while this node is behind. One account has a quarter of the list of offers
// that wait for the image, so what it makes the pair node send does not get another account's
// offer forgotten. It fails when the list is bounded by its length alone, when each Endpoint of an
// account has a share of its own, and when each Endpoint that the image does not know has one.
func TestWaitingOffersAreSharedByAccount(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	killUpstream(w, g)
	peer := [16]byte(storetest.NodeID(1))
	oneAccount(t, g, epDef, epGeo)
	sent := 0
	offer := func(ep byte, name string) {
		if sent%fwdRate == 0 {
			w.advance(time.Second) // under the receiving rate
		}
		sent++
		g.acceptForward(pairForward(w, sent, ep, name, 99), peer)
	}
	listed := func() int {
		g.mu.Lock()
		defer g.mu.Unlock()
		return len(g.waiting)
	}
	// Enough of one account to fill the whole list, over its two Endpoints.
	for i := range maxWaiting {
		ep := byte(epDef)
		if i%2 == 1 {
			ep = epGeo
		}
		offer(ep, "a"+itoa(i)+".example.com")
	}
	if n := listed(); n != waitShare {
		t.Fatalf("one account has %d offers in the list", n)
	}
	// Eight Endpoints that the image does not know: one share between them.
	for i := range maxWaiting {
		offer(byte(200+i%8), "u"+itoa(i)+".example.com")
	}
	if n := listed(); n != 2*waitShare {
		t.Fatalf("unknown Endpoints have %d offers in the list", n-waitShare)
	}
	offer(epP1, "pub.example.com")
	if n := listed(); n != 2*waitShare+1 {
		t.Fatalf("the other account's offer is not listed: %d waiting", n)
	}
	if got, _ := g.Table().Stats(); got["fwd_wait_full"] != 2*(maxWaiting-waitShare) {
		t.Fatalf("%d offers counted as left out", got["fwd_wait_full"])
	}

	g.mu.Lock()
	for i := range g.waiting {
		g.waiting[i].fwd.SenderConfigSeq = 7 // stands for the image that has caught up
	}
	g.mu.Unlock()
	g.pass()
	rejudged(t, g)
	h, ok := g.Table().Lookup(srcLocal, 64500, wn("pub.example.com"), grant.WidthExact)
	if !ok || h.Holders[0].Expires-w.now().Unix() <= 60 {
		t.Fatal("the other account's offer was not judged again")
	}
	if n := listed(); n != 0 {
		t.Fatalf("%d left waiting", n)
	}
}

// 4.5: the deadline of an offer judged again. It fails when its lookups are asked with no
// context of their own: a name server that does not answer then keeps the place.
func TestAnOfferJudgedAgainHasADeadline(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	g.redecideFor = 20 * time.Millisecond
	killUpstream(w, g)
	g.acceptForward(pairForward(w, 1, epDef, "a.example.com", 99), [16]byte(storetest.NodeID(1)))
	g.mu.Lock()
	g.waiting[0].fwd.SenderConfigSeq = 7
	g.mu.Unlock()
	hang := &hangUpstream{release: make(chan struct{})}
	w.h.cfg.Resolver = hang
	t.Cleanup(func() { close(hang.release) })
	g.pass()
	rejudged(t, g)
	if len(hang.names()) != 1 {
		t.Fatalf("%d lookups", len(hang.names()))
	}
}

// 4.5: two tenants on the way in. One account holds a part of the grant_in places only, so its
// forwards that hang on its name server do not get the other tenant's forward refused. It
// fails when the places are shared by nothing but their number, and when each Endpoint of an
// account has a share of its own.
func TestGrantInPlacesAreSharedByAccount(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	killUpstream(w, g)
	hang := &hangUpstream{release: make(chan struct{})}
	w.h.cfg.Resolver = hang
	free := sync.OnceFunc(func() { close(hang.release) })
	done := func() bool { return len(g.fsem) == 0 }
	t.Cleanup(func() { free(); within(t, "grant_in did not end", done) })
	peer := storetest.NodeID(1)
	in := func(b []byte) {
		g.OnAgent(&sock.Msg{Type: sock.TypeGrantIn, GrantIn: &sock.GrantIn{Forward: b, Sender: peer[:]}})
	}
	oneAccount(t, g, epDef, epGeo)
	for i := range cap(g.fsem) + 10 {
		ep := byte(epDef)
		if i%2 == 1 {
			ep = epGeo
		}
		in(pairForward(w, i, ep, "n"+itoa(i)+".example.com", 7))
	}
	if n := len(g.fsem); n != inShare {
		t.Fatalf("one account holds %d places", n)
	}
	in(pairForward(w, 1000, epP1, "pub.example.com", 7))
	within(t, "the other tenant's forward was not accepted", func() bool {
		_, ok := g.Table().Lookup(srcLocal, 64500, wn("pub.example.com"), grant.WidthExact)
		return ok
	})
	free()
	within(t, "grant_in did not end", done)
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.inBy) != 0 {
		t.Fatalf("places not given back: %v", g.inBy)
	}
}

// 4.5: an offer that waited for the image may be judged after a newer offer of its holder was
// taken and acknowledged. Refused then, it leaves the newer copy; accepted then, it does not put
// its older location back. It fails when Drop removes the holder whatever wrote it, when Put lets
// an older forward rewrite it, and when the forwards of grant_in are not numbered as they arrive.
func TestAnOfferJudgedAgainLeavesWhatANewerForwardWrote(t *testing.T) {
	for _, c := range []struct {
		what         string
		ep           byte
		name         string
		older, newer uint32
	}{
		// The rule of epDef names location 5 only; that of epAuto allows 5 and 6.
		{"older refused", epDef, "a.example.com", 6, 5},
		{"older accepted", epAuto, "pub.example.com", 5, 6},
	} {
		t.Run(c.what, func(t *testing.T) {
			w, g, _, _ := downWorld(t, bothLocations)
			killUpstream(w, g)
			peer := storetest.NodeID(1)
			in := func(b []byte) { // one forward of the pair node, taken and answered
				g.OnAgent(&sock.Msg{Type: sock.TypeGrantIn, GrantIn: &sock.GrantIn{Forward: b, Sender: peer[:]}})
				within(t, "grant_in did not end", func() bool { return len(g.fsem) == 0 })
			}
			location := func() uint32 {
				h, ok := g.Table().Lookup(srcLocal, 64500, wn(c.name), grant.WidthExact)
				if !ok {
					t.Fatal("the acknowledged copy is gone")
				}
				return uint32(h.Out.Location)
			}
			at := func(id int, location uint32, seq uint64) []byte {
				f := &peerv1.GrantForward{}
				if err := proto.Unmarshal(pairForward(w, id, c.ep, c.name, seq), f); err != nil {
					t.Fatal(err)
				}
				f.Location = location
				b, _ := proto.Marshal(f)
				return b
			}
			in(at(1, c.older, 99))
			g.mu.Lock()
			if len(g.waiting) != 1 {
				t.Fatalf("setup: %d waiting", len(g.waiting))
			}
			g.waiting[0].accepted = true // the image that was behind took it
			g.waiting[0].fwd.SenderConfigSeq = 7
			g.mu.Unlock()
			// The newer forward, at a seq this image has.
			in(at(2, c.newer, 7))
			if got := location(); got != c.newer {
				t.Fatalf("setup: the newer forward left location %d", got)
			}
			g.pass()
			rejudged(t, g)
			if got := location(); got != c.newer {
				t.Fatalf("the older offer moved the newer copy to location %d", got)
			}
		})
	}
}
