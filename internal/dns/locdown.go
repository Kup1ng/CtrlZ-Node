package dns

import (
	"context"
	"net/netip"
	"slices"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/locations"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
)

// This file is the DNS side of p4b-proxy 6.5: the owner's rule that a site whose chosen
// location is down does not open directly. The DNS answer of the Redirect is kept, with its
// Grant, and each connection goes to an exit when there is one and to our own page when
// there is none. A location that left the set stays the Bypass it was: nothing brings it
// back by itself, so a page that says "temporary" would be false.

// downTTL bounds the answer of a down location (6.5 item 4): soon after a change, Auto and
// Random choose again and the peer's address leaves or enters the answer. The return of the
// location itself waits for no TTL.
const downTTL = 30

// allUp is the second pass's view of the locations: every one is healthy and Auto takes the
// lowest wire id. The evaluator still applies the pair's bitmap, the rule's flag, the
// never-proxied names and the state of the proxy addresses, so only health is forgiven.
type allUp struct{}

func (allUp) Healthy(uint16) bool { return true }

func (allUp) Auto(cands []uint16) (uint16, bool) {
	if len(cands) == 0 {
		return 0, false
	}
	return slices.Min(cands), true
}

// routed is the decision of a query, or of a Domain Test.
type routed struct {
	final sharedpolicy.Final
	pre   sharedpolicy.PreResult
	// env is that of the pass that decided. The Put, its join test and the redo of a
	// refused or alone Grant take it, so that they judge the location as the decision did.
	// It is a pointer because it is the one part that goes to the heap: held by value it takes
	// the whole routed with it, some 2 KiB for every query (TestIdentifiedCacheHitAllocationCeiling).
	env *sharedpolicy.Env
	// look is the resolver those same three ask with. While a location is down it remembers
	// the answers of this query, so that a lookup that failed is not waited for again.
	look sharedpolicy.Resolver
	// real is the node's health as it is, which env.Locs is not in the second pass.
	real sharedpolicy.LocationView
	// down says final is a Redirect to a location with no healthy config on this node.
	down bool
}

// decideByHealth is steps 5 to 9 of SC 5.2 with 6.5 item 3; the query path and the Domain Test
// reach it through decide, which adds 4.4's rule for a proxy that does not listen.
//
// The first pass sees the real health. Only when it ends as a Bypass with
// location_unavailable does a second pass ask whether health was the only reason: when it
// then gives a Redirect to a location, that is the decision, marked with the flag. In logs
// and the Domain Test, `redirect` with the flag is "down, page shown" and `bypass` with it
// is "not in the set, opened directly".
//
// The second pass comes before any lookup wherever Pre alone can tell. A location is often
// down because the node's way out is down, and then a lookup hangs for seconds, the visitor's
// stub gives up before the page is offered, and a device with a second resolver goes to it
// and opens the site directly.
//
// The caller sets d.env and nothing else. The decision is written into d, which stays on the
// caller's stack: nothing here may keep the pointer.
func (h *Handler) decideByHealth(ctx context.Context, in *sharedpolicy.Input, stack *sharedpolicy.Stack, d *routed, r sharedpolicy.Resolver) {
	d.look, d.real = h.cfg.Resolver, d.env.Locs
	if h.grants == nil || everyUp(stack.PairLocs, d.env.Locs) {
		// Health cannot be why a decision loses its location, so there is nothing to add.
		d.final, d.pre = sharedpolicy.DecideWithPre(ctx, in, stack, d.env, r)
		return
	}
	// A failed or refused lookup is in no cache, so without this each pass would wait for it.
	once := &onceResolver{inner: r}
	d.look = once
	pre := sharedpolicy.Pre(in, stack, d.env)
	// With a CNAME walk or a destination rule the location is judged only after the lookup,
	// for a working Redirect too.
	early := !pre.Walk && !pre.Deferred && bypassedForLocation(&pre.Final)
	if early && h.downRoute(ctx, in, stack, d, once) {
		return
	}
	d.final, d.pre = sharedpolicy.DecideWithPre(ctx, in, stack, d.env, once)
	if !early && bypassedForLocation(&d.final) {
		h.downRoute(ctx, in, stack, d, once)
	}
}

// downRoute is the second pass. It returns false, and leaves d as it was, when health was not
// the only reason.
func (h *Handler) downRoute(ctx context.Context, in *sharedpolicy.Input, stack *sharedpolicy.Stack, d *routed, once *onceResolver) bool {
	env := *d.env
	env.Locs = allUp{}
	up := routed{env: &env, look: once, real: d.real, down: true}
	up.final, up.pre = sharedpolicy.DecideWithPre(ctx, in, stack, up.env, once)
	if !redirectsToLocation(&up.final) {
		return false
	}
	// Auto and Random would pick as if every location worked. A Grant that already names one of
	// them keeps it: its forward may be with the peer, where that location may well be up, and a
	// new pick would take the peer's address out of the answer and offer the Grant again.
	if t := up.final.Target; t == sharedpolicy.TargetAuto || t == sharedpolicy.TargetRandom {
		if loc, ok := h.grants.liveLocation(in.Name.Wire(), in.Src, in.EndpointID); ok && slices.Contains(up.final.Effective, loc) {
			up.final.Location = loc
		}
	}
	up.final.Flags |= sharedpolicy.FlagLocationUnavailable
	*d = up
	return true
}

// liveLocation is the location that the entry of (name, source) sends to, when a holder of
// this Endpoint is in it. What another Endpoint holds behind the same address is its own.
func (g *Grants) liveLocation(name []byte, src netip.Addr, ep [16]byte) (uint16, bool) {
	// The exact entry only, and not counted: this is no connection's lookup.
	hit, _, ok := g.table.Probe(src, 0, name, grant.WidthExact)
	if !ok || hit.Out.Kind != grant.KindRedirect ||
		!slices.ContainsFunc(hit.Holders, func(h grant.Holder) bool { return h.Endpoint == ep }) {
		return 0, false
	}
	return hit.Out.Location, true
}

// everyUp says no location of the pair is down on this node. It keeps a query of a healthy
// node at the one evaluation it has always been.
func everyUp(pair []uint64, view sharedpolicy.LocationView) bool {
	for id := 0; id < 64*len(pair); id++ {
		if locations.BitmapHas(pair, uint16(id)) && (view == nil || !view.Healthy(uint16(id))) {
			return false
		}
	}
	return true
}

func bypassedForLocation(f *sharedpolicy.Final) bool {
	return f.Action == sharedpolicy.ActionBypass && f.Flags&sharedpolicy.FlagLocationUnavailable != 0
}

// onceResolver asks each question of one query at most once. Only the query's own goroutine
// calls it, and the answers it hands out again are read, never written.
type onceResolver struct {
	inner sharedpolicy.Resolver
	asked []lookedUp
}

type lookedUp struct {
	name  string
	qtype uint16
	p     sharedpolicy.ResolveParams
	a     *sharedpolicy.TrueAnswer
	err   error
}

func (o *onceResolver) Lookup(ctx context.Context, n names.Name, qtype uint16, p sharedpolicy.ResolveParams) (*sharedpolicy.TrueAnswer, error) {
	name := string(n.Wire())
	for i := range o.asked {
		if q := &o.asked[i]; q.qtype == qtype && q.p == p && q.name == name {
			return q.a, q.err
		}
	}
	a, err := o.inner.Lookup(ctx, n, qtype, p)
	o.asked = append(o.asked, lookedUp{name: name, qtype: qtype, p: p, a: a, err: err})
	return a, err
}

// redirectsToLocation says the decision sends the client to a PROXY_IP for a location: the
// only decisions that health changes.
func redirectsToLocation(f *sharedpolicy.Final) bool {
	if f.Action != sharedpolicy.ActionRedirect {
		return false
	}
	switch f.Target {
	case sharedpolicy.TargetLocation, sharedpolicy.TargetAuto, sharedpolicy.TargetRandom:
		return true
	}
	return false
}

// peerTook says a down answer may name the peer alone (6.5 item 4): it confirmed its copy of the
// holder a moment ago. "It accepted once" is not enough: its Grants are memory, so a restart of
// its dns loses the copy without a word, and this answer would send every visit to a close with no
// byte. With our own address blocked no page can come from us, so an older acceptance is still the
// better chance there.
func (g *Grants) peerTook(res *grant.PutResult, self *sharedpolicy.SelfAddrs) bool {
	h := &res.Holder
	return !res.Alone && h.SentAt != 0 && (self.ProxyBlocked || g.table.PeerHolds(h))
}

// awaitPeer waits a moment for what the peer says to the forward this query queued, and reads the
// holder again. A device that asks seldom would otherwise find the acceptance old every time, get
// our page, and never reach the other node's exits although they serve the site. An answer that
// does not come in time leaves the holder as it was, and the client gets our own address.
func (g *Grants) awaitPeer(ctx context.Context, done <-chan struct{}, name []byte, src netip.Addr, res *grant.PutResult) {
	t := time.NewTimer(g.confirmFor)
	defer t.Stop()
	select {
	case <-done:
		g.table.Reload(name, src, &res.Holder)
		res.Alone = res.Holder.Alone
	case <-t.C:
	case <-ctx.Done():
	}
}

// downAddr is the one address of a down answer (6.5 item 4). The peer's, when the peer is
// usable and peerTook: its location was up when it confirmed, and if it went down since the
// peer shows the page itself. Our own otherwise, a new holder included. Never both: a client
// that picks the node with no copy of the Grant gets a close with no byte. When own proxy does
// not listen the peer's is the only address there is, as it is for a location that is up.
func downAddr(self *sharedpolicy.SelfAddrs, peerTook bool) netip.Addr {
	own := self.ProxyIP.IsValid() && !self.ProxyDown
	peer := self.PeerProxyIP.IsValid() && self.PeerProxyUsable
	if peer && (peerTook || !own) {
		return self.PeerProxyIP
	}
	return self.ProxyIP
}

// shapeDown cuts a down answer to downTTL and, for an A, to the one address of downAddr. The
// records are rebuilt: the evaluator's slices are not written into.
func shapeDown(f *sharedpolicy.Final, self *sharedpolicy.SelfAddrs, peerTook bool) {
	keep := downAddr(self, peerTook)
	var answer, authority []sharedpolicy.RR
	for _, rr := range f.Answer.Answer {
		if a, ok := rr.Addr(); ok && a != keep {
			continue
		}
		rr.TTL = min(rr.TTL, downTTL)
		answer = append(answer, rr)
	}
	for _, rr := range f.Answer.Authority {
		if rr.Type == sharedpolicy.TypeSOA {
			// The negative answers of AAAA and HTTPS are cached by the SOA's MINIMUM too.
			rr = sharedpolicy.SyntheticSOA(rr.Name, min(rr.TTL, downTTL))
		}
		rr.TTL = min(rr.TTL, downTTL)
		authority = append(authority, rr)
	}
	f.Answer.Answer, f.Answer.Authority = answer, authority
}
