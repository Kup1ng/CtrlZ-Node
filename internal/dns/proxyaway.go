package dns

// The stretch in which dns has no word from its proxy (p4b-proxy 4.4). An answer that names no
// address of ours is the site's own, which a device keeps for the site's TTL and so goes to the
// site directly long after the proxy is back. A start of dns and a restart of the proxy each
// make such a stretch of a second or so, so a Redirect is held on our address for a short grace
// in each, and the client is refused until the proxy listens. A proxy that stays away is past
// the grace: then the site does open directly, on a short TTL.

import (
	"context"
	"slices"
	"time"

	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
)

const (
	// proxyGrace is the most a Redirect is held on our address while the proxy has not said
	// that it listens: from the start of dns, and from when a proxy that listened went away.
	proxyGrace = 5 * time.Second
	// A proxy that goes away is given that grace at most lossGraces times in any lossWindow.
	// One that crashes in a loop would else renew it at every turn and its sites would never
	// open; so bound, they are held at most lossGraces*proxyGrace of every lossWindow. It is
	// two so that one restart (an upgrade, an operator's) is covered whenever it comes, also
	// soon after the proxy or dns started, which asking for a least time of listening would
	// not give.
	lossGraces = 2
	lossWindow = time.Minute
)

// lossTimes are when the last graces for a loss were given, the oldest first.
type lossTimes [lossGraces]time.Duration

// noLosses is the record when none has been given: each time is a whole window old.
func noLosses() (t lossTimes) {
	for i := range t {
		t[i] = -lossWindow
	}
	return t
}

func (g *Grants) elapsed() time.Duration { return g.h.steady().Sub(g.start) }

// proxyLink records a link to the proxy that came or went (up says which). Either way the
// proxy is not listening now, and one that was has just gone away. A link that comes while
// nothing listens belongs to the absence that is already running and starts nothing.
func (g *Grants) proxyLink(up bool) {
	g.proxyMu.Lock()
	defer g.proxyMu.Unlock()
	if g.Listening() {
		g.graceUntil = 0
		if now := g.elapsed(); now-g.graced[0] >= lossWindow {
			copy(g.graced[:], g.graced[1:])
			g.graced[lossGraces-1] = now
			g.graceUntil = now + proxyGrace
		}
	}
	g.listening.Store(false)
	g.linkUp.Store(up)
}

// proxySays records the `listening` of a state frame; cannot is that the frame says
// the last bind failed.
func (g *Grants) proxySays(listening, cannot bool) {
	g.proxyMu.Lock()
	defer g.proxyMu.Unlock()
	was := g.Listening()
	switch {
	case listening && !was:
		g.listening.Store(true)
		g.graceUntil = 0
	case !listening && (was || cannot):
		// The proxy cannot listen: a bind failed, the first one or that of a moved address
		// (on a live link nothing else stops it). So nothing is held for it.
		g.graceUntil = 0
		g.listening.Store(false)
	default:
		// Among these is the "not listening" the proxy sends right after a relink, before it
		// has its config, which says nothing about whether it can.
		g.listening.Store(listening)
	}
}

// mayNameOwn says a query that saw the proxy not listening may still give a Redirect our own
// address: the proxy has reported since, or it is still given the time to. The query's env
// holds what it saw at its start, and the proxy can report at any point after, during a
// lookup for one. Asking only whether the grace runs would take that proxy for one past it
// and give the client the site's own address at the moment the proxy came up. The two are
// read under proxyMu, so that they are of one moment.
func (g *Grants) mayNameOwn() bool {
	g.proxyMu.Lock()
	defer g.proxyMu.Unlock()
	return g.Listening() || g.elapsed() < g.graceUntil
}

// awaitsProxy says the one thing that keeps every address of ours out of an answer is that our
// proxy does not listen: the node has a PROXY_IP and there is no peer to name instead. A
// proxy_blocked PROXY_IP counts, because with no usable peer an answer still names it (4.4),
// so without the grace its Redirect goes direct like any other. A node with no PROXY_IP is
// not waiting for anything.
func awaitsProxy(s *sharedpolicy.SelfAddrs) bool {
	return s.ProxyDown && s.ProxyIP.IsValid() && !(s.PeerProxyIP.IsValid() && s.PeerProxyUsable)
}

// decide is decideByHealth with 4.4's rule for a proxy that does not listen and no peer to
// name: within the grace a Redirect is decided as if the proxy listened, so it gets our own
// address and its Grant, and after it the Bypass is short-lived. A Branded block is not held:
// it stays A 0.0.0.0, which blocks on any device and needs no proxy. d is as for
// decideByHealth.
func (h *Handler) decide(ctx context.Context, in *sharedpolicy.Input, stack *sharedpolicy.Stack, d *routed, r sharedpolicy.Resolver) {
	if h.grants == nil || !awaitsProxy(&d.env.Self) {
		h.decideByHealth(ctx, in, stack, d, r)
		return
	}
	// The two decisions of one query wait for one lookup, as the two passes of 6.5 do.
	once := &onceResolver{inner: r}
	env := *d.env
	env.Self.ProxyDown = false
	asListening := routed{env: &env}
	if h.grants.mayNameOwn() {
		// This one first: a Redirect then waits for no lookup of the true address.
		h.decideByHealth(ctx, in, stack, &asListening, once)
		if f := &asListening.final; !f.WantGrant || f.GrantKind != grant.KindBlockPage {
			*d = asListening
			return
		}
		h.decideByHealth(ctx, in, stack, d, once)
		return
	}
	h.decideByHealth(ctx, in, stack, d, once)
	// A location that left the set is a Bypass with an address or without one, and keeps the
	// site's TTL. Only the one that an address would have made a Redirect is cut short.
	if bypassedForLocation(&d.final) {
		h.decideByHealth(ctx, in, stack, &asListening, once)
		if redirectsToLocation(&asListening.final) {
			shortenBypass(&d.final)
		}
	}
}

// shortenBypass bounds a Bypass that is one only because no address of ours may be named: the
// device must come back to the rule soon, as after a down answer (downTTL). The SOA of a
// negative answer is cut with the rest, which bounds how long it is kept (RFC 2308). The
// records are copied: what the cache holds keeps its own TTL.
func shortenBypass(f *sharedpolicy.Final) {
	short := func(in []sharedpolicy.RR) []sharedpolicy.RR {
		out := slices.Clone(in)
		for i := range out {
			out[i].TTL = min(out[i].TTL, downTTL)
		}
		return out
	}
	f.Answer.Answer, f.Answer.Authority = short(f.Answer.Answer), short(f.Answer.Authority)
}

// redoAlone is the decision of a Grant that the peer does not hold: the peer is not usable for
// it, and where that leaves no address 4.4's rule of a proxy that does not listen applies as to
// a first decision. d.env becomes the env of the answer when the grace holds our address, so
// that the shaping after it sees the same addresses.
func (h *Handler) redoAlone(ctx context.Context, in *sharedpolicy.Input, stack *sharedpolicy.Stack, d *routed,
	kind uint8) sharedpolicy.Final {
	env := *d.env
	env.Self.PeerProxyUsable = false
	lost := kind == grant.KindRedirect && awaitsProxy(&env.Self)
	if lost && h.grants.mayNameOwn() {
		held := env
		held.Self.ProxyDown = false
		d.env = &held
		return sharedpolicy.Decide(ctx, in, stack, &held, d.look)
	}
	final := sharedpolicy.Decide(ctx, in, stack, &env, d.look)
	if lost && bypassedForLocation(&final) {
		shortenBypass(&final)
	}
	return final
}
