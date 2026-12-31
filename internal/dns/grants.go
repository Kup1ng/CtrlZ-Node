package dns

import (
	"context"
	"crypto/sha256"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/cache"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/pairid"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

// This file is the dns side of P4b's Grants (p4b-proxy 4, 5.3): the glue between the
// query path, the Grant table (internal/grant) and the proxy's link (internal/link,
// for which *Grants is the Backend). The table decides nothing about DNS; this file
// turns a decision into a Put, a lookup into a verdict, and the image into ends.

// ProxyOptions switch the proxy's Grants on. A Handler built without them is the
// node of P4: no Grant is written and the proxy has nothing to ask.
type ProxyOptions struct {
	// Limits are the numbers of 12; the zero value takes grant.DefaultLimits.
	Limits grant.Limits
	// Send queues a message for the agent (grant_res, grant_out, proxy_state). It
	// never blocks and says whether the message was queued.
	Send func(*sock.Msg) bool
	// Facts reads what the node's config says.
	Facts func() ProxyFacts
	// End tells the proxy to close connections (the link server's End).
	End func(ids []uint64, socks []string) bool
}

// ProxyFacts are the node's own facts that Grants read at each use.
type ProxyFacts struct {
	Self      [16]byte   // this node's id
	ProxyBind netip.Addr // proxy_bind_ip, the address the proxy listens on
	DNSBind   netip.Addr // dns_bind_ip
	Width     grant.Width
	// PeerDown says this node's own probe of the peer is down (SC 7).
	PeerDown func(node [16]byte) bool
}

// Grants is the Grant side of a Handler.
type Grants struct {
	h     *Handler
	o     ProxyOptions
	lim   grant.Limits
	table *grant.Table
	conns *grant.Conns
	fwd   *grant.FwdQueue
	start time.Time // on the steady clock

	locs atomic.Pointer[locView]

	// pairMu orders the reads of the served image's pair peer (imagePair).
	pairMu sync.Mutex

	linkUp    atomic.Bool
	listening atomic.Bool // what the proxy last said, false while the link is down
	pxOpen    atomic.Uint32
	// The grace of a proxy that is not there (proxyaway.go). proxyMu orders the changes of the
	// three above and guards these two: graceUntil is when the grace of the present absence
	// ends (0: it has none), since start, and graced when the last graces for a loss were given.
	proxyMu    sync.Mutex
	graceUntil time.Duration
	graced     lossTimes

	passMu sync.Mutex
	// lastPass is when the last pass began, in nanoseconds of the steady clock since
	// start. Not hub time and not Unix seconds: after a panel clock set back, the
	// periodic pass and the one for a new image would wait for the old time to return.
	lastPass atomic.Int64
	// kick asks for a pass of the image (at most once in 5 s, 4.6); kickNow is for a
	// revocation, which ends Grants when dns gets it.
	kick    chan struct{}
	kickNow chan struct{}

	// confirmFor bounds the wait of a query for the peer's word on a down answer (awaitPeer).
	confirmFor time.Duration

	// redecideFor bounds the lookups of one offer judged again.
	redecideFor time.Duration

	mu      sync.Mutex
	noA     noAMarks
	aWaits  map[[16]byte]int
	refused map[string]uint64
	waiting []waitFwd
	// The places of 4.5 that are taken: of grant_in by account, and of the offers judged
	// again by holder and by account.
	inBy      map[[16]byte]int
	judging   map[holderKey]bool
	judgingBy map[[16]byte]int
	inSec     int64
	inN       int
	stateAt   time.Time
	stateKey  string

	// warm holds the places of warmA, and warmBy how many of them each account has (under mu).
	warm   chan struct{}
	warmBy map[account.ID]int
	fsem   chan struct{}
	// arrivals numbers the forwards of the pair node (grant.Holder.Arrived).
	arrivals atomic.Uint64
}

func newGrants(h *Handler, o ProxyOptions) *Grants {
	if o.Limits == (grant.Limits{}) {
		o.Limits = grant.DefaultLimits()
	}
	g := &Grants{h: h, o: o, lim: o.Limits, start: h.steady(), kick: make(chan struct{}, 1), kickNow: make(chan struct{}, 1),
		aWaits: map[[16]byte]int{}, refused: map[string]uint64{},
		warm: make(chan struct{}, 64), warmBy: map[account.ID]int{}, fsem: make(chan struct{}, 256), confirmFor: confirmWait,
		inBy: map[[16]byte]int{}, judging: map[holderKey]bool{}, judgingBy: map[[16]byte]int{}, redecideFor: redecideWait}
	g.table = grant.NewTable(o.Limits, h.steady)
	g.conns = grant.NewConns(o.Limits, h.steady, g.table.Count)
	g.fwd = grant.NewFwdQueue(o.Limits)
	g.lastPass.Store(int64(-passEvery)) // no pass yet: the first image is judged at once
	// The Grants are made just before dns opens its listeners, and the proxy cannot have
	// linked yet: the first absence begins here.
	g.graceUntil, g.graced = proxyGrace, noLosses()
	return g
}

// Grants returns the Grant side of the handler, nil for a node with no proxy.
func (h *Handler) Grants() *Grants { return h.grants }

// Table and Conns are for tests and the stats of the node.
func (g *Grants) Table() *grant.Table { return g.table }
func (g *Grants) Conns() *grant.Conns { return g.conns }

func (g *Grants) facts() ProxyFacts {
	if g.o.Facts == nil {
		return ProxyFacts{}
	}
	return g.o.Facts()
}

func (g *Grants) send(m *sock.Msg) bool { return g.o.Send != nil && g.o.Send(m) }

func (g *Grants) end(ids []uint64, socks []string) {
	if g.o.End != nil {
		g.o.End(ids, socks)
	}
}

// Listening is the proxy's state as dns knows it: false while the link is down. It
// is what the evaluator reads as ProxyDown (4.4).
func (g *Grants) Listening() bool { return g.linkUp.Load() && g.listening.Load() }

// ---- the query side: Put

func accountOf(rec *policyv1.EndpointRecord, ep [16]byte) [16]byte {
	if len(rec.GetAccountHash()) == 16 {
		return [16]byte(rec.AccountHash)
	}
	return ep
}

func identOf(rec *policyv1.EndpointRecord) (id [16]byte) {
	h := sha256.New()
	h.Write(rec.RidHash)
	h.Write(rec.DohTokenHash)
	copy(id[:], h.Sum(nil))
	return id
}

// holderFor builds the holder of a decision (4.1). The client is kept only when the
// record has a ClientRecord of it, so a device that names any label does not make a
// holder of its own.
func holderFor(st *epState, f *sharedpolicy.Final, claim [16]byte, client, origin [16]byte) grant.Holder {
	rec := st.rec
	h := grant.Holder{Endpoint: st.id, Origin: origin, Ident: identOf(rec), Claim: claim,
		Account: accountOf(rec, st.id), Open: !rec.RequireAuthorizedIps, Widenable: f.Widenable}
	if client != ([16]byte{}) {
		for _, c := range rec.Clients {
			if len(c.ClientHash) == 16 && [16]byte(c.ClientHash) == client {
				h.Client = client
				break
			}
		}
	}
	switch f.Target {
	case sharedpolicy.TargetAuto:
		h.Pick, h.Set = grant.PickAuto, f.Effective
	case sharedpolicy.TargetRandom:
		h.Pick, h.Set = grant.PickRandom, f.Effective
	}
	return h
}

// ruleSet is Holder.Set: what the rule of an Auto or Random decision draws from with health left
// out. Final.Effective holds the healthy ones alone, so while any location of the pair is down the
// decision is asked once more as if every one were up. A set taken during an outage would
// otherwise keep the entry on a location that dies later, though the holder's rule has the one
// that came back.
func (g *Grants) ruleSet(ctx context.Context, in *sharedpolicy.Input, stack *sharedpolicy.Stack, env *sharedpolicy.Env,
	r sharedpolicy.Resolver, f *sharedpolicy.Final) []uint16 {
	if f.Target != sharedpolicy.TargetAuto && f.Target != sharedpolicy.TargetRandom {
		return nil
	}
	if everyUp(stack.PairLocs, env.Locs) {
		return f.Effective
	}
	e := *env
	e.Locs = allUp{}
	up := sharedpolicy.Decide(ctx, in, stack, &e, r)
	return up.Effective
}

func outcomeOf(f *sharedpolicy.Final) grant.Outcome {
	o := grant.Outcome{Kind: f.GrantKind, Dial: string(f.DialHost.Wire())}
	if f.GrantKind == grant.KindRedirect {
		o.Location = f.Location
	} else {
		o.Page = f.PageHash
	}
	return o
}

func dialName(o grant.Outcome) names.Name {
	if o.Dial == "" {
		return names.Name{}
	}
	n, _ := names.FromCanonicalWire([]byte(o.Dial))
	return n
}

// unsafe is R9 at Grant creation (4.2 step 1), for a kind 1 holder: the name to dial
// is a single label or under a private suffix, or the cache holds an A of it that is
// neither public nor injected.
func (g *Grants) unsafe(dial names.Name, p sharedpolicy.ResolveParams) bool {
	if !cache.PublicName(dial) {
		return true
	}
	if g.h.cfg.CachedA == nil {
		return false
	}
	variants := []sharedpolicy.ResolveParams{p}
	if p != (sharedpolicy.ResolveParams{}) {
		variants = append(variants, sharedpolicy.ResolveParams{})
	}
	for _, v := range variants {
		if addrs, ok := g.h.cfg.CachedA(dial, v); ok && badAddrs(addrs) {
			return true
		}
	}
	return false
}

// carried says whether a verdict and a serve frame can carry both names of a Grant, of either
// kind: the one asked for, which the proxy's lookup and a page's frame carry, and the one to dial
// (p4b-proxy 4.2, the host rule).
func carried(asked, dial names.Name) bool {
	return sock.HostName(asked.String()) && sock.HostName(dial.String())
}

// refusedName says 4.2 step 1 refuses an outcome for its names: the host rule for either kind and
// R9 for a Redirect. The Put and the domain test, which makes no Put, both ask here, so that a
// test never shows our address for a name that a query gets nothing of ours for.
func (g *Grants) refusedName(qn names.Name, out grant.Outcome, p sharedpolicy.ResolveParams) bool {
	dial := qn
	if out.Kind == grant.KindRedirect {
		dial = dialOrName(qn, out)
	}
	return !carried(qn, dial) || out.Kind == grant.KindRedirect && g.unsafe(dial, p)
}

// badAddrs: an address that is neither public nor injected (10.10.34.0/24 is what
// the national filter injects, and such a name goes to the exit, 15.2).
func badAddrs(addrs []netip.Addr) bool {
	for _, a := range addrs {
		if c := netclass.ClassOf(a); c != netclass.Public && c != netclass.Injected {
			return true
		}
	}
	return false
}

// putCall is what a Put takes from a query.
type putCall struct {
	req    *listen.Request
	id     *ident
	qn     names.Name
	in     *sharedpolicy.Input
	stack  *sharedpolicy.Stack
	env    *sharedpolicy.Env
	real   sharedpolicy.LocationView // the node's health as it is (routed.real)
	look   sharedpolicy.Resolver     // the decision's own (routed.look)
	final  *sharedpolicy.Final
	params sharedpolicy.ResolveParams
	sv     *Serving
}

// put is steps 7 and 9 of SC 5.2: it runs before the answer is sent and returns the
// verdict of the table.
func (g *Grants) put(ctx context.Context, c *putCall) grant.PutResult {
	src := c.req.Source.Addr().Unmap()
	f := c.final
	out := outcomeOf(f)
	if g.grantsRevoked(c.sv, c.id.st.id) {
		g.table.Count("refused_" + ReasonRevoked)
		return grant.PutResult{Verdict: grant.Refused, Reason: ReasonRevoked}
	}
	if g.refusedName(c.qn, out, c.params) {
		g.table.Count("refused_" + grant.ReasonUnsafe)
		return grant.PutResult{Verdict: grant.Refused, Reason: grant.ReasonUnsafe}
	}
	var claim [16]byte
	if c.id.claim != nil {
		claim = c.id.claim.ID
	}
	st := c.id.st
	h := holderFor(st, f, claim, c.id.stackClient(), [16]byte{})
	h.Set = g.ruleSet(ctx, c.in, c.stack, c.env, c.look, f)
	req := &grant.PutReq{
		Name: c.qn.Wire(), Source: src, ASN: g.asn(src), Out: out, Holder: h, Validated: c.req.Validated,
		EndpointCap: int(st.rec.GrantCap), Privileged: c.id.claim != nil || inAny(st.authorized, src),
		Joins: g.joinsHere(c.in, c.stack, c.env, c.look),
		// The env of a down decision calls every location up, so only a decision that has a healthy
		// location of its own ever moves an entry.
		Dead: func(loc uint16) bool { return down(c.env, loc) },
	}
	// The answer may name a usable peer alone for a location that is down here, and for any location
	// while our own proxy does not listen or our proxy address is blocked: only then is the peer's
	// copy worth asking about.
	onPeer := func(loc uint16) bool {
		s := &c.env.Self
		return s.PeerProxyUsable && (s.ProxyDown || s.ProxyBlocked || c.real == nil || !c.real.Healthy(loc))
	}
	req.Confirm = onPeer
	res := g.table.Put(req)
	if res.Verdict != grant.Ok {
		return res
	}
	if out.Kind == grant.KindRedirect {
		g.warmA(dialOrName(c.qn, out), accountOf(c.id.st.rec, c.id.st.id))
	}
	if res.Offer {
		// The stored outcome, not this query's own decision: a holder that joined a live
		// outcome must not hand the peer another one (4.2).
		done := g.offer(c.sv, st, src, &c.qn, &res)
		// Only where the answer turns on it: the holder was accepted once, the acceptance is too
		// old to be believed, and our own address could show a page instead.
		self := &c.env.Self
		if done != nil && out.Kind == grant.KindRedirect && res.Out.Kind == grant.KindRedirect && onPeer(res.Out.Location) &&
			!self.ProxyDown && !self.ProxyBlocked && !res.Alone && res.Holder.SentAt != 0 && !g.table.PeerHolds(&res.Holder) {
			g.awaitPeer(ctx, done, c.qn.Wire(), src, &res)
		}
	}
	return res
}

// ReasonRevoked is the refusal of a Put for an Endpoint whose Grants a revocation
// ends while it is in force (4.6): no holder is written that the next pass would
// remove, so the proxy cannot admit a connection on it in between.
const ReasonRevoked = "revoked"

// grantsRevoked says an Endpoint or grants_by_endpoint revocation is in force.
func (g *Grants) grantsRevoked(sv *Serving, ep [16]byte) bool {
	applied, now := sv.img.Seq(), g.h.now()
	return g.h.rev.acts(policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT, ep, applied, now) ||
		g.h.rev.acts(policyv1.RevocationKind_REVOCATION_KIND_GRANTS_BY_ENDPOINT, ep, applied, now)
}

func dialOrName(qn names.Name, o grant.Outcome) names.Name {
	if o.Dial != "" {
		return dialName(o)
	}
	return qn
}

// down says a location has no usable exit in the view a decision was made with.
func down(env *sharedpolicy.Env, loc uint16) bool { return env.Locs == nil || !env.Locs.Healthy(loc) }

// joinsHere is joins for a query of this node. A live location that is down here is judged as if
// every location were up (p4b-proxy 6.5 item 3): a holder whose own rule has it joins, and its
// connections get the page. With the real health the Put is refused and the query is answered with
// the true address, so that one holder's rule for a dead location would send every device behind
// the same address to the site directly. The receiver of a forward keeps the real health (joins).
func (g *Grants) joinsHere(in *sharedpolicy.Input, stack *sharedpolicy.Stack, env *sharedpolicy.Env,
	r sharedpolicy.Resolver) func(grant.Outcome) bool {
	return func(live grant.Outcome) bool {
		e := *env
		if live.Kind == grant.KindRedirect && down(env, live.Location) {
			e.Locs = allUp{}
		}
		return g.joins(in, stack, &e, r)(live)
	}
}

// joins is the test of SC 10.3 with the live outcome as the offer: the holder's own
// decision, run again, must allow it.
func (g *Grants) joins(in *sharedpolicy.Input, stack *sharedpolicy.Stack, env *sharedpolicy.Env, r sharedpolicy.Resolver) func(grant.Outcome) bool {
	return func(live grant.Outcome) bool {
		offer := sharedpolicy.GrantOffer{Kind: live.Kind, Location: live.Location, DialHost: dialName(live)}
		f, ok := sharedpolicy.AcceptGrant(in, stack, env, r, offer)
		if ok && live.Kind == grant.KindBlockPage {
			ok = f.PageHash == live.Page // a Branded block joins only the same page
		}
		return ok
	}
}

func (g *Grants) asn(a netip.Addr) uint32 {
	if g.h.cfg.Geo == nil {
		return 0
	}
	return g.h.cfg.Geo.ASN(a)
}

// warmPerAccount is the most of the 64 background lookups of one account: a fixed number and not
// a share of what is free, because a lookup lasts up to 2 s and an account that filled the pool
// while it was alone would still hold it when another comes (T404-SEC-3).
const warmPerAccount = 8

// warmA starts the background A lookup of a new kind 1 holder's dial name, so 5.3 finds it in
// the cache. Bounded: at most 64 run at once, and at most 8 of one account; one that finds no
// place is not made and is counted.
func (g *Grants) warmA(n names.Name, acct account.ID) {
	if g.h.cfg.Resolver == nil {
		return
	}
	if !g.warmPlace(acct) {
		g.table.Count("warm_skipped")
		return
	}
	go func() {
		defer g.warmDone(acct)
		// The name is the holder's, so its account's share of the streams is what the
		// lookup spends.
		ctx, cancel := context.WithTimeout(account.With(context.Background(), acct), 2*time.Second)
		defer cancel()
		_, _ = g.h.cfg.Resolver.Lookup(ctx, n, sharedpolicy.TypeA, sharedpolicy.ResolveParams{})
	}()
}

// warmPlace takes a place of warmA for the account, false when it or the node has none.
func (g *Grants) warmPlace(acct account.ID) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.warmBy[acct] >= warmPerAccount {
		return false
	}
	select {
	case g.warm <- struct{}{}:
	default:
		return false
	}
	g.warmBy[acct]++
	return true
}

// warmDone gives the place back. The account's count goes first, so an empty channel means no
// lookup is running.
func (g *Grants) warmDone(acct account.ID) {
	g.mu.Lock()
	if g.warmBy[acct]--; g.warmBy[acct] <= 0 {
		delete(g.warmBy, acct)
	}
	g.mu.Unlock()
	<-g.warm
}

// ---- the proxy side: verdicts (5.3)

const (
	putWait   = 200 * time.Millisecond // 4.3 step 3
	aWait     = 300 * time.Millisecond // 5.3
	aRetry    = 60 * time.Second
	aWaitsEp  = 64
	maxTarget = sock.MaxTargets

	// confirmWait is the same order as putWait: the pair nodes are a few ms apart, and the
	// forward leaves with the next tick of Run.
	confirmWait = 200 * time.Millisecond // 6.5 item 4
)

// Source is the pool question of 5.4: does the source have a live entry.
func (g *Grants) Source(src netip.Addr) bool {
	return g.table.Known(src, g.asn(src), g.facts().Width)
}

func none() *sock.LinkVerdict { return &sock.LinkVerdict{Kind: sock.VerdictNone} }

// Lookup is the verdict of one connection (4.3, 5.3).
func (g *Grants) Lookup(ctx context.Context, id uint64, src netip.Addr, wire []byte, port uint16) *sock.LinkVerdict {
	// The generation is read before anything else and ctx is checked after it: a
	// lookup of a proxy session that has been replaced either sees its ctx cancelled
	// or carries the old generation, and in both cases charges nothing into the table
	// the new session's open list built (grant.Conns.AdmitAt).
	gen := g.conns.Gen()
	width := g.facts().Width
	g.conns.SetWidth(width, g.asn)
	asn := g.asn(src)
	probe := func() (hit grant.Hit, y grant.Tally, ok bool) { return g.table.Probe(src, asn, wire, width) }
	hit, y, ok := probe()
	if !ok {
		// A Put may be a moment behind the proxy's lookup: the device asked DNS and
		// connected at once. Wait for that exact key; the wait looks once more after it
		// is registered, so a Put that landed since the miss is not lost, and again when
		// it is signalled.
		signalled := g.table.Wait(ctx, wire, src, putWait, func() bool {
			hit, y, ok = probe()
			return ok
		})
		if signalled && !ok {
			hit, y, ok = probe()
		}
	}
	// Counted once, as what the connection finally found (4.3).
	g.table.Record(asn, y)
	if !ok {
		g.table.Count("lookup_none")
		return none()
	}
	if len(hit.Holders) == 0 || ctx.Err() != nil {
		return none()
	}
	if hit.Out.Kind == grant.KindBlockPage {
		return g.blockVerdict(gen, id, src, hit)
	}
	return g.proxyVerdict(ctx, gen, id, src, wire, port, hit)
}

func (g *Grants) blockVerdict(gen, id uint64, src netip.Addr, hit grant.Hit) *sock.LinkVerdict {
	cn, _, why := g.conns.AdmitAt(gen, id, src, hit, nil, "")
	if why != "" {
		return none()
	}
	nh := hit.Holders[0]
	v := &sock.LinkVerdict{Kind: sock.VerdictBlock, Tag: cn.Tag(sock.MaxTag), Endpoint: nh.Endpoint[:], Account: nh.Account[:]}
	// After a restart a device may still hold the answer of another tenant whose Grant
	// the restart removed, so for MaxProxyTTL ctrlz-block serves our default page (4.1).
	if hit.Out.Page != ([32]byte{}) && g.h.steady().Sub(g.start) >= grant.MaxProxyTTL*time.Second {
		v.PageHash = hit.Out.Page[:]
	}
	return v
}

// downVerdict gives a connection whose location has no usable exit to ctrlz-block for our own
// page (p4b-proxy 6.5 item 5). Its Grant stays an ordinary kind 1 Grant, so the next connection
// after the location returns goes to an exit with no new query. The connection itself is a kind 2
// one to the table and to a restart of dns: it counts under the caps of 12 for block pages and
// never in an exit's pool, and over them it gets no verdict. No SOCKS address is in the answer,
// so nothing leaves the node for it.
func (g *Grants) downVerdict(gen, id uint64, src netip.Addr, hit grant.Hit) *sock.LinkVerdict {
	g.table.Count("no_location")
	page := hit
	page.Out.Kind, page.Out.Page, page.Down = grant.KindBlockPage, [32]byte{}, true
	cn, _, why := g.conns.AdmitAt(gen, id, src, page, nil, "")
	if why != "" {
		return none()
	}
	g.table.Count("down_page")
	// The newest holder's account signs the leaf: a device of another account on a shared entry
	// gets a certificate warning, and no page of any tenant is named.
	nh := hit.Holders[0]
	return &sock.LinkVerdict{Kind: sock.VerdictBlock, Tag: cn.Tag(sock.MaxTag), Endpoint: nh.Endpoint[:], Account: nh.Account[:], Down: true}
}

type target struct{ socks, host, exit string }

func (g *Grants) proxyVerdict(ctx context.Context, gen, id uint64, src netip.Addr, wire []byte, port uint16, hit grant.Hit) *sock.LinkVerdict {
	name, err := names.FromCanonicalWire(wire)
	if err != nil {
		return none()
	}
	// The backend check of D42 for an old or forged Grant: step 4 of 5.2 repeats the
	// TLD rule in the other process.
	if g.h.cfg.NeverProxied(name) {
		g.table.Count("never_proxied")
		return none()
	}
	dial := dialOrName(name, hit.Out)
	if !cache.PublicName(dial) {
		g.table.Count("unsafe")
		return none()
	}
	// The checks of the name and its address come before the location is looked at, so that a name
	// that must not be dialled gets no verdict whether the location is up or down.
	lv := g.locs.Load()
	nh := hit.Holders[0]
	addrs, answered, gated, busy := g.dialAddrs(ctx, dial, nh.Endpoint)
	if ctx.Err() != nil {
		return none() // the session of this lookup ended while it waited
	}
	if gated {
		// The Sanity Gate refused the answer for a class other than injected (private,
		// loopback, CGNAT): the name must not be dialled, by address or by name (R9, 5.3).
		g.table.Count("unsafe")
		return none()
	}
	if busy {
		// No lookup was tried. That is not "the resolver did not answer": a tenant that fills
		// its own 64 waits must not make its other names leave by name instead of by the
		// checked Iranian address (5.3), so the connection gets no verdict and retries.
		g.table.Count("a_wait_cap")
		return none()
	}
	if answered && badAddrs(addrs) {
		g.table.Count("unsafe")
		return none()
	}
	var cands []target
	iranian := false
	if answered && g.h.cfg.Geo != nil {
		for _, a := range addrs {
			if g.h.cfg.Geo.Country(a) == [2]byte{'I', 'R'} {
				// The only target is the direct inbound with this numeric address, so the
				// address that was checked is the address that is dialled. Not refused, whatever
				// the health of the location; with no usable direct inbound it gets the page.
				iranian = true
				if lv.usable() && lv.direct != "" {
					cands = []target{{lv.direct, a.String(), grant.DirectExit}}
				}
				break
			}
		}
	}
	if !iranian {
		// The Put applies the same rule (carried). This one is for a Grant that a node of the
		// release before forwarded.
		host := dial.String()
		if !sock.HostName(host) {
			g.table.Count("bad_host")
			return none()
		}
		for _, c := range lv.targets(hit.Out.Location, nh.Pick == grant.PickRandom, nh.Endpoint, wire, g.h.now().Unix(), maxTarget) {
			cands = append(cands, target{c.socks, host, c.exit})
		}
	}
	if len(cands) == 0 {
		// No list yet, the guard off, or no healthy config: the location is down, not full.
		// A lack of room, judged below, stays no verdict.
		return g.downVerdict(gen, id, src, hit)
	}
	exits := make([]string, len(cands))
	for i := range cands {
		exits[i] = cands[i].exit
	}
	hit.Cleartext = port == 80
	cn, rooms, why := g.conns.AdmitAt(gen, id, src, hit, exits, cands[0].socks)
	if why != "" {
		return none()
	}
	// The connection is charged to the first target with room; it starts there.
	first := cands[rooms[0]].socks
	if g.conns.PlacedAt(gen, id, first) {
		// The exit key of the first target moved while the lookup waited and its pool is full:
		// the connection is already out of the table (counted as moved_exit_open), so it gets
		// no verdict.
		return none()
	}
	// The list is read again now that the connection is charged (T-404-proxy-grant-3): the wait
	// for the A record may have let a newer list remove the exit after that list had looked at the
	// open connections. OnLocations stores the list and then looks, so one of the two sees the other.
	now := g.locs.Load()
	if !now.serves(first, hit.Out.Location) {
		g.conns.Drop(gen, id)
		g.table.Count("exit_gone")
		return none()
	}
	v := &sock.LinkVerdict{Kind: sock.VerdictProxy, Tag: cn.Tag(sock.MaxTag)}
	for _, i := range rooms {
		if now.serves(cands[i].socks, hit.Out.Location) {
			v.Targets = append(v.Targets, sock.Target{Socks: cands[i].socks, Host: cands[i].host, Port: port})
		}
	}
	return v
}

// dialAddrs reads the A of the host to dial from the shared cache, or waits up to
// 300 ms for a lookup through the identified resolver. A name with no answer in that
// time goes to the location, and its account asks it again in 60 s at the earliest. A waits
// of one Endpoint are at most 64 (12); over that cap, or with the lookup turned away for its
// account's share of the streams, nothing was asked of the name, which is no verdict and no
// mark (busy), not a name that went unanswered.
//
// gated says the Sanity Gate refused the answer for a class other than injected, now
// or at the lookup 60 s ago that the name is remembered for: the verdict is none (5.3).
func (g *Grants) dialAddrs(ctx context.Context, dial names.Name, ep [16]byte) (addrs []netip.Addr, answered, gated, busy bool) {
	p := sharedpolicy.ResolveParams{}
	if g.h.cfg.CachedA != nil {
		if a, ok := g.h.cfg.CachedA(dial, p); ok {
			return a, true, false, false
		}
	}
	if g.h.cfg.Resolver == nil {
		return nil, false, false, false
	}
	key := string(dial.Wire())
	acct := accountOfForward(g.h.srv.Load(), ep[:])
	now := g.h.steady()
	g.mu.Lock()
	if m, bad := g.noA.get(acct, key); bad && now.Sub(m.at) < aRetry {
		g.mu.Unlock()
		if m.gated {
			return nil, false, true, false
		}
		// The mark may have been written while the 300 ms lookup was still running and
		// the Gate refused its answer a moment later: ask again, and remember it.
		gated = g.gateRefused(dial)
		if gated {
			g.mu.Lock()
			if cur, ok := g.noA.get(acct, key); ok && cur.at.Equal(m.at) {
				cur.gated = true
				g.noA.put(acct, key, cur)
			}
			g.mu.Unlock()
		}
		return nil, false, gated, false
	}
	if g.aWaits[ep] >= aWaitsEp {
		g.mu.Unlock()
		// Too many waits to start another, but the Gate's last word on the name still
		// decides whether it may be dialled at all (5.3).
		return nil, false, g.gateRefused(dial), true
	}
	g.aWaits[ep]++
	g.mu.Unlock()
	actx := account.WithSource(account.With(ctx, acct), account.Source{Endpoint: ep})
	cctx, cancel := context.WithTimeout(actx, aWait)
	ans, turned, err := g.lookupDial(cctx, dial, p)
	cancel()
	g.mu.Lock()
	if g.aWaits[ep]--; g.aWaits[ep] <= 0 {
		delete(g.aWaits, ep)
	}
	if ctx.Err() != nil {
		// The caller went away, which says nothing of the name: no mark, no answer.
		g.mu.Unlock()
		return nil, false, false, false
	}
	if turned {
		g.mu.Unlock()
		return nil, false, g.gateRefused(dial), true
	}
	failed := true
	if err == nil && ans != nil && !ans.Failed {
		failed = false
		for i := range ans.Answer {
			if a, ok := ans.Answer[i].Addr(); ok {
				addrs = append(addrs, a)
			}
		}
	}
	if len(addrs) == 0 {
		if failed {
			gated = g.gateRefused(dial)
		}
		g.noA.put(acct, key, noAMark{at: now, gated: gated})
	}
	g.mu.Unlock()
	return addrs, len(addrs) > 0, gated, false
}

// gateRefused says the Sanity Gate's last refusal of the name was for a class other
// than injected (private, loopback, CGNAT).
func (g *Grants) gateRefused(dial names.Name) bool {
	if g.h.cfg.GateClass == nil {
		return false
	}
	c, ok := g.h.cfg.GateClass(dial)
	return ok && c != netclass.Injected
}

// lookupDial is the lookup of dialAddrs; turned says it was turned away for its account's share
// of the upstream's streams (policy.Resolver.LookupTurned).
func (g *Grants) lookupDial(ctx context.Context, n names.Name, p sharedpolicy.ResolveParams) (
	a *sharedpolicy.TrueAnswer, turned bool, err error) {
	if f := g.h.cfg.LookupTurned; f != nil {
		a, turned = f(ctx, n, sharedpolicy.TypeA, p)
		return a, turned, nil
	}
	a, err = g.h.cfg.Resolver.Lookup(ctx, n, sharedpolicy.TypeA, p)
	return a, false, err
}

// ---- the link's other messages

// Moved, Closed: the table of open connections follows the proxy (4.1).
func (g *Grants) Moved(m *sock.LinkMoved) {
	left := m.Left != nil
	var start uint32
	if left {
		start = m.Left.StartMS
	}
	if g.conns.Moved(m.ID, m.Socks, left, start) {
		// The new target has no room under the caps of 12: the connection ends, as a verdict
		// with no room would have refused it.
		g.end([]uint64{m.ID}, nil)
	}
}

func (g *Grants) Closed(c *sock.LinkClosed) {
	p := make([]grant.Pending, len(c.Pending))
	for i, x := range c.Pending {
		p[i] = grant.Pending{ID: x.ID, StartMS: x.StartMS}
	}
	g.conns.Closed(c.IDs, p)
}

// State is the proxy's own state frame. The refusal counts are the proxy's, since
// its start.
func (g *Grants) State(s *sock.LinkState) {
	g.proxySays(s.Listening, slices.ContainsFunc(s.Refused,
		func(r sock.Refusal) bool { return r.Reason == sock.ReasonBindDown }))
	g.pxOpen.Store(s.Open)
	// A frame lists every refusal the proxy has counted since its start, so it replaces
	// the last one: a proxy that sends new names in each frame cannot grow this map.
	m := make(map[string]uint64, len(s.Refused))
	for _, r := range s.Refused {
		m[r.Reason] = r.Count
	}
	g.mu.Lock()
	g.refused = m
	g.mu.Unlock()
}

// ProxyConfig is `config` (2.1): the address to listen on and the limits of 12 that
// the proxy applies itself.
func (g *Grants) ProxyConfig() (sock.ProxyConfig, bool) {
	f := g.facts()
	if !f.ProxyBind.IsValid() {
		return sock.ProxyConfig{}, false
	}
	return sock.ProxyConfig{
		BindIP:        f.ProxyBind.String(),
		MainPerSource: 512, MainNode: 8192, MainSniffMS: 5000,
		OtherPerSource: 64, OtherNode: 2048, OtherFirstMS: 1000,
		NewRate: 200, NewBurst: 1000,
		LookupPerSource: 64, LookupNode: 8192,
		MemUnit: 1 << 30, MemSlots: 3 << 29,
		DialFirstByteMS: 5000, MaxAgeS: 24 * 3600, IdleS: 600,
	}, true
}

// LinkUp rebuilds the table of open connections from the proxy's list and judges
// it, so a connection whose Grants ended while the link was down, or before a
// restart of dns, lives no longer (4.6). The proxy gets `end` before `config`.
func (g *Grants) LinkUp(_ uint64, items []grant.OpenItem) {
	g.conns.SetWidth(g.facts().Width, g.asn)
	g.conns.Rebuild(items)
	g.proxyLink(true)
	g.pass()
}

// LinkDown: the proxy listens on nothing while there is no link, and the answers
// leave own out once the grace of proxyaway.go is over (4.4).
func (g *Grants) LinkDown() { g.proxyLink(false) }

// Stats is `stats_res`: names only, never a value of a query.
func (g *Grants) Stats() *sock.LinkStatsRes {
	named, last := g.table.Stats()
	named["holders"] = uint64(g.table.Holders())
	k1, k2 := g.conns.Open()
	named["open_proxy"], named["open_block"] = uint64(k1), uint64(k2)
	q, p := g.fwd.Len()
	named["fwd_queued"], named["fwd_unanswered"] = uint64(q), uint64(p)
	g.mu.Lock()
	for r, n := range g.refused {
		named["px_"+r] = n
	}
	g.mu.Unlock()
	res := &sock.LinkStatsRes{LastRefused: last}
	for n, v := range named {
		if len(n) > 32 {
			n = n[:32]
		}
		if len(res.Counters) >= sock.MaxCounters {
			break
		}
		res.Counters = append(res.Counters, sock.Counter{Name: n, Value: v})
	}
	return res
}

// ---- locations

// OnLocations takes the agent's list: the port map and health of every config
// (6.4). The last list is kept while the agent is away.
func (g *Grants) OnLocations(l *sock.Locations) {
	v := newLocView(l)
	g.locs.Store(v)
	g.conns.SetExits(v.exitOf)
	g.endStale()
}

// endStale sends `end` for every SOCKS address that a connection uses and the last
// list does not hold (4.6): a deleted or disabled config closes its connections at
// once, a replaced generation after its drain. It sends their ids too, because a
// connection whose verdict is still on its way has no address in proxy yet.
func (g *Grants) endStale() {
	v := g.locs.Load()
	if v == nil || !g.linkUp.Load() {
		return
	}
	var gone []string
	for _, s := range g.conns.SocksUsed() {
		if !v.held[s] {
			gone = append(gone, s)
		}
	}
	if ids := g.conns.Misplaced(func(s string) (uint32, bool) { l, ok := v.locOf[s]; return l, ok }); len(ids) > 0 {
		g.end(ids, nil)
	}
	if len(gone) > 0 {
		g.end(g.conns.On(gone), gone)
	}
}

// ---- ends (4.6)

// passEvery is the least time between two passes that no revocation asked for (4.6:
// every served image, at most once in 5 s). A pass walks every holder under the shard
// locks that Put needs, so a burst of images must not repeat the sweep.
const passEvery = 5 * time.Second

// Revalidate asks for a pass for a served image or a catalog change. It runs at once
// when the last pass is older than 5 s; otherwise the periodic pass of Run, at most
// 5 s after the last, covers it.
func (g *Grants) Revalidate() {
	select {
	case g.kick <- struct{}{}:
	default:
	}
}

// RevalidateNow asks for a pass at once, for a revocation: it ends Grants when dns
// gets it, and while it is in force (4.6).
func (g *Grants) RevalidateNow() {
	select {
	case g.kickNow <- struct{}{}:
	default:
	}
}

// Run is the worker of the Grants: it judges the table at each kick and at least
// every 5 s, ages what has timed out, sends the forwards and reports the state.
func (g *Grants) Run(ctx context.Context) {
	t := time.NewTicker(20 * time.Millisecond)
	defer t.Stop()
	n := 0
	for {
		select {
		case <-ctx.Done():
			return
		case <-g.kickNow:
			g.pass()
		case <-g.kick:
			if g.passDue() {
				g.pass()
			}
		case <-t.C:
		}
		g.sendForwards()
		if n++; n%50 == 0 { // once a second
			// The end times of 5.7 rule 3 that have come.
			if due := g.conns.Tick(); len(due) > 0 {
				g.end(due, nil)
			}
			g.table.SweepStep()
			g.expireForwards()
			g.reportState()
			if g.passDue() {
				g.pass()
			}
		}
	}
}

// passDue says the last pass is at least passEvery old. One dated after now is due as
// well: the clock has gone back, and waiting would stop the passes for the length of
// the step.
func (g *Grants) passDue() bool {
	age := g.h.steady().Sub(g.start) - time.Duration(g.lastPass.Load())
	return age >= passEvery || age < 0
}

// pass is "every served image, at most once in 5 s": it removes the holders that
// have ended, then the connections whose every holder has.
func (g *Grants) pass() {
	g.judgeTable()
	g.redecide() // outside passMu: LinkUp waits on it
}

func (g *Grants) judgeTable() {
	g.passMu.Lock()
	defer g.passMu.Unlock()
	g.lastPass.Store(int64(g.h.steady().Sub(g.start)))
	g.imagePair() // the facts may name this node after its first image was served
	j := g.judger()
	g.table.Sweep(j)
	if sv := g.h.srv.Load(); sv != nil {
		g.conns.ForgetMarks(func(ep [16]byte) bool { _, ok := sv.img.ByEndpointID(ep); return ok })
	}
	if ids := g.conns.JudgeConns(j, g.table.Live); len(ids) > 0 {
		g.end(ids, nil)
	}
	// A `moved` may have put a connection onto an address that an earlier list removed.
	g.endStale()
}

type epJudge struct {
	have bool
	hard bool
	rec  *policyv1.EndpointRecord
	id   [16]byte
	auth []netip.Prefix
	peer [16]byte
}

func authorizedOf(rec *policyv1.EndpointRecord) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range rec.Authorized {
		if a, ok := netip.AddrFromSlice(p.GetAddr()); ok {
			if pf, err := a.Unmap().Prefix(int(p.GetBits())); err == nil {
				out = append(out, pf)
			}
		}
	}
	return out
}

// judger is ended(holder) of 4.6: one function for the holders of the table and
// those recorded with a connection, over the image served now. It is called one
// holder at a time by one goroutine (passMu), so its memo needs no lock.
func (g *Grants) judger() grant.Judge {
	sv := g.h.srv.Load()
	if sv == nil {
		return func([]byte, netip.Addr, grant.Outcome, *grant.Holder) bool { return false }
	}
	now := g.h.now()
	applied := sv.img.Seq()
	self := g.facts().Self
	claims := map[[16]byte][16]byte{}
	for _, c := range sv.img.Claims() {
		claims[c.ID] = c.EndpointID
	}
	pt := sv.img.PairTable()
	nodes := map[[16]byte]*policyv1.NodeEntry{}
	for _, n := range pt.GetNodes() {
		if len(n.NodeId) == 16 {
			nodes[[16]byte(n.NodeId)] = n
		}
	}
	memo := map[[16]byte]*epJudge{}
	never := g.h.cfg.NeverProxied
	return func(name []byte, src netip.Addr, out grant.Outcome, h *grant.Holder) bool {
		e := memo[h.Endpoint]
		if e == nil {
			e = &epJudge{}
			if ep, ok := sv.img.ByEndpointID(h.Endpoint); ok {
				rec := ep.Record
				e.have, e.rec, e.id, e.auth = true, rec, identOf(rec), authorizedOf(rec)
				e.hard = rec.AdminState != commonv1.AdminState_ADMIN_STATE_ENABLED && rec.AdminState != commonv1.AdminState_ADMIN_STATE_SOFT_DISABLED
				if p := pairid.Of(pt, rec.PairId); p != nil && len(p.Primary) == 16 && len(p.Fallback) == 16 {
					switch self {
					case [16]byte(p.Primary):
						e.peer = [16]byte(p.Fallback)
					case [16]byte(p.Fallback):
						e.peer = [16]byte(p.Primary)
					}
				}
			}
			memo[h.Endpoint] = e
		}
		switch {
		case !e.have || e.hard || e.id != h.Ident:
			return true
		case g.h.rev.acts(policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT, h.Endpoint, applied, now),
			g.h.rev.acts(policyv1.RevocationKind_REVOCATION_KIND_GRANTS_BY_ENDPOINT, h.Endpoint, applied, now):
			return true
		case h.Claim != ([16]byte{}):
			if claims[h.Claim] != h.Endpoint || !e.rec.LegacyDns ||
				g.h.rev.acts(policyv1.RevocationKind_REVOCATION_KIND_CLAIM, h.Claim, applied, now) {
				return true
			}
		case h.Open && e.rec.RequireAuthorizedIps && !inAny(e.auth, src):
			return true
		}
		if h.Origin != ([16]byte{}) {
			n := nodes[h.Origin]
			if n == nil || len(n.SpkiSha256) == 0 || e.peer != h.Origin {
				return true
			}
		}
		if out.Kind == grant.KindRedirect && never != nil {
			if n, err := names.FromCanonicalWire(name); err == nil && never(n) {
				return true
			}
		}
		return false
	}
}

// ---- proxy_state

// reportState tells the agent what dns knows of the proxy: every 10 s and when
// dns_bind or listening changes.
func (g *Grants) reportState() {
	f := g.facts()
	bind := ""
	if f.DNSBind.IsValid() {
		bind = f.DNSBind.String()
	}
	listening := g.Listening()
	k1, k2 := g.conns.Open()
	key := bind + "|" + map[bool]string{true: "1", false: "0"}[listening]
	now := g.h.steady()
	g.mu.Lock()
	due := key != g.stateKey || now.Sub(g.stateAt) >= 10*time.Second
	if due {
		g.stateKey, g.stateAt = key, now
	}
	g.mu.Unlock()
	if !due {
		return
	}
	g.send(&sock.Msg{Type: sock.TypeProxyState, ProxyState: &sock.ProxyState{
		DNSBind: bind, Listening: listening, Open: uint32(k1 + k2), Full: g.table.Full()}})
}

// fillSelf adds what depends on the pair of an Endpoint to the node's own addresses:
// the peer's address, and whether answers may carry it (4.4). A peer is in the list
// only when the Endpoint's pair is this node's pair; it is usable when it is not
// proxy_blocked, not revoked (its SPKI empty in the applied table) and not down by
// this node's own probe. ProxyDown is the proxy's state as it is; what a short absence
// of it does to an answer is decided over these facts (proxyaway.go).
func (g *Grants) fillSelf(s *sharedpolicy.SelfAddrs, sv *Serving, rec *policyv1.EndpointRecord) {
	f := g.facts()
	s.ProxyDown = !g.Listening()
	s.PeerProxyIP, s.PeerProxyUsable = netip.Addr{}, false
	if me := sv.nodes[f.Self]; me != nil {
		s.ProxyBlocked = me.ProxyBlocked
	}
	p := pairid.Of(sv.img.PairTable(), rec.PairId)
	if p == nil || len(p.Primary) != 16 || len(p.Fallback) != 16 {
		return
	}
	var peer [16]byte
	switch f.Self {
	case [16]byte(p.Primary):
		peer = [16]byte(p.Fallback)
	case [16]byte(p.Fallback):
		peer = [16]byte(p.Primary)
	default:
		return
	}
	pe := sv.nodes[peer]
	if pe == nil {
		return
	}
	if a, ok := netip.AddrFromSlice(pe.ProxyIp); ok {
		s.PeerProxyIP = a.Unmap()
		s.PeerProxyUsable = !pe.ProxyBlocked && len(pe.SpkiSha256) != 0 && !(f.PeerDown != nil && f.PeerDown(peer))
	}
}

// grantSafe is R9 on the cache alone (4.2 step 1), for the tests that pin it.
func (h *Handler) grantSafe(n names.Name, p sharedpolicy.ResolveParams) bool {
	return !(&Grants{h: h}).unsafe(n, p)
}
