package dns

import (
	"context"
	"errors"
	"net/netip"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/sysnames"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/policy"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

// Config is what a Handler needs from its caller.
type Config struct {
	// Resolver is the identified path's lookup: a policy.Resolver over the shared
	// cache segment and the identified Unbound. The free path has its own.
	Resolver sharedpolicy.Resolver
	Reporter Reporter
	// Profiles opens profile blobs for the Endpoints of each image.
	Profiles *policy.Profiles
	// NeverProxied is the predicate of D42 (T-524): P2's noredirect.Name over the
	// catalog rows the node holds. It is required: a node that decides without it
	// would proxy names it must never proxy.
	NeverProxied func(names.Name) bool
	// Catalog gives the catalogue set in force. A query calls it once and reads the tables of
	// that one set throughout, so a swap in the middle of a query cannot mix two versions
	// (p6-catalog 11.3, K6). Nil, or a nil answer, is a node with no set: no filter or service
	// table and no Safe Search, and NeverProxied above decides D42 (the node's answers true with
	// no set, so every Redirect is Bypass).
	Catalog func() *sharedpolicy.CatalogSet
	Geo     sharedpolicy.GeoView
	// Self gives the node's own addresses for the PROXY_IPs of a Block or Redirect
	// answer; nil means none.
	Self func() sharedpolicy.SelfAddrs
	Free FreePath
	// Held says whether the role check holds the Plain listeners (SC 5.2b, Role check):
	// both answer only the role TXT and REFUSED while it is true. Nil means never held,
	// which is a node with no hold to keep (tests, and nodes with no FREE_IP).
	Held func() bool
	// Proxy switches the proxy's Grants on (p4b-proxy 4). Nil is a node with no proxy:
	// no Grant is written and the answer is the evaluator's own.
	Proxy *ProxyOptions
	// CachedA gives the true A addresses the cache holds for a name, with no
	// lookup (policy.Resolver.CachedA). Optional: nil means the cache is not asked,
	// and the Grant is written (the nftables guard remains the mandatory control).
	CachedA func(names.Name, sharedpolicy.ResolveParams) ([]netip.Addr, bool)
	// GateClass says why the last lookup of a name failed when the Sanity Gate refused
	// it (policy.Resolver.GateClass). The verdict of a proxied connection reads it: a
	// refusal of a class other than injected gives none (p4b-proxy 5.3). Optional.
	GateClass func(names.Name) (netclass.Class, bool)
	// LookupTurned is Resolver.Lookup that also says the lookup was turned away because its
	// account holds its share of an upstream's streams (policy.Resolver.LookupTurned), for the
	// verdict of 5.3, which remembers a failure. Optional: nil means a turned-away lookup is
	// taken for a failed one.
	LookupTurned func(context.Context, names.Name, uint16, sharedpolicy.ResolveParams) (*sharedpolicy.TrueAnswer, bool)
	Now          func() time.Time
	// Steady is the clock of everything that measures a length of time on the Grant
	// side: how long a Grant lives, the rates and holds of the connection table, the
	// spacing of the passes and the forwards. It only has to move as elapsed time does;
	// nil means time.Now, whose monotonic reading no step of a clock moves. Never hand it
	// hub time (NODE-STATE-1): Now is for the expiries that come from the hub.
	Steady func() time.Time
	// Recorder takes one Event for each query that reaches step 10 and one for each that
	// 4b refuses (p5-analytics 4.1). Nil records nothing.
	Recorder Recorder
}

// Handler is the query path of SC 5.2, steps 2 to 10. It is a listen.Handler. The
// listener has done step 1.
type Handler struct {
	cfg Config
	now func() time.Time // hub time (Config.Now)
	// steady measures lengths of time (Config.Steady); start is its reading in New.
	steady func() time.Time
	start  time.Time

	grants *Grants

	set atomic.Pointer[Settings]
	srv atomic.Pointer[Serving]
	zs  atomic.Pointer[ZoneState]
	rev Revocations

	verify *verifyTable
	seen   *seenFilter

	hard, auth, revoked, degraded atomic.Uint64
}

// New builds a Handler. It serves nothing until SetSettings and SetImage have
// been called; until then every query is REFUSED.
func New(cfg Config) (*Handler, error) {
	if cfg.Resolver == nil {
		return nil, errors.New("dns: no resolver")
	}
	if cfg.NeverProxied == nil {
		return nil, errors.New("dns: no NeverProxied predicate (D42, T-524)")
	}
	if cfg.Reporter == nil {
		cfg.Reporter = nopReporter{}
	}
	h := &Handler{cfg: cfg, now: cfg.Now, steady: cfg.Steady, verify: newVerifyTable(), seen: newSeenFilter()}
	if h.now == nil {
		h.now = time.Now
	}
	if h.steady == nil {
		h.steady = time.Now
	}
	h.start = h.steady()
	if cfg.Proxy != nil {
		h.grants = newGrants(h, *cfg.Proxy)
	}
	return h, nil
}

// SetSettings swaps in the NodeConfig-derived settings.
func (h *Handler) SetSettings(s *Settings) { h.set.Store(s) }

// SetImage swaps in a new serving image, with its claims and compiled Endpoints.
func (h *Handler) SetImage(img Image) {
	h.srv.Store(NewServing(img, h.cfg.Profiles, h.srv.Load()))
	if h.grants != nil {
		h.grants.imagePair()  // another pair peer holds none of what was forwarded (4.5)
		h.grants.Revalidate() // a served image is a cause of 4.6
	}
}

// SetZoneState hands dns the table in use and the node's local view (the agent
// does, over the socket). Nil, which is also the state before the first call,
// means no table is in use: the zone names that need one are REFUSED (SC 8a.5).
func (h *Handler) SetZoneState(z *ZoneState) { h.zs.Store(z) }

// Revocations is the set of priority revocations in force.
func (h *Handler) Revocations() *Revocations { return &h.rev }

// Verify returns the handler of GET /v, for listen.Config.Verify.
func (h *Handler) Verify() listen.VerifyHandler { return verifyHandler{h: h} }

// Counters returns the node-local refusal counts.
func (h *Handler) Counters() Counters {
	return Counters{HardDisabled: h.hard.Load(), RequireAuth: h.auth.Load(), Revoked: h.revoked.Load(), Degraded: h.degraded.Load()}
}

// result is what a step produced. answered is true for a query the node served
// (an answer or a zone answer), false for a refusal, which creates no activity.
type result struct {
	rep      listen.Reply
	answered bool
	// rec says what the recorder is told, for the answers that are recorded (recorder.go).
	rec recInfo
}

func ans(m *dns.Msg) result { return result{rep: listen.Reply{Msg: m}, answered: true} }
func refuse(m *dns.Msg) result {
	return result{rep: listen.Reply{Msg: m}}
}

// ServeDNS implements listen.Handler.
func (h *Handler) ServeDNS(ctx context.Context, req *listen.Request) listen.Reply {
	set, sv := h.set.Load(), h.srv.Load()
	q := req.Msg
	var start time.Time
	if h.cfg.Recorder != nil {
		start = time.Now() // monotonic, so a clock step does not move the latency
	}
	if set == nil || sv == nil {
		return listen.Reply{Msg: rcodeMsg(q, dns.RcodeRefused)}
	}
	// A query that is not a plain IN question is answered with its error only
	// after identity and 4b have had their say: a DoH request that names nobody
	// is 404, a refused source gets the refusal of its transport (a silent drop on
	// Plain DNS, 403 on DoH), and the dns_ip of a node is dropped (SC 5.2a (b)),
	// whatever the shape of the message (p4n-W7-r5-3). The shape decides nothing
	// about identity, so no tenant data depends on the order.
	shape := shapeRcode(q)
	var qn names.Name
	if shape < 0 {
		var err error
		if qn, err = policy.NameFromDNS(q.Question[0].Name); err != nil {
			shape = dns.RcodeFormatError
		}
	}
	plain := req.Transport == listen.UDP || req.Transport == listen.TCP
	if plain {
		// The role check comes before identity and before the free order, and applies
		// to both Plain listeners (SC 5.2b): no claim is read, nothing is logged, counted
		// or learned for a query answered here.
		if rep, ok := h.roleStep(req, set, qn, shape); ok {
			return rep
		}
	}
	now := h.now()

	// A query to FREE_IP is never identified (SC 5.2b, On FREE_IP item 3): no claim,
	// Revocation or Endpoint record is read, whoever the source is. The listener the
	// packet arrived on decides, never the packet.
	var id ident
	if !req.Free {
		id = h.identify(req, set, sv, now)
	}
	if id.httpStatus != 0 {
		// Before step 2: a DoH request that names nobody is 404 (SC 3.3).
		return listen.Reply{Status: id.httpStatus}
	}
	g := h.gate(&id, req, sv, now)
	if shape >= 0 {
		switch {
		case id.known() && g.refused():
			return h.refusalFor(req, &id, g, now).rep
		case !id.known() && !id.claimNoRecord && plain && sv.nodeIPs[req.Source.Addr().Unmap()]:
			return listen.Reply{Drop: true}
		}
		return listen.Reply{Msg: rcodeMsg(q, shape)}
	}
	h.learn(req, &id, &g, now)

	if id.st != nil {
		// Every lookup of this query, its CNAME hops and those of its Grant
		// included, counts in the account's share of an upstream's streams, under
		// its Endpoint and apart from the proven ones when the source may be spoofed.
		ctx = account.With(ctx, accountOf(id.st.rec, id.st.id))
		ctx = account.WithSource(ctx, account.Source{Endpoint: id.st.id,
			Unverified: req.Transport == listen.UDP && !req.Validated})
	}
	res := h.route(ctx, req, set, sv, &id, g, qn, now)
	if res.rec.on && h.cfg.Recorder != nil && id.st != nil {
		h.record(req, &id, &qn, &res, sv, now, start)
	}
	if res.answered && id.st != nil && !g.refused() {
		h.activity(req, &id, now)
	}
	if res.rep.Msg != nil && req.Transport == listen.UDP && !res.rep.Msg.Truncated {
		res.rep.Msg = fitUDP(q, res.rep.Msg)
	}
	return res.rep
}

// claimSec is the clock of a claim's validated hour: the Unix second of start plus
// the time that has elapsed since. Not hub time, which a panel clock that is set
// moves: back, spoofed UDP would be answered for as long as the step on top of the
// hour (NCLOCK-C2-2).
func (h *Handler) claimSec() int64 {
	return h.start.Unix() + int64(h.steady().Sub(h.start)/time.Second)
}

// shapeRcode is the error for a message that is not one IN question of opcode
// QUERY, or -1 when it is one.
func shapeRcode(q *dns.Msg) int {
	switch {
	case q.Opcode != dns.OpcodeQuery:
		return dns.RcodeNotImplemented
	case len(q.Question) != 1:
		return dns.RcodeFormatError
	case q.Question[0].Qclass != dns.ClassINET:
		return dns.RcodeRefused
	}
	return -1
}

// route is steps 2 to 10 in order.
func (h *Handler) route(ctx context.Context, req *listen.Request, set *Settings, sv *Serving, id *ident, g gateResult, qn names.Name, now time.Time) result {
	q := req.Msg
	qtype := q.Question[0].Qtype

	// Step 2: system names. Panel and admin hostnames get the true answer through
	// the identified resolver, never policy (T-040).
	if e, ok := set.matcher.Lookup(&qn, qtype, set.isolated); ok {
		if r, handled := h.stepSystem(ctx, req, set, sv, id, g, e, qn, now); handled {
			// An identified query that 4b lets through is recorded as the system's own
			// (p5-analytics 3.1).
			if id.st != nil && !g.refused() && r.answered {
				if level, client := id.levelOf(); level >= commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME {
					r.rec = recInfo{on: true, level: level, client: client, action: sharedpolicy.ActionBypass,
						stage: sharedpolicy.StageSystem, ref: sharedpolicy.Ref{Kind: sharedpolicy.RefSystem},
						catVer: catalogVersion(h.catalogSet())}
				}
			}
			return r
		}
	}

	// Step 3: the zone. HostResolver, HostMalformed, the apex and the reserved
	// names need no identity on any transport.
	// qn.String() writes every byte outside [a-z0-9_-] as a backslash and three digits, so a ":port" in a
	// qname never reaches ParseHost's port stripping (p4n-W7-r3-2).
	host := identity.ParseHost(qn.String(), set.zones)
	if m, ok := h.answerZone(q, qn, set, sv, host); ok {
		return ans(m)
	}

	// Step 4a: verify names, before stack selection, for an identified query and
	// an unidentified one alike.
	if host.Kind == identity.HostVerify {
		return h.stepVerify(req, set, id, g, host.Label, now)
	}

	// Step 4: identity. Unknown is REFUSED, or what Plain DNS's 5.2a decides.
	// myip (SC 5.2 step 3, T-048): it answers only an identified query that 4b
	// lets through, and only with the source address, so it waits for both. The
	// free path never answers it: a source with no identity gets the drop of
	// SC 5.2a (b) or REFUSED.
	isMyIP := host.Kind == identity.HostReserved && host.Name == "myip"
	if !id.known() {
		return h.noIdentity(ctx, req, sv, id, FreeQuery{Name: qn, QType: qtype}, !isMyIP)
	}

	// Step 4b.
	if g.refused() {
		return h.refusalFor(req, id, g, now)
	}
	if id.claim != nil {
		if req.Transport == listen.UDP && !req.Validated {
			// An unvalidated UDP query of a claim that no validated query has
			// refreshed in the last hour is answered TC=1 with no records, so a
			// router that sends no cookie keeps the claim alive through its TCP
			// retry, and spoofed UDP cannot (p4-nodes.md 7.6).
			lv := id.claim.lastValidated.Load()
			if lv == 0 || h.claimSec()-lv > 3600 {
				return refuse(listen.Truncated(q))
			}
		}
		if req.Validated {
			id.claim.lastValidated.Store(h.claimSec())
		}
	}
	if isMyIP {
		return h.stepMyIP(q, id, req.Source.Addr())
	}

	level, client := id.levelOf()
	// soft_disabled reads no policy, so it is asked first and a bad profile does not touch it.
	soft := id.st.rec.AdminState == commonv1.AdminState_ADMIN_STATE_SOFT_DISABLED
	if id.st.degraded && !soft {
		// No usable policy: SERVFAIL, never an answer without the filters (cut.go).
		return h.cutAnswer(q, sv, id.st, level, client)
	}
	in := h.input(req, id, qn, qtype, now)
	rs, capt := h.resolverFor(level, qn)
	if soft {
		// No profile, no Grant; the cache, the default resolve and the Sanity Gate stay,
		// and the answer is PostDefault.
		f := h.postDefaultWith(ctx, rs, in, qtype)
		r := ans(fromAnswer(q, qn, f.Answer))
		if level >= commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME {
			r.rec = recInfo{on: true, level: level, client: client, capt: capt, stage: sharedpolicy.StageSoftDisabled,
				catVer: catalogVersion(h.catalogSet())}
			r.rec.action, r.rec.trafficCat = f.Action, f.TrafficCat
		}
		return r
	}

	// Steps 5 to 9: SelectStack, Pre, the cache and router, Post.
	stack, window := sharedpolicy.SelectStack(id.st.view, id.stackClient(), now.Unix())
	// One load of the catalogue set serves the decision and the row (K6): a swap that lands
	// while an upstream lookup is running must not change the version the row names.
	cs := h.catalogSet()
	env := h.envForSet(cs, sv, id.st)
	d := routed{env: &env}
	h.decide(ctx, in, stack, &d, rs)
	final := &d.final
	switch {
	case final.WantGrant && h.grants != nil:
		var early *result
		if *final, early = h.grantStep(ctx, req, id, qn, in, stack, &d, sv); early != nil {
			return *early
		}
	case d.down:
		// The NODATA of AAAA and HTTPS writes no Grant and is short-lived all the same.
		shapeDown(final, &d.env.Self, false)
	}
	r := ans(fromAnswer(q, qn, final.Answer))
	if level >= commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME {
		r.rec = recInfo{on: true, level: level, client: client, capt: capt, window: window, pids: stack.ProfileIDs, catVer: catalogVersion(cs)}
		r.rec.fromFinal(final)
	}
	return r
}

// grantStep is steps 7 and 9 of SC 5.2: the Grant is written before the answer is
// sent, and what the table says changes the answer (4.2):
//
//	validate: TC=1, no records, no Grant
//	refused:  the answer is redone with no location and no proxy address, so a
//	          Redirect is the built Bypass with FlagLocationUnavailable and a Branded
//	          block is A 0.0.0.0 (never the true answer); both carry FlagGrantRefused
//	alone:    the answer is redone without the peer's address
//
// An answer that gives our address is then held against the connections the client may reuse for
// it (5.7): a page may be withheld, and a Safe Search name ends the others before it leaves.
//
// The answer of a location that is down is then cut to one short-lived address (6.5 item 4):
// which one depends on whether the peer took this holder's forward, which only the table says.
// So does whether the answer is a down one at all: a holder with a healthy pick may have joined an
// entry whose location is down here.
func (h *Handler) grantStep(ctx context.Context, req *listen.Request, id *ident, qn names.Name, in *sharedpolicy.Input,
	stack *sharedpolicy.Stack, d *routed, sv *Serving) (sharedpolicy.Final, *result) {
	final := d.final
	res := h.grants.put(ctx, &putCall{req: req, id: id, qn: qn, in: in, stack: stack, env: d.env, real: d.real, look: d.look,
		final: &final, params: d.pre.Params, sv: sv})
	if res.Verdict == grant.Ok && res.Out.Kind == grant.KindRedirect && (d.down || down(d.env, res.Out.Location)) {
		// Its connections get the page, so it is answered and recorded as down, with the location
		// it is cut on and not the one this decision picked: also when this decision was a down
		// one itself and joined an entry that another holder put on another down location.
		d.down = true
		final.Location, final.Flags = res.Out.Location, final.Flags|sharedpolicy.FlagLocationUnavailable
		d.final = final
	}
	switch {
	case res.Verdict == grant.Validate:
		r := refuse(listen.Truncated(req.Msg))
		return final, &r
	case res.Verdict == grant.Refused:
		return refusedForm(ctx, in, stack, d), nil
	case res.Alone:
		e2 := *d.env
		e2.Self.PeerProxyUsable = false
		final = sharedpolicy.Decide(ctx, in, stack, &e2, d.look)
		if d.down {
			if !redirectsToLocation(&final) {
				// No address is left: our own proxy does not listen (4.4).
				return final, nil
			}
			// The redo picks as if every location worked, so it keeps the pass's own.
			final.Location = d.final.Location
			final.Flags |= sharedpolicy.FlagLocationUnavailable
		}
	}
	if d.down {
		shapeDown(&final, &d.env.Self, h.grants.peerTook(&res, &d.env.Self))
	}
	if !final.WantGrant {
		return final, nil
	}
	// 5.7: what the browser may do with a connection it has open for another name.
	noPage := res.Out.Kind == grant.KindBlockPage && !h.pageStands(ctx, in, stack, d, &final, &qn)
	shapeReuse(&final, &d.env.Self)
	r := h.grants.reuse(req, &qn, &res, &final, noPage)
	switch {
	case r.Withhold:
		// The Grant stands, so a device that holds an older answer with our address gets the page.
		return refusedForm(ctx, in, stack, d), nil
	case r.Validate:
		early := refuse(listen.Truncated(req.Msg))
		return final, &early
	}
	if r.Cap != 0 {
		capTTL(&final, r.Cap)
	}
	h.grants.endBefore(r.End)
	return final, nil
}

// refusedForm is the answer of a Grant that was refused, and of a page that 5.7 withholds: the
// decision redone with no location and no proxy address, so a Redirect is the Bypass and a
// Branded block is A 0.0.0.0, never the true answer. Both carry FlagGrantRefused. A refused Grant
// has no location, down or up: the redo is one pass.
func refusedForm(ctx context.Context, in *sharedpolicy.Input, stack *sharedpolicy.Stack, d *routed) sharedpolicy.Final {
	e2 := *d.env
	e2.Locs = noLocations
	e2.Self.ProxyDown, e2.Self.PeerProxyUsable = true, false
	f2 := sharedpolicy.Decide(ctx, in, stack, &e2, d.look)
	f2.Flags |= sharedpolicy.FlagGrantRefused
	return f2
}

// envFor is env with what a proxy node adds: its location view and, for the pair of
// this Endpoint, the peer's address and whether it is usable (4.4).
func (h *Handler) envFor(sv *Serving, st *epState) sharedpolicy.Env {
	return h.envForSet(h.catalogSet(), sv, st)
}

// envForSet is envFor with the catalogue set the caller loaded, so that the same set
// decides the query and is named in its analytics row.
func (h *Handler) envForSet(cs *sharedpolicy.CatalogSet, sv *Serving, st *epState) sharedpolicy.Env {
	env := h.envOf(cs)
	g := h.grants
	if g == nil {
		return env
	}
	if v := g.locs.Load(); v != nil {
		env.Locs = v
	} else {
		env.Locs = noLocations
	}
	g.fillSelf(&env.Self, sv, st.rec)
	return env
}

func (h *Handler) env() sharedpolicy.Env { return h.envOf(h.catalogSet()) }

// catalogSet loads the catalogue pointer; nil when the node has none.
func (h *Handler) catalogSet() *sharedpolicy.CatalogSet {
	if h.cfg.Catalog == nil {
		return nil
	}
	return h.cfg.Catalog()
}

// catalogVersion is the version a row names for a set, 0 for no set.
func catalogVersion(cs *sharedpolicy.CatalogSet) uint64 {
	if cs == nil {
		return 0
	}
	return cs.Version
}

func (h *Handler) envOf(cs *sharedpolicy.CatalogSet) sharedpolicy.Env {
	env := sharedpolicy.Env{Geo: h.cfg.Geo, NeverProxied: h.cfg.NeverProxied}
	if cs != nil {
		env.Cat = cs.Cat
	}
	if h.cfg.Self != nil {
		env.Self = h.cfg.Self()
	}
	return env
}

// input builds the evaluator's Input for a query.
func (h *Handler) input(req *listen.Request, id *ident, qn names.Name, qtype uint16, now time.Time) *sharedpolicy.Input {
	q := req.Msg
	in := &sharedpolicy.Input{
		Name: qn, QType: qtype, Now: now.Unix(), Src: req.Source.Addr().Unmap(),
		Protocol: evalProtocol(req.Transport),
		CD:       q.CheckingDisabled, AD: q.AuthenticatedData,
	}
	if opt := q.IsEdns0(); opt != nil {
		in.DO = opt.Do()
	}
	if id != nil && id.st != nil {
		in.EndpointID = id.st.id
	}
	if h.cfg.Geo != nil {
		in.SrcCountry = h.cfg.Geo.Country(in.Src)
	}
	return in
}

// postDefault is the answer of every path that resolves with no policy
// (SC 5.1 PostDefault): the node resolves the name with EffectiveCD equal to the
// client's CD and hands the result to the shared policy.PostDefault, which owns
// the DNSSEC shaping of 5.11, the failure rule of 5.12 and the row Bypass,
// default, no match of section 7. The shaping is not rebuilt here, so the node
// cannot drift from the evaluator.
func (h *Handler) postDefault(ctx context.Context, in *sharedpolicy.Input, qtype uint16) sharedpolicy.Final {
	return h.postDefaultWith(ctx, h.cfg.Resolver, in, qtype)
}

// postDefaultWith is postDefault through a given resolver, which is the capturing wrapper
// for a Full query (recorder.go).
func (h *Handler) postDefaultWith(ctx context.Context, res sharedpolicy.Resolver, in *sharedpolicy.Input, qtype uint16) sharedpolicy.Final {
	var ans *sharedpolicy.TrueAnswer
	if qtype != sharedpolicy.TypeANY { // ANY is never resolved: HINFO (RFC 8482)
		var err error
		ans, err = res.Lookup(ctx, in.Name, qtype, sharedpolicy.ResolveParams{EffectiveCD: in.CD})
		if err != nil || ans == nil {
			ans = &sharedpolicy.TrueAnswer{Failed: true, RCode: sharedpolicy.RCodeServFail}
		}
	}
	return sharedpolicy.PostDefault(in, ans)
}

// stepSystem is step 2 (SC 8). handled is false when the row does not answer
// this query and the query goes on to step 3 as if no row matched.
func (h *Handler) stepSystem(ctx context.Context, req *listen.Request, set *Settings, sv *Serving, id *ident, g gateResult, e sysnames.Entry, qn names.Name, now time.Time) (result, bool) {
	q := req.Msg
	qtype := q.Question[0].Qtype
	asked := q.Question[0].Name
	switch e.Outcome {
	case sysnames.OutcomeNXDomain:
		m := newReply(q, true)
		m.Rcode = dns.RcodeNameError
		m.Ns = []dns.RR{syntheticSOA(qn, asked, e.TTL)}
		return ans(m), true
	case sysnames.OutcomeLocal:
		m := newReply(q, true)
		for _, r := range e.Records {
			if rr := rrOf(qn, r.Type, e.TTL, r.RData); rr != nil {
				rr.Header().Name = asked
				m.Answer = append(m.Answer, rr)
			}
		}
		if len(m.Answer) == 0 {
			m.Ns = []dns.RR{syntheticSOA(qn, asked, e.TTL)}
		}
		return ans(m), true
	}

	// true_answer and isolated_synth rows.
	//
	// A source that 4b will refuse is held to what a source with no identity
	// gets, never more: a wildcard row lets it pick a name that misses every
	// cache, and the identified Unbound is the one the resolve health check
	// shares (SC 8a.9 F2), so a leaked rid or a hard_disabled Endpoint must not
	// turn into a free random-name resolver. It gets the 4b refusal for a wildcard
	// row, and an exact row only for A, AAAA and HTTPS with CD clear (p4n-W7-r3-4).
	refusedID := id.known() && g.refused()
	if refusedID && e.Wildcard {
		return h.refusalFor(req, id, g, now), true
	}
	if !id.known() || refusedID {
		// A row with a wildcard lets the source pick a name that misses every cache,
		// so with no identity it is a free query on Plain DNS and REFUSED elsewhere
		// (SC 8, Queries with no identity). Entry.Wildcard (shared 1.8.0) says the
		// row matched a name it does not list itself, so the node no longer reads a
		// star out of the pattern: an "and below" row asked below its own name is
		// a wildcard hit with no star in its pattern.
		if !refusedID && e.Wildcard {
			return h.noIdentity(ctx, req, sv, id, h.wildcardFreeQuery(req, set, e, qn), true), true
		}
		if qtype != dns.TypeA && qtype != dns.TypeAAAA && qtype != dns.TypeHTTPS {
			return result{}, false // as if no row matched
		}
	}
	if e.Outcome == sysnames.OutcomeSynthDNSIP {
		return ans(h.synthDNSIP(q, qn, set, e.TTL)), true
	}
	in := h.input(req, id, qn, qtype, now)
	if !id.known() || refusedID {
		in.CD = false // an unidentified lookup is made with CD clear
	}
	f := h.postDefault(ctx, in, qtype)
	if f.Answer.RCode == sharedpolicy.RCodeServFail && e.FallbackSynth {
		// Android's validation name must keep passing while the resolver is down.
		return ans(h.synthDNSIP(q, qn, set, e.TTL)), true
	}
	return ans(fromAnswer(q, qn, f.Answer)), true
}

// synthDNSIP is the answer of an isolated_synth row: A is this node's own
// DNS_IP, everything else NODATA (SC 8).
func (h *Handler) synthDNSIP(q *dns.Msg, qn names.Name, set *Settings, ttl uint32) *dns.Msg {
	m := newReply(q, true)
	qs := q.Question[0]
	if qs.Qtype == dns.TypeA && set.selfIP.Is4() {
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: qs.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl}, A: set.selfIP.AsSlice()}}
		return m
	}
	m.Ns = []dns.RR{syntheticSOA(qn, qs.Name, ttl)}
	return m
}

func syntheticSOA(qn names.Name, asked string, ttl uint32) dns.RR {
	r := sharedpolicy.SyntheticSOA(qn, ttl)
	rr, err := policy.RRToDNS(r)
	if err != nil {
		return nil
	}
	rr.Header().Name = asked
	return rr
}

// stepVerify is step 4a. A is the node's own address with TTL 0 and every other
// type NODATA. The label goes into the LRU that GET /v reads. Since D82 no query
// gets a proof code and none is reported (SC 3.5 is withdrawn, 5.2b No trace).
func (h *Handler) stepVerify(req *listen.Request, set *Settings, id *ident, g gateResult, label string, now time.Time) result {
	q := req.Msg
	qs := q.Question[0]
	zn, _ := set.zoneFor(mustName(qs.Name))

	// Only a query that has an identity and that 4b lets through may write the
	// identified table; a refused one reads as unidentified, as it would for any
	// stranger (p4n-W7-r4-2).
	if ok := id.rid != "" && !g.refused(); ok {
		h.verify.note(label, verifyEntry{rid: id.rid, client: id.client, proto: protocolOf(req.Transport), identified: true, at: now})
	} else {
		h.verify.note(label, verifyEntry{proto: protocolOf(req.Transport), at: now})
	}

	if set.selfIP.IsValid() {
		if m, ok := addrAnswer(q, 0, set.selfIP); ok {
			return ans(m)
		}
	}
	return ans(nodataMsg(q, zn))
}

func mustName(s string) names.Name {
	n, _ := policy.NameFromDNS(s)
	return n
}

// stepMyIP answers myip.<zone> (T-048): the source address for an Endpoint with
// Expose IP, NODATA for one without. The answer is TTL 0.
func (h *Handler) stepMyIP(q *dns.Msg, id *ident, src netip.Addr) result {
	qs := q.Question[0]
	zn := mustName(qs.Name)
	if set := h.set.Load(); set != nil {
		if z, ok := set.zoneFor(zn); ok {
			zn = z
		}
	}
	if id.st.rec.ExposeIp {
		if m, ok := addrAnswer(q, 0, src); ok {
			return ans(m)
		}
	}
	return ans(nodataMsg(q, zn))
}

// refusalFor builds the refusal and also records it for analytics (T-047).
func (h *Handler) refusalFor(req *listen.Request, id *ident, g gateResult, now time.Time) result {
	r := h.refusal(req, g)
	h.recordRefusal(req, id, g, now)
	return r
}

// refusal is the answer to a query 4b stops: Plain DNS is dropped without a
// reply, DoT and DoQ get REFUSED, DoH and DoH3 HTTP 403. Only a counter records
// it (T-047).
func (h *Handler) refusal(req *listen.Request, g gateResult) result {
	// The counter follows the order of 4b: Require Authorized IPs first, then
	// admin_state, then a revocation (p4n-W7-r2-1).
	switch {
	case g.auth:
		h.auth.Add(1)
	case g.hard:
		h.hard.Add(1)
	default:
		h.revoked.Add(1)
	}
	switch req.Transport {
	case listen.UDP, listen.TCP:
		return result{rep: listen.Reply{Drop: true}}
	case listen.DoH, listen.DoH3:
		return result{rep: listen.Reply{Status: 403}}
	}
	return refuse(rcodeMsg(req.Msg, dns.RcodeRefused))
}

// noIdentity is step 4 for a query nobody owns. Over DoT and DoQ it is REFUSED. On Plain
// DNS it is SC 5.2b: on DNS_IP identity case 3 is REFUSED, or the silent drop when the
// source is the dns_ip or free_ip of a node of the applied table (point (b)), and the
// free path never sees it; a query to FREE_IP has no identity step, gets the same drop,
// and goes to the free path (SC 5.2a points 1 to 10, behind FreePath) with REFUSED when
// that path says no.
func (h *Handler) noIdentity(ctx context.Context, req *listen.Request, sv *Serving, id *ident, fq FreeQuery, allowFree bool) result {
	q := req.Msg
	if (req.Transport == listen.UDP || req.Transport == listen.TCP) && !id.claimNoRecord {
		fc, counts := h.cfg.Free.(FreeCases)
		if sv.nodeIPs[req.Source.Addr().Unmap()] {
			if counts && req.Free { // the counters of 5.2a are of FREE_IP queries only
				fc.Hop(req)
			}
			return result{rep: listen.Reply{Drop: true}}
		}
		if req.Free {
			if !allowFree {
				// myip: never a free query, but the counter says which of (a) and (c) would
				// have stopped the source anyway.
				if counts {
					fc.MyIP(req)
				}
			} else if h.cfg.Free != nil {
				if rep, ok := h.cfg.Free.Serve(ctx, req, fq); ok {
					return result{rep: rep}
				}
			}
		}
	}
	return refuse(rcodeMsg(q, dns.RcodeRefused))
}
