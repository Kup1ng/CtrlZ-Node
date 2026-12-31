package dns

import (
	"context"
	"net/netip"
	"strings"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

// Domain Test (p5-analytics 10.1, 10.2 step 3). The node that would serve the Endpoint runs
// the query path on a name for it and says what happened, because only this process has the
// image, the identified cache, the GeoIP pair and the resolve path that decide a real query.
//
// It runs the steps that decide an answer, 2, 3 and 5 to 9, through the same functions the
// query path calls, and none of the steps that identify or account for a client: not the
// identity of 4, not 4a, not the gate of 4b (the test judges admin_state only, which the
// hub's page can word), not the Grant of 7 and 9, and not the learning, the activity, the
// recorder, the counters or any log row. A test therefore costs the tenant's own policy and
// the node an evaluation, and leaves nothing behind but the identified cache, which holds
// the same answer any query for the name would have left.

// Why the evaluation is written out here and not run through route: route also writes a
// Grant, notes a verify label and counts a refusal, and a flag that said "do not" would be
// one more way for a test to write what it must not. Each function this file calls is the
// one route calls, so a change to the decision lands in both, and the test of this file
// compares the two paths on one Endpoint.

// DomainTest runs one test. It returns nil only for a test it cannot read (the agent has
// already validated it, so that is a bug, and the hub ends the test by itself).
func (h *Handler) DomainTest(ctx context.Context, t *hubv1.DomainTest) *hubv1.DomainTestResult {
	start := time.Now()
	res := &hubv1.DomainTestResult{TestId: t.GetTestId()}
	fail := func(code string) *hubv1.DomainTestResult {
		res.Error = code
		return res
	}
	set, sv := h.set.Load(), h.srv.Load()
	if len(t.GetEndpointId()) != 16 || set == nil || sv == nil {
		return fail("endpoint_unknown")
	}
	ep, ok := sv.img.ByEndpointID([16]byte(t.EndpointId))
	if !ok {
		return fail("endpoint_unknown")
	}
	// admin_state only, and the same reading of an unknown value as 4b's: a record this node
	// cannot judge is hard_disabled.
	switch ep.Record.AdminState {
	case commonv1.AdminState_ADMIN_STATE_ENABLED, commonv1.AdminState_ADMIN_STATE_SOFT_DISABLED:
	default:
		return fail("hard_disabled")
	}
	qn, err := names.FromCanonicalWire(t.QnameWire)
	if err != nil || t.Qtype > 0xFFFF {
		return nil
	}
	st := sv.endpoint(ep)
	qtype := uint16(t.Qtype)
	ctx = account.With(ctx, accountOf(st.rec, st.id))
	ctx = account.WithSource(ctx, account.Source{Endpoint: st.id})

	// A stub resolver's question: RD set, CD and DO clear, so the test shows what an ordinary
	// client gets. The source is the browser's address, which only source geo reads.
	q := new(dns.Msg)
	q.SetQuestion(dns.Fqdn(qn.String()), qtype)
	q.RecursionDesired = true
	req := &listen.Request{Msg: q, Transport: listen.DoH, Validated: true}
	if src, ok := netip.AddrFromSlice(t.SourceIp); ok {
		req.Source = netip.AddrPortFrom(src.Unmap(), 0)
	}
	// An absent label is the identity "no client" of an encrypted query with no label: no
	// client stack, the schedule and the base (stackClient says it in the zero hash).
	id := &ident{st: st, client: t.ClientLabel}
	now := h.now()
	cs := h.catalogSet()
	res.ConfigSeq, res.CatalogVersion = sv.img.Seq(), catalogVersion(cs)

	finish := func(m *dns.Msg) *hubv1.DomainTestResult {
		fillReply(res, m)
		res.LatencyUs = uint32(min(time.Since(start).Microseconds(), 1<<31))
		return res
	}

	// Step 2: system names. The same row and the same answer as a query gets; it is decided
	// by the system and no profile.
	if e, ok := set.matcher.Lookup(&qn, qtype, set.isolated); ok {
		if r, handled := h.stepSystem(ctx, req, set, sv, id, gateResult{}, e, qn, now); handled && r.rep.Msg != nil {
			res.Action, res.Stage = commonv1.Action_ACTION_BYPASS, commonv1.Stage_STAGE_SYSTEM
			res.DecisionRef = wire.FormatDecisionRef(sharedpolicy.Ref{Kind: sharedpolicy.RefSystem})
			return finish(r.rep.Msg)
		}
	}
	// Step 3: the zone's own names. Nobody decides them, so no decision is named.
	if m, ok := h.answerZone(q, qn, set, sv, identity.ParseHost(qn.String(), set.zones)); ok {
		return finish(m)
	}

	in := h.input(req, id, qn, qtype, now)
	in.Trace = true
	if st.rec.AdminState == commonv1.AdminState_ADMIN_STATE_SOFT_DISABLED {
		// No profile, and the answer is PostDefault, as for a query. It comes first, as in
		// route: a soft_disabled Endpoint is not cut by a bad profile.
		f := h.postDefaultWith(ctx, h.cfg.Resolver, in, qtype)
		res.Action, res.TrafficCat = commonv1.Action(f.Action), uint32(f.TrafficCat)
		res.Stage = commonv1.Stage_STAGE_SOFT_DISABLED
		res.Trace = []*hubv1.DomainTestTrace{{Stage: res.Stage, Detail: "soft_disabled: no profile applies"}}
		return finish(fromAnswer(q, qn, f.Answer))
	}
	if st.degraded {
		// A cut Endpoint: what a query gets, SERVFAIL, with no action and the true reason.
		res.Stage = commonv1.Stage_STAGE_DEFAULT
		res.DecisionRef = wire.FormatDecisionRef(sharedpolicy.Ref{Kind: sharedpolicy.RefDegraded})
		res.Trace = []*hubv1.DomainTestTrace{{Stage: res.Stage, Detail: cutDetail(st.why)}}
		return finish(cutReply(q))
	}

	// Steps 5 to 9, with the identified cache (h.cfg.Resolver) and no Grant: the answer is the
	// evaluator's own, and an Endpoint that would have written a Grant has none written.
	stack, _ := sharedpolicy.SelectStack(st.view, id.stackClient(), now.Unix())
	env := h.envForSet(cs, sv, st)
	d := routed{env: &env}
	h.decide(ctx, in, stack, &d, h.cfg.Resolver)
	final := d.final
	if d.down {
		// The answer a new holder gets: a test writes no Grant, so the peer has taken none.
		shapeDown(&final, &d.env.Self, false)
	}
	shapeReuse(&final, &d.env.Self)
	// A query is refused these whatever is open or cached, so the test says the same: the page
	// that 5.7 withholds by the name alone, and a Grant the Put refuses for its names.
	if h.grants != nil && final.WantGrant {
		if final.GrantKind == grant.KindBlockPage && !h.pageStands(ctx, in, stack, &d, &final, &qn) ||
			h.grants.refusedName(qn, outcomeOf(&final), d.pre.Params) {
			final = refusedForm(ctx, in, stack, &d)
		}
	}
	res.Action, res.Stage = commonv1.Action(final.Action), commonv1.Stage(final.Stage)
	res.DecisionRef = wire.FormatDecisionRef(final.Ref)
	res.Slot, res.Location, res.TrafficCat = uint32(final.Slot), uint32(final.Location), uint32(final.TrafficCat)
	res.Flags = final.Flags.Names()
	for i, s := range final.Trace {
		if i == wire.MaxDomainTestTrace {
			break
		}
		res.Trace = append(res.Trace, &hubv1.DomainTestTrace{
			Level: uint32(s.Level), Stage: commonv1.Stage(s.Stage), Slot: uint32(min(s.Slot, 2)), Hit: s.Hit, Detail: printable(s.Detail),
		})
	}
	return finish(fromAnswer(q, qn, final.Answer))
}

// fillReply copies the header bits and the answer section of a reply into a result.
func fillReply(res *hubv1.DomainTestResult, m *dns.Msg) {
	res.Rcode = uint32(m.Rcode)
	res.Rd, res.Ra, res.Ad, res.Cd = m.RecursionDesired, m.RecursionAvailable, m.AuthenticatedData, m.CheckingDisabled
	for _, rr := range m.Answer {
		if len(res.Answers) == wire.MaxDomainTestAnswers {
			break
		}
		h := rr.Header()
		res.Answers = append(res.Answers, &hubv1.DomainTestAnswer{
			Type: printable(dns.TypeToString[h.Rrtype]), Ttl: h.Ttl, Data: printable(strings.TrimPrefix(rr.String(), h.String())),
		})
	}
}

// printable makes s a string the validator takes: printable ASCII, at most 256 bytes. The
// text is a record's own data or a trace detail, and a byte outside the set would cost the
// whole result.
func printable(s string) string {
	if len(s) > wire.MaxDomainTestString {
		s = s[:wire.MaxDomainTestString]
	}
	b := []byte(s)
	for i, c := range b {
		if c < 0x20 || c > 0x7e {
			b[i] = '?'
		}
	}
	return string(b)
}
