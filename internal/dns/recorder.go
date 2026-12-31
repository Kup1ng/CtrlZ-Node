package dns

import (
	"context"
	"net/netip"
	"sync"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// Recorder is the seam of the analytics recorder (p5-analytics 4.1). Record is called once
// for a query that reached step 10, or for one that 4b refused, after the reply is built
// and before it is returned. It must never block: the handler's goroutine is the DNS
// answer. The Event and everything it points at belong to the handler and are reused after
// the call returns, so a recorder copies what it keeps.
type Recorder interface {
	Record(*Event)
}

// Event is what the recorder is told about one query. It holds no label, resolver id,
// token, comment or path (p5-analytics 4.2): the identity is ids and hashes.
type Event struct {
	// At is hub time, the node's clock plus the offset the agent last sent.
	At       time.Time
	Source   netip.Addr // unmapped
	Protocol commonv1.Protocol
	Endpoint [16]byte
	// Account is the account the Endpoint counts in: the record's account_hash, or the
	// Endpoint id when the record has none. The recorder bounds each account's log rows of a
	// day with it (p5-analytics 4.3); it is in no row and no file.
	Account [16]byte
	// Client is the ClientHash of the label the query named, else of "default".
	Client [16]byte
	// Window is the schedule window the stack came from, zero outside one.
	Window [16]byte
	// ProfileIDs are Stack.ProfileIDs of the stack that was selected, whichever slot decided.
	ProfileIDs [2][16]byte
	// Level is the effective analytics level of the query's client (never None here: a
	// query at None is not reported).
	Level commonv1.AnalyticsLevel
	// Refusal is set for a query that step 4b refused. Such an event is a counter only and
	// none of the fields below it is filled.
	Refusal telemetryv1.RefusalReason

	QName []byte // canonical wire form of the question
	QType uint16
	RCode uint16

	Action     sharedpolicy.Action
	Stage      sharedpolicy.Stage
	Ref        sharedpolicy.Ref
	Location   uint16
	Flags      sharedpolicy.Flags
	TrafficCat uint16

	// AnswerAddr and Chain are what the true answer held, captured only at Full: the first
	// A or AAAA address, and the qname with each CNAME target in wire form.
	AnswerAddr netip.Addr
	Chain      [][]byte

	Latency        time.Duration
	ConfigSeq      uint64
	CatalogVersion uint64

	qbuf []byte // the backing array of QName, kept by the pool
}

// defaultClientHash is the hash of the client "default", which every Plain DNS query and
// every encrypted query with no label belongs to for the level and the log. It is computed
// once at start and never changes.
var defaultClientHash = identity.ClientHash(defaultClient)

// hasLevels says whether any query of the Endpoint can be recorded. A state with no level
// of its own and no client override has nothing to look up, so the common Endpoint at None
// pays no hash.
func (s *epState) hasLevels() bool {
	return s.level > commonv1.AnalyticsLevel_ANALYTICS_LEVEL_NONE || len(s.clientLevels) > 0
}

// setLevels reads the levels from the record alone, so an Endpoint whose profile is missing
// (degraded) or whose client has no stack still has them (p5-analytics 4.2). CompileEndpoint
// skips a client without a stack, which is why they are not read from the compiled view.
func (s *epState) setLevels() {
	s.level = validLevel(s.rec.GetAnalyticsLevel())
	s.clientLevels = nil
	for _, c := range s.rec.GetClients() {
		if !c.GetHasAnalyticsOverride() || len(c.GetClientHash()) != 16 {
			continue
		}
		if s.clientLevels == nil {
			s.clientLevels = map[[16]byte]commonv1.AnalyticsLevel{}
		}
		s.clientLevels[[16]byte(c.ClientHash)] = validLevel(c.GetAnalyticsOverride())
	}
}

// validLevel maps a value outside None, Some and Full to None: a record this node cannot
// judge records nothing.
func validLevel(l commonv1.AnalyticsLevel) commonv1.AnalyticsLevel {
	switch l {
	case commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME, commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL:
		return l
	}
	return commonv1.AnalyticsLevel_ANALYTICS_LEVEL_NONE
}

// levelOf is the effective level of a query: the override of its client when the record has
// one, else the Endpoint's level (p5-analytics 3.1). The second result is the client hash.
func (id *ident) levelOf() (commonv1.AnalyticsLevel, [16]byte) {
	st := id.st
	if st == nil || !st.hasLevels() {
		return commonv1.AnalyticsLevel_ANALYTICS_LEVEL_NONE, [16]byte{}
	}
	client := defaultClientHash
	if id.client != "" {
		client = identity.ClientHash(id.client)
	}
	if l, ok := st.clientLevels[client]; ok {
		return l, client
	}
	return st.level, client
}

// recInfo is what a step of route says about the query it answered, for the recorder.
// on is false for the answers that write nothing: step 3, step 4a, a TC=1 reply.
type recInfo struct {
	on         bool
	level      commonv1.AnalyticsLevel
	client     [16]byte
	window     [16]byte
	pids       [2][16]byte
	action     sharedpolicy.Action
	stage      sharedpolicy.Stage
	ref        sharedpolicy.Ref
	location   uint16
	flags      sharedpolicy.Flags
	trafficCat uint16
	capt       *capResolver
	// catVer is the version of the catalogue set that the query loaded, so the row names the
	// set that decided it and not one swapped in while an upstream lookup ran.
	catVer uint64
}

func (r *recInfo) fromFinal(f *sharedpolicy.Final) {
	r.action, r.stage, r.ref, r.location, r.flags, r.trafficCat = f.Action, f.Stage, f.Ref, f.Location, f.Flags, f.TrafficCat
}

// capResolver remembers the first true answer of the qname, so a Full row can carry the
// CNAME chain and the first address without a second lookup (p5-analytics 4.2). Only the
// query's own goroutine calls it.
type capResolver struct {
	inner sharedpolicy.Resolver
	// qn is a copy: a pointer to the caller's name would make that name heap-allocated for every
	// query, and only a Full query makes a capture.
	qn  names.Name
	ans *sharedpolicy.TrueAnswer
	got bool
}

func (c *capResolver) Lookup(ctx context.Context, n names.Name, qtype uint16, p sharedpolicy.ResolveParams) (*sharedpolicy.TrueAnswer, error) {
	a, err := c.inner.Lookup(ctx, n, qtype, p)
	if !c.got && n.Equal(&c.qn) {
		c.got, c.ans = true, a
	}
	return a, err
}

// resolverFor is the resolver a query is decided with: the plain one, or at Full the
// capturing wrapper.
func (h *Handler) resolverFor(level commonv1.AnalyticsLevel, qn names.Name) (sharedpolicy.Resolver, *capResolver) {
	if h.cfg.Recorder == nil || level != commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL {
		return h.cfg.Resolver, nil
	}
	c := &capResolver{inner: h.cfg.Resolver, qn: qn}
	return c, c
}

var eventPool = sync.Pool{New: func() any { return new(Event) }}

// record reports an answered query to the recorder.
func (h *Handler) record(req *listen.Request, id *ident, qn *names.Name, res *result, sv *Serving, now time.Time, start time.Time) {
	ri := &res.rec
	ev := eventPool.Get().(*Event)
	chain, qbuf := ev.Chain[:0], ev.qbuf[:0]
	*ev = Event{
		At: now, Source: req.Source.Addr().Unmap(), Protocol: protocolOf(req.Transport),
		Endpoint: id.st.id, Account: accountOf(id.st.rec, id.st.id), Client: ri.client, Window: ri.window, ProfileIDs: ri.pids, Level: ri.level,
		QName: append(qbuf, qn.Wire()...), qbuf: qbuf, QType: req.Msg.Question[0].Qtype,
		Action: ri.action, Stage: ri.stage, Ref: ri.ref, Location: ri.location, Flags: ri.flags, TrafficCat: ri.trafficCat,
		ConfigSeq: sv.img.Seq(), Chain: chain,
	}
	if m := res.rep.Msg; m != nil {
		ev.RCode = uint16(m.Rcode)
	}
	ev.CatalogVersion = ri.catVer
	if c := ri.capt; c != nil && c.ans != nil {
		for i := range c.ans.Chain {
			ev.Chain = append(ev.Chain, c.ans.Chain[i].Wire())
		}
		for i := range c.ans.Answer {
			if a, ok := c.ans.Answer[i].Addr(); ok {
				ev.AnswerAddr = a
				break
			}
		}
	}
	ev.Latency = time.Since(start)
	h.cfg.Recorder.Record(ev)
	ev.qbuf = ev.QName[:0] // keep the grown buffer for the next query
	ev.QName, ev.Chain = nil, ev.Chain[:0]
	eventPool.Put(ev)
}

// recordRefusal is the counter-only record of a query that 4b refused (p5-analytics 4.6),
// at Some and Full. A refused query has no stack, so every id but the Endpoint's and the
// client's is zero. A refusal whose Endpoint has no record (a revoked claim with no
// record on this node) has no level and records nothing.
func (h *Handler) recordRefusal(req *listen.Request, id *ident, g gateResult, now time.Time) {
	if h.cfg.Recorder == nil || id.st == nil {
		return
	}
	level, client := id.levelOf()
	if level < commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME {
		return
	}
	reason := telemetryv1.RefusalReason_REFUSAL_REASON_REVOKED
	switch {
	case g.auth:
		reason = telemetryv1.RefusalReason_REFUSAL_REASON_NOT_AUTHORIZED
	case g.hard:
		reason = telemetryv1.RefusalReason_REFUSAL_REASON_HARD_DISABLED
	}
	ev := eventPool.Get().(*Event)
	chain := ev.Chain[:0]
	*ev = Event{At: now, Source: req.Source.Addr().Unmap(), Protocol: protocolOf(req.Transport), Endpoint: id.st.id, Account: accountOf(id.st.rec, id.st.id), Client: client, Level: level, Refusal: reason, Chain: chain}
	h.cfg.Recorder.Record(ev)
	eventPool.Put(ev)
}
