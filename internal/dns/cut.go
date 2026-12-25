package dns

import (
	"errors"
	"slices"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/reason"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/policy"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
)

// A cut Endpoint (p4-nodes 7.6a, D167 item 2): the node has no usable policy for it, so its
// queries get SERVFAIL. It is never answered without its filters, and a client that holds the
// other node's address asks that one. This file is the answer on the wire, the reason kept in
// the compiled state, and the list the agent gets so that it repairs the files and tells the
// admin.

// cutKeep is how long a listed Endpoint goes unasked before it is looked at without a query. A
// quiet client asks nothing, so without that look a profile that is good again would keep its
// Endpoint listed. One that is still cut stays on the list: the agent takes an Endpoint that
// left it for a cut that ended.
//
// It is far shorter than the 90 s the agent waits before it tells the hub. A query keeps an
// Endpoint from being looked at, and a client may stop asking at any moment of those 90 s, so
// with a longer time here a file repaired just after its last query would still be reported.
const cutKeep = 20 * time.Second

// The bounds of one look: the Endpoints compiled, and the distinct failing files among them,
// since each of those can be two whole reads of 64 MiB. The longest unasked go first, so what
// is left over is first at the next look.
const (
	maxLooks     = 1024
	maxLookFiles = 32
)

// cutBy marks a state that could not be compiled. A blob that failed says why and until when
// that holds; anything else is the record itself, which only a new image can change.
func (st *epState) cutBy(err error) {
	st.degraded = true
	var be *policy.BlobError
	switch {
	case errors.As(err, &be):
		st.why, st.blob, st.hasBlob, st.code, st.until = be.Why.String(), be.Hash, true, be.Code, be.Until
	case errors.Is(err, policy.ErrBlobMissing):
		st.why = sock.CutMissing
	default:
		st.why = sock.CutRecord
	}
}

// expired says a cut state is due for another compile.
func (st *epState) expired(now func() time.Time) bool {
	return !st.until.IsZero() && !now().Before(st.until)
}

type cutEntry struct {
	why     string
	code    reason.Code
	blob    [32]byte
	hasBlob bool
	seen    time.Time
}

// cutList is the Endpoints this process found it cannot serve and has not seen served since. It
// outlives the images: each NewServing hands it on, and gen keeps a compile of the image before
// from writing to it.
type cutList struct {
	mu      sync.Mutex
	gen     uint64
	m       map[[16]byte]cutEntry
	changed bool
	now     func() time.Time
	// looking is set while a look runs, so that a read that hangs holds one goroutine and
	// not one more at every Stats.
	looking atomic.Bool
}

func newCutList(now func() time.Time) *cutList {
	return &cutList{m: map[[16]byte]cutEntry{}, now: now}
}

// adopt starts a new image and returns its number. An Endpoint the image no longer serves, or
// marks Degraded itself (the agent knows that one), or that no longer answers by its policy,
// is taken off the list.
func (c *cutList) adopt(img Image) uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gen++
	for id := range c.m {
		e, ok := img.ByEndpointID(id)
		if !ok || e.Degraded || e.Record.GetAdminState() != commonv1.AdminState_ADMIN_STATE_ENABLED {
			delete(c.m, id)
			c.changed = true
		}
	}
	return c.gen
}

// note records what a compile of image gen found, or what a query has just been answered
// from: a cut state is cached, so a query is what puts back an Endpoint that a new process or
// image has not compiled yet. An Endpoint that is soft_disabled keeps its own answer and a
// hard_disabled one is refused, so neither is listed.
func (c *cutList) note(gen uint64, st *epState) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen {
		return
	}
	old, listed := c.m[st.id]
	if !st.degraded || st.why == "" || st.rec.GetAdminState() != commonv1.AdminState_ADMIN_STATE_ENABLED {
		if listed {
			delete(c.m, st.id)
			c.changed = true
		}
		return
	}
	e := cutEntry{why: st.why, code: st.code, blob: st.blob, hasBlob: st.hasBlob, seen: c.now()}
	if !listed || old.why != e.why || old.blob != e.blob {
		c.changed = true
	}
	c.m[st.id] = e
}

// quiet is the listed Endpoints to look at now: nobody has asked about them for cutKeep. The
// longest unasked first, within maxLooks and maxLookFiles.
func (c *cutList) quiet() (ids [][16]byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	old := c.now().Add(-cutKeep)
	var due [][16]byte
	for id, e := range c.m {
		if e.seen.Before(old) {
			due = append(due, id)
		}
	}
	slices.SortFunc(due, func(a, b [16]byte) int { return c.m[a].seen.Compare(c.m[b].seen) })
	files := map[[32]byte]bool{}
	for _, id := range due {
		if len(ids) == maxLooks {
			break
		}
		if e := c.m[id]; e.hasBlob && !files[e.blob] {
			if len(files) == maxLookFiles {
				continue
			}
			files[e.blob] = true
		}
		ids = append(ids, id)
	}
	return ids
}

// lookSoon compiles the listed Endpoints nobody has asked about, so that the list says what is
// cut now. It returns at once: the caller is the one goroutine that carries all telemetry of
// dns, and a compile reads files from a disk that may be the fault. What the look finds goes
// out with a later Stats, at the next second (CutsChanged).
func (s *Serving) lookSoon() {
	if !s.cuts.looking.CompareAndSwap(false, true) {
		return
	}
	ids := s.cuts.quiet()
	if len(ids) == 0 {
		s.cuts.looking.Store(false)
		return
	}
	go func() {
		defer s.cuts.looking.Store(false)
		// A state that is still held, or that only a new image can change, costs a look-up.
		for _, id := range ids {
			if e, ok := s.img.ByEndpointID(id); ok {
				s.look(e)
			}
		}
	}()
}

func (s *Serving) look(e *image.Endpoint) {
	// A record whose compile panics is listed by endpoint itself, and this runs on a goroutine
	// of its own, where a panic would end the process.
	defer func() { _ = recover() }()
	s.cuts.note(s.gen, s.endpoint(e))
}

// snapshot is what the next Stats carries: at most sock.MaxCuts entries and the count of all.
// The first of each failing profile goes first, so the agent hears of as many bad files as fit.
func (c *cutList) snapshot() ([]sock.CutEndpoint, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var first, rest []sock.CutEndpoint
	files := map[[32]byte]bool{}
	for id, e := range c.m {
		ce := sock.CutEndpoint{Why: e.why, Code: string(e.code)}
		ce.Endpoint = append(ce.Endpoint, id[:]...)
		fresh := e.hasBlob && !files[e.blob]
		if e.hasBlob {
			ce.Blob = append(ce.Blob, e.blob[:]...)
			files[e.blob] = true
		}
		switch {
		case fresh && len(first) < sock.MaxCuts:
			first = append(first, ce)
		case len(rest) < sock.MaxCuts:
			rest = append(rest, ce)
		}
	}
	out := append(first, rest[:min(len(rest), sock.MaxCuts-len(first))]...)
	return out, len(c.m)
}

// takeChanged says the list changed since it was last asked.
func (c *cutList) takeChanged() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	was := c.changed
	c.changed = false
	return was
}

// CutEndpoints is the Endpoints this process found it cannot serve, for the agent: at most
// sock.MaxCuts of them and how many there are. The ones the image marks Degraded are not in it.
// It reads no file: the list is as the last queries and looks left it.
func (h *Handler) CutEndpoints() ([]sock.CutEndpoint, int) {
	sv := h.srv.Load()
	if sv == nil {
		return nil, 0
	}
	sv.lookSoon()
	return sv.cuts.snapshot()
}

// CutsChanged says the list changed since the last call, so it must not wait for the next
// regular Stats.
func (h *Handler) CutsChanged() bool {
	sv := h.srv.Load()
	return sv != nil && sv.cuts.takeChanged()
}

// cutReply is the answer of a cut Endpoint on every transport and for every type: SERVFAIL,
// no records, nothing looked up and so nothing cached. A client that sent EDNS gets the
// Extended DNS Error 14, Not Ready, with no text: the query may come from someone else on a
// shared address.
func cutReply(q *dns.Msg) *dns.Msg {
	m := newReply(q, true)
	m.Rcode = dns.RcodeServerFailure
	if opt := m.IsEdns0(); opt != nil {
		opt.Option = append(opt.Option, &dns.EDNS0_EDE{InfoCode: dns.ExtendedErrorCodeNotReady})
	}
	return m
}

// cutAnswer is the query of a cut Endpoint. It is recorded as the degraded mode (p5-analytics
// 3.1): stage default, reference degraded. The action stays Bypass because a log row must
// carry one; the reference and the rcode say what happened.
func (h *Handler) cutAnswer(q *dns.Msg, sv *Serving, st *epState, level commonv1.AnalyticsLevel, client [16]byte) result {
	h.degraded.Add(1)
	sv.cuts.note(sv.gen, st)
	r := ans(cutReply(q))
	if level >= commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME {
		r.rec = recInfo{on: true, level: level, client: client, action: sharedpolicy.ActionBypass,
			stage: sharedpolicy.StageDefault, ref: sharedpolicy.Ref{Kind: sharedpolicy.RefDegraded},
			catVer: catalogVersion(h.catalogSet())}
	}
	return r
}

// cutDetail is the line of a Domain Test on a cut Endpoint. An Endpoint the image marks
// Degraded carries no reason: the agent marked it, for a profile that is missing or one it
// refused, and the image does not say which.
func cutDetail(why string) string {
	switch why {
	case sock.CutMissing:
		return "cut: a profile is missing"
	case sock.CutDamaged:
		return "cut: a profile is damaged"
	case sock.CutUnreadable:
		return "cut: a profile cannot be read"
	case sock.CutRefused:
		return "cut: a profile was refused"
	case sock.CutRecord:
		return "cut: the record does not compile"
	}
	return "cut: no usable profile binding"
}
