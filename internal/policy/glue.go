// Package policy is the node's hot-path glue around the shared evaluator
// (contract section 1: "node internal/policy holds hot-path glue only").
//
// It converts compiled records into the evaluator's runtime types
// (policy.EndpointView, policy.Stack), loads profile blobs, and supplies the
// Resolver port backed by the cache and router. It must not contain a decision
// rule of its own: every rule lives in the shared module and is pinned by the
// golden vectors, which this package runs (R45).
package policy

import (
	"context"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/cache"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/replycheck"
)

// Backend is the router the resolver sends misses to. *resolve.Router is one;
// a test can stand in. Route names the path a question takes, which is part of
// the cache key.
type Backend interface {
	Route(n *names.Name, qtype uint16) string
	Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error)
}

// FetchDeadline bounds one miss from start to finish, failover included. It is
// the deadline of a fetch that belongs to no caller (see cache.Do), so a client
// that goes away cannot cancel the answer others wait for.
const FetchDeadline = 8 * time.Second

// Resolver adapts the node's cache and router to the evaluator's Resolver port.
// One Resolver serves one cache segment: the identified path builds one over
// cache.Shared and its Unbound, the free path (W9) another over cache.Free and
// the free Unbound, so no lookup can cross from one to the other (T-559).
type Resolver struct {
	Cache    *cache.Cache
	Segment  cache.Segment
	Backend  Backend
	Deadline time.Duration // 0 means FetchDeadline

	// Rejected counts answers the Sanity Gate refused; it is nil-safe and holds
	// no name or address (SC 5.2a).
	Rejected func()

	// Refusal, when set, picks the Backend errors that mean "turned away, not
	// failed" (the free path's full pools). Such a lookup is still Failed, so every
	// consumer treats it as SERVFAIL, but its RCode is REFUSED and the free path
	// answers with that. The cause rides in the answer, so a caller that shared the
	// fetch sees it too.
	Refusal func(err error) bool

	// Shed, when set, picks the Backend errors that mean the account of the lookup
	// was turned away: it, or the source inside it, holds its share of an upstream's
	// streams (p4-nodes 7.7). The fetch is shared between callers of every account,
	// so a caller that only joined such a fetch asks once more, under its own account
	// and source. The answer stays SERVFAIL. The Backend may give a reply with such an
	// error: the account was turned away at one upstream and another's reply fails the
	// name (resolve.Router.Exchange). The caller whose fetch it is gets what the reply
	// says; a joiner asks again all the same.
	Shed func(err error) bool

	// SrcPayload is the EDNS payload size of the query sent upstream.
	SrcPayload uint16

	failed atomic.Uint64

	gmu   sync.Mutex
	gated map[string]gateMark
}

type gateMark struct {
	class netclass.Class
	at    time.Time
}

const (
	gateMarkLife = 2 * time.Minute
	maxGateMarks = 4096
)

// noteGate remembers that the Sanity Gate refused the answer for a name, and which
// class it was. A refused answer is a failed lookup and is not cached, so this is
// the only trace of why it failed, for the one caller that must tell an injected
// answer (a filtered name, which goes to the exit by name) from a private or
// loopback one (a name that must not be dialled at all, p4b-proxy 5.3). The class
// holds no address, and the table is bounded.
func (r *Resolver) noteGate(n names.Name, c netclass.Class) {
	r.gmu.Lock()
	defer r.gmu.Unlock()
	if r.gated == nil || len(r.gated) >= maxGateMarks {
		r.gated = make(map[string]gateMark, 64)
	}
	r.gated[string(n.Wire())] = gateMark{class: c, at: time.Now()}
}

// GateClass reports the class of the last Sanity Gate refusal for a name, within
// two minutes of it. ok is false when the Gate has not refused the name lately.
func (r *Resolver) GateClass(n names.Name) (netclass.Class, bool) {
	r.gmu.Lock()
	defer r.gmu.Unlock()
	m, ok := r.gated[string(n.Wire())]
	if !ok || time.Since(m.at) > gateMarkLife {
		return 0, false
	}
	return m.class, true
}

// Lookup implements the shared policy.Resolver. It reads through the cache, and
// on a miss asks the router for the question, applies the Sanity Gate, and
// stores the true answer. A failure is an answer with Failed set, never an
// error: the evaluator turns it into SERVFAIL (SC 5.12), and nothing failed is
// stored.
func (r *Resolver) Lookup(ctx context.Context, n names.Name, qtype uint16, p sharedpolicy.ResolveParams) (*sharedpolicy.TrueAnswer, error) {
	a, _ := r.LookupTurned(ctx, n, qtype, p)
	return a, nil
}

// LookupTurned is Lookup for a caller that remembers a failure (the verdict of p4b-proxy 5.3):
// turned says the lookup was turned away because its account holds its share of an upstream's
// streams (Shed) and no upstream replied to it. The answer is Lookup's.
func (r *Resolver) LookupTurned(ctx context.Context, n names.Name, qtype uint16, p sharedpolicy.ResolveParams) (
	a *sharedpolicy.TrueAnswer, turned bool) {
	a, mine := r.lookup(ctx, n, qtype, p)
	if ofAShare(a) && !mine {
		a, mine = r.lookup(ctx, n, qtype, p)
	}
	if ofAShare(a) && !mine {
		// Two fetches of another account in a row. A third flight could be another's again, so
		// this one is asked with no flight to join: what comes back is the caller's own, and
		// another account's quota never decides it. Its own quota still bounds how many run.
		a = r.alone(ctx, n, qtype, p)
	}
	if ofAShare(a) {
		return failedAnswer(n), a.RCode == rcodeShed
	}
	return a, false
}

// alone is one fetch of this caller's own, shared with nobody. Like a shared one it does not end
// with ctx, only the wait for it does, and a panic in it fails the lookup and not the process.
func (r *Resolver) alone(ctx context.Context, n names.Name, qtype uint16, p sharedpolicy.ResolveParams) *sharedpolicy.TrueAnswer {
	gen := r.Cache.Generation(r.Segment)
	key := cache.KeyOf(n, qtype, sharedpolicy.ClassIN, p, r.Backend.Route(&n, qtype))
	base := context.WithoutCancel(ctx)
	done := make(chan *sharedpolicy.TrueAnswer, 1)
	go func() {
		defer func() {
			if recover() != nil {
				done <- failedAnswer(n)
			}
		}()
		done <- r.fetch(base, n, qtype, p, key, gen)
	}()
	select {
	case a := <-done:
		return a
	case <-ctx.Done():
		return failedAnswer(n)
	}
}

// rcodeShed and rcodeShedReplied mark, between fetch and Lookup, the failed answer of
// a fetch whose account was turned away by an upstream: with the first no upstream
// replied, with the second another one did and its reply failed the name. They are no
// DNS RCODE and leave Lookup in no answer.
const (
	rcodeShed        uint16 = 0xffff
	rcodeShedReplied uint16 = 0xfffe
)

// ofAShare says that an account's share of the streams had a part in the failure, so
// the answer is for the caller whose fetch it was and for no other.
func ofAShare(a *sharedpolicy.TrueAnswer) bool {
	return a.RCode == rcodeShed || a.RCode == rcodeShedReplied
}

// lookup is one pass of Lookup: mine says that the answer is of a fetch this call
// began, so made under this caller's own account.
func (r *Resolver) lookup(ctx context.Context, n names.Name, qtype uint16, p sharedpolicy.ResolveParams) (answer *sharedpolicy.TrueAnswer, mine bool) {
	// Read before the route and the backend are used: a Purge after this point
	// (a resolve change) makes the Put of this fetch a no-op (p4n-W7-r2-3).
	gen := r.Cache.Generation(r.Segment)
	key := cache.KeyOf(n, qtype, sharedpolicy.ClassIN, p, r.Backend.Route(&n, qtype))
	if a, ok := r.Cache.Get(r.Segment, key); ok {
		return a, false
	}
	// The fetch is shared and belongs to no caller, so it does not end with ctx
	// (cache.Do). It keeps ctx's values, which say what the free pools need to know
	// of the miss that started it (freelimit.Unverified, account).
	base := context.WithoutCancel(ctx)
	// Written by the flight this call starts, and read only after Do returned its
	// answer, which is after the flight ended.
	started := false
	a, err := r.Cache.Do(r.Segment, key, ctx.Done(), func() (*sharedpolicy.TrueAnswer, error) {
		started = true
		return r.fetch(base, n, qtype, p, key, gen), nil
	})
	if err != nil {
		return failedAnswer(n), false
	}
	return a, started
}

func failedAnswer(n names.Name) *sharedpolicy.TrueAnswer {
	return &sharedpolicy.TrueAnswer{RCode: sharedpolicy.RCodeServFail, Failed: true, Chain: []names.Name{n}}
}

func (r *Resolver) fetch(base context.Context, n names.Name, qtype uint16, p sharedpolicy.ResolveParams, key cache.Key, gen uint64) *sharedpolicy.TrueAnswer {
	d := r.Deadline
	if d <= 0 {
		d = FetchDeadline
	}
	ctx, cancel := context.WithTimeout(base, d)
	defer cancel()

	// The router asks the next upstream when the gate would refuse a reply (R25),
	// so an answer injected on the way to the first one does not fail the name.
	passedOver := 0
	ctx = replycheck.With(ctx, func(m *dns.Msg) bool {
		a := TrueAnswerFromMsg(n, m)
		if a.Failed || r.Cache.Gate().Check(n, a).OK {
			return true
		}
		passedOver++
		return false
	})

	q := new(dns.Msg)
	q.SetQuestion(NameToDNS(n), qtype)
	q.RecursionDesired = true
	q.CheckingDisabled = p.EffectiveCD
	payload := r.SrcPayload
	if payload == 0 {
		payload = 1232
	}
	q.SetEdns0(payload, true) // DO: the evaluator needs the validation state and strips what the client did not ask for
	if p.ECS.IsValid() {
		q.IsEdns0().Option = append(q.IsEdns0().Option, subnetOption(p.ECS))
	}
	resp, _, err := r.Backend.Exchange(ctx, q)
	// A reply may come with an error that Shed picks. It is judged like any reply,
	// counted and noted alike; only a failure of it is marked, for the joiners.
	shed := err != nil && r.Shed != nil && r.Shed(err)
	if resp == nil || (err != nil && !shed) {
		r.failed.Add(1)
		a := failedAnswer(n)
		if err != nil && r.Refusal != nil && r.Refusal(err) {
			a.RCode = sharedpolicy.RCodeRefused
		}
		if shed {
			a.RCode = rcodeShed
		}
		return a
	}
	a := TrueAnswerFromMsg(n, resp)
	// The gate judges what the client would be handed as well as what is stored:
	// an injected answer reaches nobody (SC 5.2 step 8).
	var v cache.Verdict
	if !a.Failed {
		v = r.Cache.Gate().Check(n, a)
		// Each refused reply counts once: the walk has counted this one already when it
		// is the one it came back with, and a Backend that ran no check has not.
		if !v.OK && passedOver == 0 {
			passedOver = 1
		}
	}
	if r.Rejected != nil {
		for range passedOver {
			r.Rejected()
		}
	}
	mark := func(a *sharedpolicy.TrueAnswer) *sharedpolicy.TrueAnswer {
		if shed {
			a.RCode = rcodeShedReplied
		}
		return a
	}
	if a.Failed {
		return mark(a)
	}
	if !v.OK {
		r.noteGate(n, v.Class)
		return mark(failedAnswer(n))
	}
	_ = r.Cache.PutGen(r.Segment, key, n, a, gen)
	return a
}

func subnetOption(p netip.Prefix) *dns.EDNS0_SUBNET {
	p = p.Masked()
	fam := uint16(1)
	if p.Addr().Is6() {
		fam = 2
	}
	return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: fam, SourceNetmask: uint8(p.Bits()), SourceScope: 0, Address: p.Addr().AsSlice()}
}

var _ sharedpolicy.Resolver = (*Resolver)(nil)

// CachedA returns the true A addresses the cache already holds for a name, with
// no lookup: ok is false when it holds none. Grant safety (R9) reads it at Grant
// creation, because a Grant for a name that truly resolves to a private or
// loopback address would let a client reach it through the proxy.
//
// p is the ResolveParams of the lookup that cached the answer: the key carries
// the ECS prefix and the effective CD.
func (r *Resolver) CachedA(n names.Name, p sharedpolicy.ResolveParams) ([]netip.Addr, bool) {
	key := cache.KeyOf(n, sharedpolicy.TypeA, sharedpolicy.ClassIN, p, r.Backend.Route(&n, sharedpolicy.TypeA))
	a, ok := r.Cache.Peek(r.Segment, key)
	if !ok || a.Failed {
		return nil, false
	}
	var out []netip.Addr
	for i := range a.Answer {
		if addr, ok := a.Answer[i].Addr(); ok {
			out = append(out, addr)
		}
	}
	return out, len(out) > 0
}
