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
)

type Backend interface {
	Route(n *names.Name, qtype uint16) string
	Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error)
}

const FetchDeadline = 8 * time.Second

type Resolver struct {
	Cache    *cache.Cache
	Segment  cache.Segment
	Backend  Backend
	Deadline time.Duration

	Rejected func()

	Refusal func(err error) bool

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

func (r *Resolver) noteGate(n names.Name, c netclass.Class) {
	r.gmu.Lock()
	defer r.gmu.Unlock()
	if r.gated == nil || len(r.gated) >= maxGateMarks {
		r.gated = make(map[string]gateMark, 64)
	}
	r.gated[string(n.Wire())] = gateMark{class: c, at: time.Now()}
}

func (r *Resolver) GateClass(n names.Name) (netclass.Class, bool) {
	r.gmu.Lock()
	defer r.gmu.Unlock()
	m, ok := r.gated[string(n.Wire())]
	if !ok || time.Since(m.at) > gateMarkLife {
		return 0, false
	}
	return m.class, true
}

func (r *Resolver) Lookup(ctx context.Context, n names.Name, qtype uint16, p sharedpolicy.ResolveParams) (*sharedpolicy.TrueAnswer, error) {

	gen := r.Cache.Generation(r.Segment)
	key := cache.KeyOf(n, qtype, sharedpolicy.ClassIN, p, r.Backend.Route(&n, qtype))
	if a, ok := r.Cache.Get(r.Segment, key); ok {
		return a, nil
	}
	a, err := r.Cache.Do(r.Segment, key, ctx.Done(), func() (*sharedpolicy.TrueAnswer, error) {
		return r.fetch(n, qtype, p, key, gen), nil
	})
	if err != nil {
		return failedAnswer(n), nil
	}
	return a, nil
}

func failedAnswer(n names.Name) *sharedpolicy.TrueAnswer {
	return &sharedpolicy.TrueAnswer{RCode: sharedpolicy.RCodeServFail, Failed: true, Chain: []names.Name{n}}
}

func (r *Resolver) fetch(n names.Name, qtype uint16, p sharedpolicy.ResolveParams, key cache.Key, gen uint64) *sharedpolicy.TrueAnswer {
	d := r.Deadline
	if d <= 0 {
		d = FetchDeadline
	}
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()

	q := new(dns.Msg)
	q.SetQuestion(NameToDNS(n), qtype)
	q.RecursionDesired = true
	q.CheckingDisabled = p.EffectiveCD
	payload := r.SrcPayload
	if payload == 0 {
		payload = 1232
	}
	q.SetEdns0(payload, true)
	if p.ECS.IsValid() {
		q.IsEdns0().Option = append(q.IsEdns0().Option, subnetOption(p.ECS))
	}
	resp, _, err := r.Backend.Exchange(ctx, q)
	if err != nil || resp == nil {
		r.failed.Add(1)
		a := failedAnswer(n)
		if err != nil && r.Refusal != nil && r.Refusal(err) {
			a.RCode = sharedpolicy.RCodeRefused
		}
		return a
	}
	a := TrueAnswerFromMsg(n, resp)
	if a.Failed {
		return a
	}

	if v := r.Cache.Gate().Check(n, a); !v.OK {
		if r.Rejected != nil {
			r.Rejected()
		}
		r.noteGate(n, v.Class)
		return failedAnswer(n)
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
