package policy

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/cache"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve"
)

// fixedUpstream answers every A question with one address.
type fixedUpstream struct{ ip string }

func (u fixedUpstream) Exchange(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
	m := new(dns.Msg)
	m.SetReply(req)
	if req.Question[0].Qtype == dns.TypeA {
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A: net.ParseIP(u.ip)}}
	}
	return m, nil
}

// An upstream that hands back a private address for a public name (an injected
// answer, R25) does not end the walk: the next one is asked and its answer is
// served. With nothing better the name fails and is remembered as refused by the
// gate, and every refused reply is counted once (T-403-node-dns-2).
//
// Mutations: fetch installs no reply check (the first case fails); Router.Exchange
// drops a refused reply and returns ErrNoPath (no gate class in the second case);
// fetch counts a reply twice or not at all.
func TestGateRefusedReplyGoesToTheNextUpstream(t *testing.T) {
	for _, c := range []struct {
		name     string
		ips      []string
		want     string // the address served, "" for a failed lookup
		rejected int64
	}{
		{"the second is good", []string{"10.10.34.36", "192.0.2.9"}, "192.0.2.9", 1},
		{"every one is refused", []string{"10.10.34.36", "10.10.34.35"}, "", 2},
		{"the only one is refused", []string{"10.10.34.36"}, "", 1},
		{"the first is good", []string{"192.0.2.9", "10.10.34.36"}, "192.0.2.9", 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			var members []resolve.Member
			for i, ip := range c.ips {
				members = append(members, resolve.Member{ID: [16]byte{byte(i + 1)}, X: fixedUpstream{ip}, Every: time.Hour})
			}
			r, err := resolve.NewRouter(resolve.RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, Upstreams: members})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(r.Close)
			var rejected atomic.Int64
			res := &Resolver{Cache: cache.New(cache.Config{}), Segment: cache.Shared, Backend: r, Rejected: func() { rejected.Add(1) }}
			n, err := names.FromString("public.example.com")
			if err != nil {
				t.Fatal(err)
			}
			a, err := res.Lookup(context.Background(), n, dns.TypeA, sharedpolicy.ResolveParams{})
			if err != nil {
				t.Fatal(err)
			}
			switch {
			case c.want == "" && !a.Failed:
				t.Fatalf("served %+v", a.Answer)
			case c.want != "" && (a.Failed || len(a.Answer) != 1):
				t.Fatalf("failed or empty: %+v", a)
			}
			if got := rejected.Load(); got != c.rejected {
				t.Fatalf("%d replies counted as refused, want %d", got, c.rejected)
			}
			if _, gated := res.GateClass(n); gated != (c.want == "") {
				t.Fatalf("gate mark = %v", gated)
			}
		})
	}
}
