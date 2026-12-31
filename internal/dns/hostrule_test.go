package dns

// The host rule at the Put, the forwarded Put and the answer (p4b-proxy 4.2, T404-SEC-4).

import (
	"bytes"
	"context"
	"io"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	peerv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// publicA is the fake backend with a public address for every A, so that no name of these tests is
// refused for its address (R9).
type publicA struct{ *fakeBackend }

const hostRuleA = "93.184.216.50"

func (b publicA) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	q := req.Question[0]
	if q.Qtype != dns.TypeA {
		return b.fakeBackend.Exchange(ctx, req)
	}
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	m.Answer = []dns.RR{rrA(q.Name, hostRuleA)}
	return m, "", nil
}

// Two tenants: one sends everything through a location, one blocks everything with its own page. A
// name our frames carry gets PROXY_IP and a Grant, and the verdict and the serve frame of its
// connection go through the real codecs. Any other name gets the true address (the Redirect) or
// 0.0.0.0 (the block) and no Grant, as a query, as a forward from the peer and in the domain test,
// which shows for every name what the query got. It fails when the Put, the forwarded Put, the page
// choice or the domain test leaves the host rule or R9 out.
func TestOnlyANameTheFramesCarryGetsOurAddress(t *testing.T) {
	const epAll, epBlk byte = 61, 62
	var page [32]byte
	page[0] = 9
	specs := map[byte]*blob.Spec{
		epAll: {Default: blob.ActRedirect, DefaultTarget: &blob.TargetSpec{Kind: blob.TargetLocation, Location: 5}},
		epBlk: {Default: blob.ActBlock, Options: blob.Options{Present: blob.OptBlockResponse, BlockResponse: blob.BlockBranded, BlockPageHash: page}},
	}
	w, g, _ := newProxyWorldWith(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
		for id, s := range specs {
			d, h := downProfile(t, s)
			put("H"+itoa(int(id)), d, h)
			r := record(id, h)
			r.AccountHash = bytes.Repeat([]byte{id}, 16)
			addEndpoint(in, r)
		}
	})
	w.res.Backend = publicA{w.back}
	longest := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	names := []struct {
		name string
		want bool
	}{
		{"ok.example.com", true}, {"a_b.example.com", true}, {"name-.example.com", true}, {longest, true},
		{"-name.example.com", false}, {"_name.example.com", false}, {"host.example.123", false},
		{"printer.lan", false}, // carried by our frames, and refused by R9 as a name to dial
	}
	var conn uint64
	holds := func(ep byte, name string) bool {
		src := netip.MustParseAddr("127.0.0." + itoa(int(ep)))
		_, ok := g.Table().Lookup(src, 64500, wn(name), grant.WidthExact)
		return ok
	}
	for _, c := range names {
		for _, ep := range []byte{epAll, epBlk} {
			if c.name == "printer.lan" && ep == epBlk {
				continue // R9 is a rule of the name to dial, and a page dials nothing
			}
			got := aAddrs(w.plain(ep, c.name, dns.TypeA).Msg)
			if slices.Contains(got, selfDNSIP) != c.want || holds(ep, c.name) != c.want {
				t.Errorf("Endpoint %d, %q: answer %v, Grant %v, want ours %v", ep, c.name, got, holds(ep, c.name), c.want)
				continue
			}
			// What the domain test shows is what the query got, the address and the flag.
			test := domainTest(t, w, ep, c.name, uint32(dns.TypeA), "")
			var shown []string
			for _, an := range test.Answers {
				shown = append(shown, an.Data)
			}
			flagged := slices.Contains(test.Flags, sharedpolicy.FlagGrantRefused.Names()[0])
			if !slices.Equal(shown, got) || flagged == c.want {
				t.Errorf("Endpoint %d, %q: the domain test shows %v, refused %v; the query got %v", ep, c.name, shown, flagged, got)
			}
			if !c.want {
				refused := hostRuleA
				if ep == epBlk {
					refused = "0.0.0.0"
				}
				if !slices.Equal(got, []string{refused}) {
					t.Errorf("Endpoint %d, %q: %v, want %s", ep, c.name, got, refused)
				}
				continue
			}
			conn++
			src := netip.MustParseAddr("127.0.0." + itoa(int(ep)))
			v := g.Lookup(context.Background(), conn, src, wn(c.name), 443)
			want := uint8(sock.VerdictProxy)
			if ep == epBlk {
				want = uint8(sock.VerdictBlock)
			}
			if v.Kind != want {
				t.Errorf("Endpoint %d, %q: verdict %+v", ep, c.name, v)
				continue
			}
			v.ID = conn
			if err := sock.LinkCodec.Write(io.Discard, &sock.LinkMsg{Type: sock.TLinkVerdict, Verdict: v}); err != nil {
				t.Errorf("Endpoint %d, %q: verdict frame: %v", ep, c.name, err)
			}
			if ep == epBlk {
				f := &sock.ServeFrame{Name: c.name, Port: 443, Endpoint: v.Endpoint, Account: v.Account, Source: src.AsSlice(), PageHash: v.PageHash}
				if err := sock.ServeCodec.Write(io.Discard, f); err != nil {
					t.Errorf("%q: serve frame: %v", c.name, err)
				}
			}
		}
	}
	// The same names as the peer's forwards of the redirecting tenant.
	for i, c := range names {
		fw := &peerv1.GrantForward{GrantId: bytes.Repeat([]byte{byte(i + 1)}, 16), EndpointId: bytes.Repeat([]byte{epAll}, 16),
			SourcePrefix: append(netip.MustParseAddr("127.0.0.77").AsSlice(), 32), NameWire: wn(c.name), Location: 5, GrantKind: 1,
			ExpiresAt: time.Now().Add(time.Hour).Unix(), SenderConfigSeq: 7}
		b, err := proto.Marshal(fw)
		if err != nil {
			t.Fatal(err)
		}
		if ok := g.acceptForward(b, [16]byte(storetest.NodeID(1))); ok != c.want {
			t.Errorf("forward of %q accepted %v, want %v", c.name, ok, c.want)
		}
	}
}
