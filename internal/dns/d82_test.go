package dns

// SC 5.2b at the Handler: the three addresses of a node. A query to FREE_IP is never
// identified and goes to the free path; a query to DNS_IP is never free; the role TXT
// answers on both Plain listeners; and the role hold stops everything else on them.

import (
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

const (
	claimedSrc = "127.0.0.1"    // the Plain DNS claim of epA
	otherFree  = "203.0.113.9"  // the free_ip of node 1 of the test table
	selfFreeIP = "198.51.100.5" // this node's own advertised FREE_IP
)

// freeTableImage is the world's image with a PairTable whose node 1 has a free_ip, which
// is how a D82 hub's table arrives (NodeEntry.free_ip).
type freeTableImage struct {
	Image
	pt *policyv1.PairTable
}

func (f *freeTableImage) PairTable() *policyv1.PairTable { return f.pt }

func withFreeNode(w *world) {
	pt := proto.Clone(storetest.Table(3, 0)).(*policyv1.PairTable)
	pt.Nodes[1].FreeIp = netip.MustParseAddr(otherFree).AsSlice()
	w.h.SetImage(&freeTableImage{Image: w.h.srv.Load().Image(), pt: pt})
}

// Test 1: a source with a compiled claim queries FREE_IP and gets the free answer: it is
// not identified, so no activity, no learned address, and the counter says answered. The
// same source on DNS_IP is identified and does leave activity.
func TestFreeIPNeverIdentifiesAClaimedSource(t *testing.T) {
	w := newWorld(t)
	r := newRig(t, w)
	rep := w.call(qopt{t: listen.TCP, src: claimedSrc, free: true}, "d82-claimed.example.com", dns.TypeA)
	if !answered(rep, "192.0.2.99") || r.n(oAnswered) != 1 {
		t.Fatalf("free answer for a claimed source: %v counts %v", rep.Msg, r.counts)
	}
	if l, a := w.rep.counts(); l != 0 || a != 0 {
		t.Fatalf("a query to FREE_IP left a trace: learned %d activity %d", l, a)
	}
	// The identified listener does identify it (epA, Default Block: no free path, a profile).
	w.call(qopt{t: listen.TCP, src: claimedSrc}, "d82-claimed.example.com", dns.TypeA)
	if _, a := w.rep.counts(); a == 0 {
		t.Fatal("the control query to DNS_IP left no activity: the test would pass for nothing")
	}
	if r.n(oAnswered) != 1 {
		t.Fatalf("a query to DNS_IP moved a free counter: %v", r.counts)
	}
}

// Test 2: an unclaimed source on DNS_IP gets REFUSED with free DNS on and with it off, on
// both Plain transports, and no free counter moves and no resolver is asked.
func TestUnclaimedSourceOnDNSIPIsRefusedAndNeverFree(t *testing.T) {
	w := newWorld(t)
	r := newRig(t, w)
	for _, on := range []bool{true, false} {
		r.env.on.Store(on)
		for _, o := range []qopt{{t: listen.UDP, src: stranger, validated: vptr(false)}, {t: listen.TCP, src: stranger}} {
			if rep := w.call(o, "d82-stranger.example.com", dns.TypeA); rcodeOf(rep) != "REFUSED" {
				t.Fatalf("on=%v %s: %v", on, o.t, rcodeOf(rep))
			}
		}
	}
	// myip and a wildcard row that needs a lookup get the same, and the free path is not told.
	for _, name := range []string{"myip." + testZone, "pick-any-name.metric.gstatic.com"} {
		if rep := w.call(qopt{t: listen.TCP, src: stranger}, name, dns.TypeA); rcodeOf(rep) != "REFUSED" {
			t.Fatalf("%s: %v", name, rcodeOf(rep))
		}
	}
	if r.total() != 0 || r.back.total.Load() != 0 || w.back.total.Load() != 0 {
		t.Fatalf("a query to DNS_IP reached the free path: counts %v", r.counts)
	}
}

// Test 3: a query from a node's dns_ip or free_ip to a node's DNS_IP or FREE_IP gets no
// reply, and only the FREE_IP side counts it.
func TestNodeSourcesGetNoReplyOnEitherListener(t *testing.T) {
	w := newWorld(t)
	r := newRig(t, w)
	withFreeNode(w)
	for _, src := range []string{nodeSrc, otherFree} {
		for _, free := range []bool{false, true} {
			rep := w.call(qopt{t: listen.TCP, src: src, free: free}, "d82-hop.example.com", dns.TypeA)
			if !rep.Drop || rep.Msg != nil {
				t.Fatalf("src %s free=%v: %+v", src, free, rep)
			}
		}
	}
	if got := r.n(oHop); got != 2 {
		t.Fatalf("hop counted %d, want the 2 queries to FREE_IP only", got)
	}
	if r.back.total.Load() != 0 {
		t.Fatal("a node's own address reached the resolver")
	}
}

// the role TXT of both Plain listeners (SC 5.2b, Role check).
func roleQuery(w *world, o qopt) listen.Reply {
	return w.call(o, "role.verify."+testZone, dns.TypeTXT)
}

func txtOf(r listen.Reply) string {
	if r.Msg == nil || len(r.Msg.Answer) != 1 {
		return ""
	}
	t, ok := r.Msg.Answer[0].(*dns.TXT)
	if !ok || len(t.Txt) != 1 || t.Hdr.Ttl != 0 {
		return ""
	}
	return t.Txt[0]
}

// The DNS_IP listener names its role and dns_advertised_ip, the FREE_IP one its role and
// free_advertised_ip, over TCP, held or not, and leaves no trace and no counter. Over UDP
// the same name gets an empty TC reply on both listeners, whatever the type, and never
// anything larger than the query (no reflector, no oracle).
func TestRoleTXTNamesTheListenersRole(t *testing.T) {
	w := newWorld(t)
	r := newRig(t, w)
	w.h.SetSettings(NewSettings(w.settings.zones, w.settings.panel, w.settings.selfIP, false).WithFreeIP(netip.MustParseAddr(selfFreeIP)))
	var held atomic.Bool
	w.h.cfg.Held = held.Load
	for _, h := range []bool{false, true} {
		held.Store(h)
		if got := txtOf(roleQuery(w, qopt{t: listen.TCP, src: stranger, validated: vptr(false)})); got != "dns "+selfDNSIP {
			t.Fatalf("held=%v TCP DNS_IP: %q", h, got)
		}
		if got := txtOf(roleQuery(w, qopt{t: listen.TCP, src: stranger, validated: vptr(false), free: true})); got != "free "+selfFreeIP {
			t.Fatalf("held=%v TCP FREE_IP: %q", h, got)
		}
		for _, free := range []bool{false, true} {
			for _, typ := range []uint16{dns.TypeTXT, dns.TypeA, dns.TypeANY} {
				for _, edns := range []bool{false, true} {
					q := new(dns.Msg)
					q.SetQuestion("role.verify."+testZone+".", typ)
					if edns {
						q.SetEdns0(4096, true)
					}
					rep := w.callMsg(qopt{t: listen.UDP, src: stranger, validated: vptr(false), free: free}, q)
					if !rep.NoCookie || rep.Msg == nil || !rep.Msg.Truncated || len(rep.Msg.Answer)+len(rep.Msg.Ns)+len(rep.Msg.Extra) != 0 || rep.Msg.Rcode != dns.RcodeSuccess {
						t.Fatalf("held=%v UDP free=%v type %d edns=%v: %v", h, free, typ, edns, rep.Msg)
					}
					if in, out := q.Len(), rep.Msg.Len(); out > in {
						t.Fatalf("held=%v UDP free=%v type %d: reply of %d bytes to a query of %d", h, free, typ, out, in)
					}
				}
			}
		}
	}
	// A claimed source is told the same: the answer is of the listener, not the source.
	if got := txtOf(roleQuery(w, qopt{t: listen.TCP, src: claimedSrc})); got != "dns "+selfDNSIP {
		t.Fatalf("claimed source: %q", got)
	}
	// Any other type of the name is NODATA, as for a verify name.
	if rep := w.call(qopt{t: listen.TCP, src: stranger}, "role.verify."+testZone, dns.TypeA); rep.Msg == nil || rep.Msg.Rcode != dns.RcodeSuccess || len(rep.Msg.Answer) != 0 {
		t.Fatalf("A of the role name: %v", rep.Msg)
	}
	// No trace: no activity, no learned address, no free counter, no verify observation.
	if l, a := w.rep.counts(); l != 0 || a != 0 {
		t.Fatalf("the role check left a report: %d %d", l, a)
	}
	if r.total() != 0 {
		t.Fatalf("the role check moved a free counter: %v", r.counts)
	}
	if got := w.h.verify.anon.Len() + w.h.verify.ident.Len(); got != 0 {
		t.Fatalf("the role check wrote %d verify observations", got)
	}
}

// A FREE_IP listener of a node with no advertised free address answers REFUSED to the role
// name, which the hub reads as no result and never as a mismatch.
func TestRoleTXTWithNoAdvertisedAddressIsRefused(t *testing.T) {
	w := newWorld(t)
	if rep := roleQuery(w, qopt{t: listen.TCP, src: stranger, free: true}); rcodeOf(rep) != "REFUSED" {
		t.Fatalf("%v", rcodeOf(rep))
	}
}

// While held, both Plain listeners answer REFUSED to everything but the role TXT, before
// identity and before the free order: a claimed source is not identified, a stranger on
// FREE_IP gets no free answer, nothing is counted or reported, and the encrypted
// transports are not touched.
func TestHeldPlainListenersAnswerOnlyTheRoleTXT(t *testing.T) {
	w := newWorld(t)
	r := newRig(t, w)
	var held atomic.Bool
	held.Store(true)
	w.h.cfg.Held = held.Load
	for _, o := range []qopt{
		{t: listen.UDP, src: stranger, validated: vptr(false)}, {t: listen.TCP, src: stranger},
		{t: listen.TCP, src: claimedSrc}, {t: listen.UDP, src: claimedSrc, validated: vptr(true)},
		freeUDP(stranger), freeTCP(stranger), freeTCP(claimedSrc), freeTCP(nodeSrc),
	} {
		rep := w.call(o, "d82-held.example.com", dns.TypeA)
		if rcodeOf(rep) != "REFUSED" || rep.Drop {
			t.Fatalf("held %+v: %v drop=%v", o, rcodeOf(rep), rep.Drop)
		}
	}
	if l, a := w.rep.counts(); l != 0 || a != 0 || r.total() != 0 || r.back.total.Load() != 0 || w.back.total.Load() != 0 {
		t.Fatalf("a held query left a trace: reports %d %d, free counts %v", l, a, r.counts)
	}
	// DoT is not held: its identity is the resolver id, not the source address.
	if rep := w.dot(epA, "www.example.com", dns.TypeA); rep.Msg == nil || rcodeOf(rep) == "REFUSED" {
		t.Fatalf("DoT was held: %v", rep.Msg)
	}
	// Lifted, the same queries are served again.
	held.Store(false)
	if rep := w.call(freeTCP(stranger), "d82-held.example.com", dns.TypeA); !answered(rep, "192.0.2.99") {
		t.Fatalf("after the hold: %v", rep.Msg)
	}
}

// The free counters are of FREE_IP only: a hop-guard drop on DNS_IP is not counted.
func TestDNSIPDropsAreNotFreeCounters(t *testing.T) {
	w := newWorld(t)
	r := newRig(t, w)
	if rep := w.call(qopt{t: listen.TCP, src: nodeSrc}, "d82-dns-hop.example.com", dns.TypeA); !rep.Drop {
		t.Fatalf("%+v", rep)
	}
	if r.total() != 0 {
		t.Fatalf("counted: %v", r.counts)
	}
	_ = commonv1.Protocol_PROTOCOL_TCP
	_ = telemetryv1.FreeOutcome_FREE_OUTCOME_HOP
}
