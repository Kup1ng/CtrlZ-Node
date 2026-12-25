package dns

import (
	"testing"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// T345F D2: a zone that lies under another zone of the same node (dns.test and dns.x.dns.test) can
// only come from a row written before the 9.2 rule, but the node must still own every name by the
// longest zone, whatever order the zones are listed in. The outer zone also "contains" every name of
// the inner one, so a first-match choice made the inner apex a name of the outer zone, parsed the
// inner resolver names as malformed and left the SOA, the NODATA and the role names with the wrong owner.
const nestedInner = "dns.x." + testZone

func nestedWorld(t *testing.T, innerFirst bool) *world {
	t.Helper()
	w := newWorld(t)
	zs := []names.Name{names.MustString(testZone), names.MustString(nestedInner)}
	if innerFirst {
		zs[0], zs[1] = zs[1], zs[0]
	}
	w.h.SetSettings(NewSettings(zs, w.settings.panel, w.settings.selfIP, false))
	return w
}

func bothOrders(t *testing.T, f func(t *testing.T, w *world)) {
	t.Helper()
	for name, innerFirst := range map[string]bool{"outer first": false, "inner first": true} {
		t.Run(name, func(t *testing.T) { f(t, nestedWorld(t, innerFirst)) })
	}
}

func TestTwoZonesNested(t *testing.T) {
	bothOrders(t, func(t *testing.T, w *world) {
		inner := qopt{t: listen.DoT, sni: nestedInner}
		outer := qopt{t: listen.DoT, sni: testZone}
		// The inner apex SOA is owned by the inner zone, the outer's by the outer.
		for _, c := range []struct {
			o    qopt
			zone string
		}{{inner, nestedInner}, {outer, testZone}} {
			r := w.call(c.o, c.zone, dns.TypeSOA)
			if len(r.Msg.Answer) != 1 || r.Msg.Answer[0].Header().Name != c.zone+"." {
				t.Fatalf("SOA of %s: %v", c.zone, r.Msg)
			}
			if soa := r.Msg.Answer[0].(*dns.SOA); soa.Ns != "ns1."+c.zone+"." {
				t.Errorf("SOA of %s names %s as its server", c.zone, soa.Ns)
			}
		}
		// A resolver name, a verify name and a reserved name of the inner zone answer.
		wantA(t, "rid under the inner zone", w.call(inner, rid(epA)+"."+nestedInner, dns.TypeA), "8.8.8.8")
		wantA(t, "verify of the inner zone", w.call(inner, newLabel(t)+".verify."+nestedInner, dns.TypeA), selfDNSIP)
		wantA(t, "ns1 of the inner zone", w.call(inner, "ns1."+nestedInner, dns.TypeA), selfDNSIP)
		// An outer rid still answers, and a verify name of the outer zone too.
		wantA(t, "rid under the outer zone", w.call(outer, rid(epA)+"."+testZone, dns.TypeA), "8.8.8.8")
		wantA(t, "verify of the outer zone", w.call(outer, newLabel(t)+".verify."+testZone, dns.TypeA), selfDNSIP)
		// A name that exists in no zone is NODATA under the zone that owns it: the SOA of a NODATA
		// answer for an inner name is the inner zone's.
		r := w.call(inner, "ns1."+nestedInner, dns.TypeMX)
		if len(r.Msg.Ns) != 1 || r.Msg.Ns[0].Header().Name != nestedInner+"." {
			t.Errorf("NODATA under the inner zone is owned by %v", r.Msg.Ns)
		}
	})
}

// Two tenants over the nested pair: A's resolver name under the inner zone is A on DoT (SNI), DoH
// (:authority) and DoQ, never B and never another rid; B's under the outer zone is B; and an rid the
// image does not know under the inner zone gets what an unknown rid gets under the outer one.
func TestTwoZonesNestedTwoTenants(t *testing.T) {
	bothOrders(t, func(t *testing.T, w *world) {
		const q = "www.example.com" // A blocks it (0.0.0.0), B passes it (192.0.2.20)
		cases := []struct {
			label string
			o     qopt
			want  string
		}{
			{"A over DoT, inner", qopt{t: listen.DoT, sni: rid(epA) + "." + nestedInner}, "0.0.0.0"},
			{"A over DoQ, inner", qopt{t: listen.DoQ, sni: rid(epA) + "." + nestedInner}, "0.0.0.0"},
			{"A over DoH, inner", qopt{t: listen.DoH, sni: "x." + nestedInner, http: dohInfo("/"+tok(epA), rid(epA)+"."+nestedInner)}, "0.0.0.0"},
			{"A over DoH3, inner", qopt{t: listen.DoH3, sni: "x." + nestedInner, http: dohInfo("/"+tok(epA), rid(epA)+"."+nestedInner)}, "0.0.0.0"},
			{"B over DoT, inner", qopt{t: listen.DoT, sni: rid(epB) + "." + nestedInner}, "192.0.2.20"},
			{"B over DoT, outer", qopt{t: listen.DoT, sni: rid(epB) + "." + testZone}, "192.0.2.20"},
			{"B over DoH, outer", qopt{t: listen.DoH, sni: "x." + testZone, http: dohInfo("/"+tok(epB), rid(epB)+"."+testZone)}, "192.0.2.20"},
			{"A over DoT, outer", qopt{t: listen.DoT, sni: rid(epA) + "." + testZone}, "0.0.0.0"},
		}
		for _, c := range cases {
			wantA(t, c.label, w.call(c.o, q, dns.TypeA), c.want)
		}
		// A's token under B's rid in the inner zone is no one's: 404, as in a single zone.
		r := w.call(qopt{t: listen.DoH, http: dohInfo("/"+tok(epA), rid(epB)+"."+nestedInner)}, q, dns.TypeA)
		if r.Status != 404 {
			t.Fatalf("token of A on B's rid: %+v", r)
		}
		// An unknown rid under the inner zone is not served under another tenant's identity.
		unknown := rid(30)
		got := w.call(qopt{t: listen.DoT, sni: unknown + "." + nestedInner}, q, dns.TypeA)
		want := w.call(qopt{t: listen.DoT, sni: unknown + "." + testZone}, q, dns.TypeA)
		if rcodeOf(got) != rcodeOf(want) || rcodeOf(got) != "REFUSED" {
			t.Fatalf("unknown rid: inner %s, outer %s", rcodeOf(got), rcodeOf(want))
		}
		if len(aAddrs(got.Msg)) != 0 {
			t.Fatalf("an unknown rid under the inner zone got an answer: %v", got.Msg)
		}
	})
}
