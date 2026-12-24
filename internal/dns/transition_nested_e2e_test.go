package dns

// T345F D2 end to end: a node that holds two nested zones (a row written before the 9.2 rule) keeps
// every client of either zone working. In the direction outer -> inner the clients of the old, outer
// zone keep their names; in the direction inner -> outer the clients of the old, inner zone do. The
// second is the one a first-match parse broke: <rid>.<inner> also ends with the outer zone, so the
// outer zone claimed it, found "<rid>.x" left of it and called the name malformed, and the leaf and
// the identity were then chosen by key order.
//
// As in transition_e2e_test.go the certificate provider is a model of the product one (which is
// proven in internal/dnsrole): it takes the longest zone through identity.HostZone. The CA is one
// zone CA constrained to both zones, as the production CA is in a window.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/cookie"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// nestedPKI is one CA, name-constrained to both zones, and one leaf per zone.
type nestedPKI struct {
	pool           *x509.CertPool
	outer, inner   *tls.Certificate
	outerZ, innerZ string
}

func newNestedPKI(t testing.TB, outer, inner string) *nestedPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "zone ca"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		PermittedDNSDomains: []string{outer, inner}, PermittedDNSDomainsCritical: true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	leaf := func(serial int64, zone string) *tls.Certificate {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: zone},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			DNSNames: []string{zone, "*." + zone, "*.verify." + zone},
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		l, _ := x509.ParseCertificate(der)
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: l}
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &nestedPKI{pool: pool, outer: leaf(2, outer), inner: leaf(3, inner), outerZ: outer, innerZ: inner}
}

func newE2ENested(t *testing.T, innerFirst bool) (*e2e, *nestedPKI) {
	t.Helper()
	w := newWorld(t)
	pki := newNestedPKI(t, testZone, nestedInner)
	zones := []names.Name{names.MustString(testZone), names.MustString(nestedInner)}
	if innerFirst {
		zones[0], zones[1] = zones[1], zones[0]
	}
	w.settings = NewSettings(zones, w.settings.panel, w.settings.selfIP, false)
	w.h.SetSettings(w.settings)
	jar, err := cookie.New()
	if err != nil {
		t.Fatal(err)
	}
	exm := limits.NewExemption()
	exm.SetZones(zones)
	set, err := limits.NewSet(limits.Default())
	if err != nil {
		t.Fatal(err)
	}
	ports := allocPorts(t)
	srv, err := listen.Start(context.Background(), listen.Config{
		Bind: netip.MustParseAddr("127.0.0.1"), Ports: ports, Handler: w.h, Limits: set, Exempt: exm, Cookies: jar,
		Verify: w.h.Verify(),
		GetCertificate: func(hi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			h := identity.ParseHost(hi.ServerName, zones)
			if h.Kind == identity.HostResolver {
				if _, ok := w.img.ByResolverID(h.RID); !ok {
					return nil, nil
				}
			}
			if z, ok := identity.HostZone(hi.ServerName, zones); ok && z.String() == nestedInner {
				return pki.inner, nil
			}
			return pki.outer, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	return &e2e{world: w, srv: srv, ports: ports, pool: pki.pool}, pki
}

func TestE2ENestedZonesInBothDirections(t *testing.T) {
	for _, innerFirst := range []bool{false, true} {
		for _, dir := range []struct{ label, oldZone, newZone string }{
			{"outer to inner", testZone, nestedInner},
			{"inner to outer", nestedInner, testZone},
		} {
			t.Run(fmt.Sprintf("%s/inner listed first=%v", dir.label, innerFirst), func(t *testing.T) {
				c, pki := newE2ENested(t, innerFirst)
				// The client of the old zone keeps working through the window, and the client already
				// moved to the new zone works too, on every encrypted transport, each as its own tenant.
				for _, zone := range []string{dir.oldZone, dir.newZone} {
					for _, a := range zoneAskers(zone) {
						for _, tc := range []struct {
							ep         byte
							name, want string
						}{
							{epA, "www.example.com", "0.0.0.0"},
							{epA, "allow.example.com", "192.0.2.30"},
							{epB, "www.example.com", "192.0.2.20"},
							{epB, "ads.example.com", "0.0.0.0"},
						} {
							r, err := a.ask(c, tc.ep, q(tc.name, dns.TypeA))
							if err != nil {
								t.Fatalf("%s %s endpoint %d %s: %v", zone, a.name, tc.ep, tc.name, err)
							}
							if got := aAddrs(r); len(got) != 1 || got[0] != tc.want {
								t.Errorf("%s %s endpoint %d %s: %v, want %s", zone, a.name, tc.ep, tc.name, got, tc.want)
							}
						}
					}
				}
				// Each name gets the leaf of its own zone: the outer leaf does not cover a name two
				// labels deeper, so the verification above is what proves it; the SANs pin it.
				for _, tc := range []struct {
					zone string
					want *tls.Certificate
				}{{testZone, pki.outer}, {nestedInner, pki.inner}} {
					conn, err := c.dotConn(rid(epA) + "." + tc.zone)
					if err != nil {
						t.Fatalf("DoT %s: %v", tc.zone, err)
					}
					st := conn.ConnectionState()
					_ = conn.Close()
					if len(st.PeerCertificates) == 0 || !reflect.DeepEqual(sortedSANs(st.PeerCertificates[0]), sortedSANs(tc.want.Leaf)) {
						t.Errorf("DoT %s: the wrong leaf", tc.zone)
					}
				}
				// An rid the image does not know is refused under the inner zone as under the outer.
				for _, z := range []string{testZone, nestedInner} {
					if _, err := c.dotConn(rid(25) + "." + z); err == nil || !strings.Contains(err.Error(), "unrecognized name") {
						t.Errorf("unknown rid under %s over DoT: %v", z, err)
					}
					if _, err := c.doqConn(rid(25) + "." + z); err == nil || !strings.Contains(err.Error(), "unrecognized name") {
						t.Errorf("unknown rid under %s over DoQ: %v", z, err)
					}
				}
			})
		}
	}
}
