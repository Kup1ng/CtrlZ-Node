package dns

// T-345 end to end: during a domain change the node serves two zones, and a client
// that was set up for the old zone (its resolver name, its pinned CA) still gets a
// verified handshake and its own identity's answers on every encrypted transport.
// The listeners, the identity parse and the answers are the real ones on loopback.
// The certificate provider is a model of the product one (internal/dnsrole cannot be
// imported from here), so what these tests prove about certificates is the plumbing:
// which leaf a client sees depends on the SNI the listener hands the provider. Which
// leaf the PRODUCT provider picks is proven in internal/dnsrole (TestCertificateProvider
// WithTwoZonesAndTheRetiredOne and TestRealListenersPresentEachZonesLeafDuringATransition).

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"reflect"
	"sort"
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

// zonePKI is the CA and the leaf of one zone. A client that was set up for the zone
// holds only the CA, which is what an old client has installed.
type zonePKI struct {
	zone string
	ca   *x509.Certificate
	pool *x509.CertPool
	cert tls.Certificate
}

func newZonePKI(t testing.TB, zone string) *zonePKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "ca " + zone},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: zone},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{zone, "*." + zone, "*.verify." + zone},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	return &zonePKI{zone: zone, ca: ca, pool: pool, cert: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}
}

// newE2ETransition starts the listeners of a node in the middle of a domain change:
// the handler knows both zones, the certificate provider holds both leaves, and the
// returned e2e values dial as a client that has only the CA of one zone.
func newE2ETransition(t *testing.T) (oldC, newC *e2e, oldZ, newZ *zonePKI) {
	return newE2ETransitionOrder(t, false)
}

// newE2ETransitionOrder lists the zones new first when newFirst is set, so a parse or a
// certificate choice that depends on the order of the zones fails in one of the two runs.
func newE2ETransitionOrder(t *testing.T, newFirst bool) (oldC, newC *e2e, oldZ, newZ *zonePKI) {
	t.Helper()
	w := newWorld(t)
	oldZ, newZ = newZonePKI(t, testZone), newZonePKI(t, "dns.next.test")
	zones := []names.Name{names.MustString(oldZ.zone), names.MustString(newZ.zone)}
	if newFirst {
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
			lower := strings.ToLower(hi.ServerName)
			if lower == newZ.zone || strings.HasSuffix(lower, "."+newZ.zone) {
				return &newZ.cert, nil
			}
			return &oldZ.cert, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(srv.Close)
	base := &e2e{world: w, srv: srv, ports: ports}
	o, n := *base, *base
	o.pool, n.pool = oldZ.pool, newZ.pool
	return &o, &n, oldZ, newZ
}

func sortedSANs(c *x509.Certificate) []string {
	s := append([]string(nil), c.DNSNames...)
	sort.Strings(s)
	return s
}

func wantSANs(z *zonePKI) []string { return sortedSANs(z.cert.Leaf) }

// zoneAskers asks as Endpoint ep with the resolver name of zone, on the four
// encrypted transports of the product: the SNI (or the HTTP authority) is
// <rid>.<zone> and the DoH path is /<token>.
func zoneAskers(zone string) []e2eAsk {
	doh := func(tr listen.Transport, h2 bool) func(e *e2e, ep byte, m *dns.Msg) (*dns.Msg, error) {
		return func(e *e2e, ep byte, m *dns.Msg) (*dns.Msg, error) {
			host := rid(ep) + "." + zone
			st, r, _, err := e.doh(dohCall{t: tr, h2: h2, sni: host, path: "/" + tok(ep), authority: host}, m)
			if err == nil && st != 200 {
				err = fmt.Errorf("http %d", st)
			}
			return r, err
		}
	}
	return []e2eAsk{
		{"dot", func(e *e2e, ep byte, m *dns.Msg) (*dns.Msg, error) { return e.dot(rid(ep)+"."+zone, m) }},
		{"doq", func(e *e2e, ep byte, m *dns.Msg) (*dns.Msg, error) { return e.doq(rid(ep)+"."+zone, m) }},
		{"doh-h2", doh(listen.DoH, true)},
		{"doh-http1", doh(listen.DoH, false)},
		{"doh3", doh(listen.DoH3, true)},
	}
}

func TestE2EBothZonesAnswerOnEveryEncryptedTransportDuringATransition(t *testing.T) {
	// Both orders of the zone list: an identity or leaf choice that depends on which
	// zone comes first would fail in one of them.
	for _, newFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("new zone first=%v", newFirst), func(t *testing.T) { bothZonesAnswer(t, newFirst) })
	}
}

func bothZonesAnswer(t *testing.T, newFirst bool) {
	oldC, newC, oldZ, newZ := newE2ETransitionOrder(t, newFirst)
	for _, side := range []struct {
		label string
		c     *e2e
		z     *zonePKI
	}{{"old zone", oldC, oldZ}, {"new zone", newC, newZ}} {
		for _, a := range zoneAskers(side.z.zone) {
			t.Run(side.label+"/"+a.name, func(t *testing.T) {
				// Tenant 1 (Default Block, one Bypass rule): a filtered name and an allowed one.
				for _, tc := range []struct {
					ep   byte
					name string
					want string
				}{
					{epA, "www.example.com", "0.0.0.0"},
					{epA, "allow.example.com", "192.0.2.30"},
					// Tenant 2 (Default Bypass, one Block rule): the same name is answered
					// by its own profile, so the rid and not the zone chose the identity.
					{epB, "www.example.com", "192.0.2.20"},
					{epB, "ads.example.com", "0.0.0.0"},
				} {
					r, err := a.ask(side.c, tc.ep, q(tc.name, dns.TypeA))
					if err != nil {
						t.Fatalf("endpoint %d %s: %v", tc.ep, tc.name, err)
					}
					if got := aAddrs(r); len(got) != 1 || got[0] != tc.want {
						t.Errorf("endpoint %d %s: %v, want %s", tc.ep, tc.name, got, tc.want)
					}
				}
			})
		}
	}
}

// The handshake plumbing, with the model provider of newE2ETransition: a name of the
// old zone reaches the provider as such, the leaf it returns is presented on DoT and
// DoQ, and it verifies under the old CA alone, which is what an old client holds.
// The assertions on leaves and CAs are true by construction of the model provider;
// the product provider is covered in internal/dnsrole.
func TestE2EOldZoneHandshakePlumbingWithAModelProvider(t *testing.T) {
	oldC, newC, oldZ, newZ := newE2ETransition(t)
	oldName := rid(epA) + "." + oldZ.zone
	newName := rid(epA) + "." + newZ.zone

	conn, err := oldC.dotConn(oldName)
	if err != nil {
		t.Fatalf("DoT with the old CA and the old name: %v", err)
	}
	st := conn.ConnectionState()
	_ = conn.Close()
	if len(st.PeerCertificates) == 0 || !reflect.DeepEqual(sortedSANs(st.PeerCertificates[0]), wantSANs(oldZ)) {
		t.Fatalf("DoT presented the wrong leaf: %v", st.PeerCertificates)
	}
	if err := st.PeerCertificates[0].VerifyHostname(oldName); err != nil {
		t.Fatal(err)
	}

	qc, err := oldC.doqConn(oldName)
	if err != nil {
		t.Fatalf("DoQ with the old CA and the old name: %v", err)
	}
	qs := qc.ConnectionState().TLS
	_ = qc.CloseWithError(0, "")
	if len(qs.PeerCertificates) == 0 || !reflect.DeepEqual(sortedSANs(qs.PeerCertificates[0]), wantSANs(oldZ)) {
		t.Fatalf("DoQ presented the wrong leaf")
	}

	// A client with the old CA only cannot verify the new zone's name, and a client
	// with the new CA only cannot verify the old one. That is the fixture's model (an
	// independent CA per zone); production re-issues one CA key under name constraints,
	// so the error there differs. The node's leaf choice is proven by the SAN checks above.
	var ua x509.UnknownAuthorityError
	if _, err := oldC.dotConn(newName); err == nil || !errors.As(err, &ua) {
		t.Errorf("the old CA verified a name of the new zone: %v", err)
	}
	if _, err := newC.dotConn(oldName); err == nil || !errors.As(err, &ua) {
		t.Errorf("the new CA verified a name of the old zone: %v", err)
	}

	// An unknown rid is refused in the old zone as in the new one (unrecognized_name),
	// before any certificate is judged.
	for _, z := range []*zonePKI{oldZ, newZ} {
		c := oldC
		if z == newZ {
			c = newC
		}
		if _, err := c.dotConn(rid(25) + "." + z.zone); err == nil || !strings.Contains(err.Error(), "unrecognized name") {
			t.Errorf("unknown rid under %s: %v", z.zone, err)
		}
		if _, err := c.doqConn(rid(25) + "." + z.zone); err == nil || !strings.Contains(err.Error(), "unrecognized name") {
			t.Errorf("unknown rid over DoQ under %s: %v", z.zone, err)
		}
	}
}

// The leaf each HTTPS transport presents for a name of a zone is that zone's own and
// covers the name. (With the model provider; see the header.)
func TestE2EDoHTransportsPresentTheZonesOwnLeaf(t *testing.T) {
	oldC, newC, oldZ, newZ := newE2ETransition(t)
	for _, side := range []struct {
		c *e2e
		z *zonePKI
	}{{oldC, oldZ}, {newC, newZ}} {
		host := rid(epA) + "." + side.z.zone
		for _, tc := range []struct {
			name string
			tr   listen.Transport
			h2   bool
		}{{"h2", listen.DoH, true}, {"http1", listen.DoH, false}, {"h3", listen.DoH3, true}} {
			var st tls.ConnectionState
			code, _, _, err := side.c.doh(dohCall{t: tc.tr, h2: tc.h2, sni: host, path: "/" + tok(epA), authority: host, state: &st}, q("www.example.com", dns.TypeA))
			if err != nil || code != 200 {
				t.Fatalf("%s %s: %d %v", side.z.zone, tc.name, code, err)
			}
			if len(st.PeerCertificates) == 0 || !reflect.DeepEqual(sortedSANs(st.PeerCertificates[0]), wantSANs(side.z)) {
				t.Errorf("%s %s: the wrong leaf", side.z.zone, tc.name)
				continue
			}
			if err := st.PeerCertificates[0].VerifyHostname(host); err != nil {
				t.Errorf("%s %s: %v", side.z.zone, tc.name, err)
			}
		}
	}
}

// During a transition the authority's rid, and not the token alone, binds the
// identity in both zones: a token under another endpoint's rid is 404, and form B
// (id in the path) overrides an authority that names another endpoint.
func TestE2EDoHAuthorityRidBindsTheIdentityInBothZones(t *testing.T) {
	for _, newFirst := range []bool{false, true} {
		t.Run(fmt.Sprintf("new zone first=%v", newFirst), func(t *testing.T) { authorityRidBinds(t, newFirst) })
	}
}

func authorityRidBinds(t *testing.T, newFirst bool) {
	oldC, newC, oldZ, newZ := newE2ETransitionOrder(t, newFirst)
	for _, side := range []struct {
		c *e2e
		z *zonePKI
	}{{oldC, oldZ}, {newC, newZ}} {
		for _, tc := range []struct {
			name string
			tr   listen.Transport
			h2   bool
		}{{"h2", listen.DoH, true}, {"h3", listen.DoH3, true}} {
			call := func(path, authority string) (int, *dns.Msg) {
				host := rid(epA) + "." + side.z.zone // the SNI is good in every case
				st, r, _, err := side.c.doh(dohCall{t: tc.tr, h2: tc.h2, sni: host, path: path, authority: authority}, q("www.example.com", dns.TypeA))
				if err != nil {
					t.Fatalf("%s %s: %v", side.z.zone, tc.name, err)
				}
				return st, r
			}
			// The positive control: without it the two 404s below also pass when the
			// authority's zone is not parsed at all.
			if st, r := call("/"+tok(epA), rid(epA)+"."+side.z.zone); st != 200 || len(aAddrs(r)) != 1 || aAddrs(r)[0] != "0.0.0.0" {
				t.Errorf("%s %s: A's token under A's own rid: %d %v", side.z.zone, tc.name, st, aAddrs(r))
			}
			if st, _ := call("/"+tok(epA), rid(epB)+"."+side.z.zone); st != 404 {
				t.Errorf("%s %s: A's token under B's rid: %d", side.z.zone, tc.name, st)
			}
			if st, _ := call("/"+tok(epB), rid(epA)+"."+side.z.zone); st != 404 {
				t.Errorf("%s %s: B's token under A's rid: %d", side.z.zone, tc.name, st)
			}
			st, r := call("/"+rid(epB)+"/"+tok(epB), rid(epA)+"."+side.z.zone)
			if got := aAddrs(r); st != 200 || len(got) != 1 || got[0] != "192.0.2.20" {
				t.Errorf("%s %s: form B with A's authority: %d %v, want B's answer", side.z.zone, tc.name, st, got)
			}
		}
	}
}
