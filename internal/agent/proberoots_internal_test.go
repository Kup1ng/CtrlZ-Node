package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"sort"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/zonekeys"
)

func testRoot(t *testing.T, cn string) *x509.Certificate {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func zoneCertOf(z string, root *x509.Certificate) *zonekeys.Cert {
	sans := []string{z, "*." + z, "*.verify." + z}
	sort.Strings(sans)
	c := &zonekeys.Cert{SANs: sans}
	if root != nil {
		c.Roots = []*x509.Certificate{root}
	}
	return c
}

func newProbeAgent(zs []string, certs ...*zonekeys.Cert) *Agent {
	a := &Agent{}
	a.nodeCfg.Store(&hubv1.NodeConfig{Zones: zs})
	a.zoneKeys = certs
	return a
}

func poolHolds(pool *x509.CertPool, root *x509.Certificate) bool {
	if pool == nil {
		return false
	}
	_, err := root.Verify(x509.VerifyOptions{Roots: pool})
	return err == nil
}

// The pool of one zone's probe holds that zone's bundle roots, whatever the order of the NodeConfig
// zones. The old code took the bundle of zones[0]: at the start of a window the new zone sorts first
// and has no bundle yet, so the pool was nil (system roots) and the old zone's private-CA leaf failed
// every probe until the next trust pass delivered the new bundle. One zone in private-CA mode and
// one in public-CA mode must each keep their own answer.
func TestProbeRootsAreOfTheProbedZone(t *testing.T) {
	const old, fresh = "dns.zulu.ir", "dns.alpha.ir" // fresh sorts first
	rootOld, rootOther := testRoot(t, "old zone CA"), testRoot(t, "another zone CA")
	for name, zs := range map[string][]string{"new first": {fresh, old}, "old first": {old, fresh}} {
		t.Run(name, func(t *testing.T) {
			// Only the old zone's bundle is held; a third, unrelated bundle must not leak in.
			a := newProbeAgent(zs, zoneCertOf(old, rootOld), zoneCertOf("dns.other.ir", rootOther))

			pool := a.probeRoots(old)
			if pool == nil {
				t.Fatal("the old zone's own bundle gives no pool")
			}
			if !poolHolds(pool, rootOld) {
				t.Error("the pool does not hold the old zone's root")
			}
			if poolHolds(pool, rootOther) {
				t.Error("the pool holds another zone's root")
			}
			// The other live zone is in private-CA mode, so a zone with no bundle yet is not in
			// public-CA mode: it is probed against the zone CA of the window, never the system roots
			// (nil), or any publicly trusted certificate for it would pass. The root of a zone that
			// is not live does not count.
			p := a.probeRoots(fresh)
			if p == nil {
				t.Fatal("a zone with no bundle beside a private-CA zone got the system roots")
			}
			if !poolHolds(p, rootOld) {
				t.Error("a zone with no bundle does not trust the zone CA of the window")
			}
			if poolHolds(p, rootOther) {
				t.Error("a zone with no bundle trusts the root of a zone that is not live")
			}

			// No live zone holds a private bundle (a bundle of a zone that is no longer live does
			// not count): public-CA mode, the system roots.
			a = newProbeAgent(zs, zoneCertOf("dns.other.ir", rootOther))
			if a.probeRoots(old) != nil || a.probeRoots(fresh) != nil {
				t.Error("public-CA mode did not fall back to the system roots")
			}
		})
	}
}

// The two zones of a window can differ in certificate mode on a healthy system: the hub gives a zone
// an uploaded or ACME wildcard when one covers it (a public chain, no self-signed root in it) and
// every other zone a leaf of the zone CA. A domain change leaves the old zone public and the new zone
// private until the new order succeeds. A zone whose own bundle is a public chain is probed against
// the system roots (nil) whatever the other zone holds: an empty pool failed a peer that serves a
// valid public leaf, so a node cut off from the hub read as down and was failed over while serving.
func TestProbeRootsPublicBundleBesideAPrivateOne(t *testing.T) {
	const old, fresh = "dns.zulu.ir", "dns.alpha.ir"
	root := testRoot(t, "zone CA")
	for name, zs := range map[string][]string{"new first": {fresh, old}, "old first": {old, fresh}} {
		t.Run(name, func(t *testing.T) {
			a := newProbeAgent(zs, zoneCertOf(old, nil), zoneCertOf(fresh, root))
			if p := a.probeRoots(old); p != nil {
				t.Error("a zone that holds a public chain was not probed against the system roots")
			}
			if p := a.probeRoots(fresh); !poolHolds(p, root) {
				t.Error("the private zone lost its own root")
			}
			// The mirror: the old zone is private, the new one has a wildcard that covers it.
			a = newProbeAgent(zs, zoneCertOf(old, root), zoneCertOf(fresh, nil))
			if p := a.probeRoots(fresh); p != nil {
				t.Error("the covered new zone was not probed against the system roots")
			}
			if p := a.probeRoots(old); !poolHolds(p, root) {
				t.Error("the private old zone lost its own root")
			}
		})
	}
}

// A zone with no bundle beside a public-chain zone is public-CA mode: no live zone holds a private
// root, so it gets the system roots, as before the window.
func TestProbeRootsNoBundleBesidePublicOne(t *testing.T) {
	a := newProbeAgent([]string{"dns.alpha.ir", "dns.zulu.ir"}, zoneCertOf("dns.zulu.ir", nil))
	if a.probeRoots("dns.alpha.ir") != nil || a.probeRoots("dns.zulu.ir") != nil {
		t.Error("public-CA mode did not get the system roots")
	}
}

// openedBundle opens a CertBundle through zonekeys.Open, the path a real bundle takes, so the
// Roots of the Cert are the ones the node would keep. root is the self-signed certificate that
// ends the chain; its template decides whether it has the shape of the hub's zone CA.
func openedBundle(t *testing.T, zone string, constrained bool) (*zonekeys.Cert, *x509.Certificate) {
	t.Helper()
	nodeKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	now := time.Now()
	rt := &x509.Certificate{SerialNumber: big.NewInt(3), Subject: pkix.Name{CommonName: "root of " + zone},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	if constrained {
		rt.PermittedDNSDomainsCritical, rt.PermittedDNSDomains = true, []string{zone, "." + zone}
	}
	rder, err := x509.CreateCertificate(rand.Reader, rt, rt, &rk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	root, _ := x509.ParseCertificate(rder)
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	lt := &x509.Certificate{SerialNumber: big.NewInt(4), Subject: pkix.Name{CommonName: zone}, DNSNames: []string{zone, "*." + zone, "*.verify." + zone},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(30 * time.Minute), KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	lder, err := x509.CreateCertificate(rand.Reader, lt, root, &lk.PublicKey, rk)
	if err != nil {
		t.Fatal(err)
	}
	kder, _ := x509.MarshalPKCS8PrivateKey(lk)
	wrapped, err := zonekeys.Seal(&nodeKey.PublicKey, kder)
	if err != nil {
		t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: lder})
	chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rder})...)
	st := &zonekeys.Store{Key: nodeKey, Zones: func() []string { return []string{zone} }}
	c, err := st.Open(&hubv1.CertBundle{Kind: signv1.Kind_KIND_CERTS, WrappedKey: wrapped, ChainPem: chain, NotAfter: lt.NotAfter.Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return c, root
}

// T345F-SEC-R5-1: a public chain uploaded with its self-signed root is a public chain. The root
// is no pool for the probes of its zone (it would pin them to one public root that expires), and
// it is not lent to a zone with no bundle (that zone would trust one public CA). A bundle whose
// root is the name-constrained zone CA is private as before.
func TestProbeRootsPublicChainWithItsRootIsPublic(t *testing.T) {
	const old, fresh = "dns.zulu.ir", "dns.alpha.ir"
	pub, pubRoot := openedBundle(t, old, false)
	if len(pub.Roots) != 0 {
		t.Fatalf("a public chain's self-signed root became a probe root: %d", len(pub.Roots))
	}
	for name, zs := range map[string][]string{"new first": {fresh, old}, "old first": {old, fresh}} {
		t.Run(name, func(t *testing.T) {
			a := newProbeAgent(zs, pub)
			if a.probeRoots(old) != nil {
				t.Error("the zone with a public chain was not probed against the system roots")
			}
			p := a.probeRoots(fresh)
			if p != nil || poolHolds(p, pubRoot) {
				t.Error("a zone with no bundle was given the public root of the other zone")
			}
		})
	}
	priv, privRoot := openedBundle(t, old, true)
	a := newProbeAgent([]string{fresh, old}, priv)
	if !poolHolds(a.probeRoots(old), privRoot) || !poolHolds(a.probeRoots(fresh), privRoot) {
		t.Error("the zone CA of a private bundle is no longer trusted")
	}
}
