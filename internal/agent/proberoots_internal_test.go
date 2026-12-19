package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sort"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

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
			a := &Agent{}
			a.nodeCfg.Store(&hubv1.NodeConfig{Zones: zs})
			// Only the old zone's bundle is held; a third, unrelated bundle must not leak in.
			a.zoneKeys = []*zonekeys.Cert{zoneCertOf(old, rootOld), zoneCertOf("dns.other.ir", rootOther)}

			pool := a.probeRoots(old)
			if pool == nil {
				t.Fatal("the old zone's own bundle gives no pool")
			}
			if _, err := rootOld.Verify(x509.VerifyOptions{Roots: pool}); err != nil {
				t.Errorf("the pool does not hold the old zone's root: %v", err)
			}
			if _, err := rootOther.Verify(x509.VerifyOptions{Roots: pool}); err == nil {
				t.Error("the pool holds another zone's root")
			}
			// The other live zone is in private-CA mode, so a zone with no bundle yet is not in
			// public-CA mode: it gets an empty pool (trusts nothing), never the system roots,
			// or any publicly trusted certificate for it would pass the probe.
			if p := a.probeRoots(fresh); p == nil || len(p.Subjects()) != 0 { //nolint:staticcheck // only the count is wanted
				t.Error("a zone with no bundle beside a private-CA zone was not failed closed")
			}

			// No live zone holds a private bundle (a bundle of a zone that is no longer live does
			// not count): public-CA mode, the system roots.
			a.zoneKeys = []*zonekeys.Cert{zoneCertOf("dns.other.ir", rootOther)}
			if a.probeRoots(old) != nil || a.probeRoots(fresh) != nil {
				t.Error("public-CA mode did not fall back to the system roots")
			}
		})
	}
}
