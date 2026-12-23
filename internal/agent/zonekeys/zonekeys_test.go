package zonekeys

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
)

type fixture struct {
	t       *testing.T
	nodeKey *ecdsa.PrivateKey
	caCert  *x509.Certificate
	caKey   *ecdsa.PrivateKey
	st      *Store
	now     time.Time
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, now: time.Now()}
	f.nodeKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "zone CA"}, NotBefore: f.now.Add(-time.Hour),
		NotAfter: f.now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
		// the shape of the hub's zone CA: the probes pin only a root that names the zone (zoneCA)
		PermittedDNSDomainsCritical: true, PermittedDNSDomains: []string{"dns.example.net", "dns.old.example", "dns.other.org"}}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &f.caKey.PublicKey, f.caKey)
	f.caCert, _ = x509.ParseCertificate(der)
	root, err := store.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	f.st = &Store{Root: root, Key: f.nodeKey, Zones: func() []string { return []string{"dns.example.net"} }, Now: func() time.Time { return f.now }}
	return f
}

// bundle makes a CertBundle for the given SANs, sealing the leaf's key to sealTo.
func (f *fixture) bundle(sans []string, notAfter time.Time, sealTo *ecdsa.PublicKey) *hubv1.CertBundle {
	f.t.Helper()
	lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: sans[0]}, DNSNames: sans,
		NotBefore: f.now.Add(-time.Minute), NotAfter: notAfter, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, f.caCert, &lk.PublicKey, f.caKey)
	if err != nil {
		f.t.Fatal(err)
	}
	keyDER, _ := x509.MarshalPKCS8PrivateKey(lk)
	wrapped, err := Seal(sealTo, keyDER)
	if err != nil {
		f.t.Fatal(err)
	}
	chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.caCert.Raw})...)
	return &hubv1.CertBundle{Kind: signv1.Kind_KIND_CERTS, WrappedKey: wrapped, ChainPem: chain, NotAfter: notAfter.Unix()}
}

var zoneSANs = []string{"dns.example.net", "*.dns.example.net", "*.verify.dns.example.net"}

func TestAcceptStoresSealedAndReloadsAtStart(t *testing.T) {
	f := newFixture(t)
	cb := f.bundle(zoneSANs, f.now.Add(time.Hour), &f.nodeKey.PublicKey)
	c, err := f.st.Accept(cb)
	if err != nil {
		t.Fatal(err)
	}
	if len(c.SANs) != 3 || len(c.Roots) != 1 || c.NotAfter != cb.NotAfter {
		t.Errorf("cert: %+v", c)
	}
	// the private key is in no file in the clear
	files := f.st.Root.Dir()
	var found bool
	_ = filepathWalk(files, func(b []byte) {
		if bytes.Contains(b, c.KeyDER) {
			found = true
		}
	})
	if found {
		t.Error("the opened key is on disk in the clear")
	}
	// a restart: a new Store over the same directory opens it with no hub
	again := &Store{Root: f.st.Root, Key: f.nodeKey, Zones: f.st.Zones, Now: f.st.Now}
	certs, bad := again.LoadAll()
	if len(certs) != 1 || bad != 0 || !bytes.Equal(certs[0].KeyDER, c.KeyDER) {
		t.Fatalf("reload: %d certs, %d bad", len(certs), bad)
	}
	// a newer bundle for the same names replaces the old one
	if _, err := f.st.Accept(f.bundle(zoneSANs, f.now.Add(2*time.Hour), &f.nodeKey.PublicKey)); err != nil {
		t.Fatal(err)
	}
	if certs, _ := again.LoadAll(); len(certs) != 1 {
		t.Errorf("the same SAN set must keep one bundle, got %d", len(certs))
	}
	if pool := CARoots(certs); len(pool.Subjects()) != 1 { //nolint:staticcheck // counting roots in a test
		t.Error("CARoots")
	}
}

func filepathWalk(dir string, fn func([]byte)) error {
	return walk(dir, fn)
}

func TestRefusals(t *testing.T) {
	f := newFixture(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, mk := range map[string]func() *hubv1.CertBundle{
		"sealed to another node": func() *hubv1.CertBundle {
			return f.bundle(zoneSANs, f.now.Add(time.Hour), &other.PublicKey)
		},
		"expired leaf": func() *hubv1.CertBundle {
			return f.bundle(zoneSANs, f.now.Add(-time.Second), &f.nodeKey.PublicKey)
		},
		"names of another zone": func() *hubv1.CertBundle {
			return f.bundle([]string{"dns.other.org", "*.dns.other.org", "*.verify.dns.other.org"}, f.now.Add(time.Hour), &f.nodeKey.PublicKey)
		},
		"an extra name": func() *hubv1.CertBundle {
			return f.bundle(append([]string{"evil.example.net"}, zoneSANs...), f.now.Add(time.Hour), &f.nodeKey.PublicKey)
		},
		"a missing verify name": func() *hubv1.CertBundle {
			return f.bundle(zoneSANs[:2], f.now.Add(time.Hour), &f.nodeKey.PublicKey)
		},
		"wrong kind": func() *hubv1.CertBundle {
			b := f.bundle(zoneSANs, f.now.Add(time.Hour), &f.nodeKey.PublicKey)
			b.Kind = signv1.Kind_KIND_NODE
			return b
		},
		"empty chain": func() *hubv1.CertBundle {
			b := f.bundle(zoneSANs, f.now.Add(time.Hour), &f.nodeKey.PublicKey)
			b.ChainPem = []byte("nothing")
			return b
		},
		"key of another leaf": func() *hubv1.CertBundle {
			a := f.bundle(zoneSANs, f.now.Add(time.Hour), &f.nodeKey.PublicKey)
			b := f.bundle(zoneSANs, f.now.Add(time.Hour), &f.nodeKey.PublicKey)
			a.WrappedKey = b.WrappedKey
			return a
		},
		"garbage wrapped key": func() *hubv1.CertBundle {
			b := f.bundle(zoneSANs, f.now.Add(time.Hour), &f.nodeKey.PublicKey)
			b.WrappedKey = []byte("not hpke")
			return b
		},
		"nil": func() *hubv1.CertBundle { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := f.st.Accept(mk()); err == nil {
				t.Error("accepted")
			}
		})
	}
	if certs, bad := f.st.LoadAll(); len(certs) != 0 || bad != 0 {
		t.Errorf("a refused bundle was stored: %d %d", len(certs), bad)
	}
}

// NODE-STATE-3: a node that starts with a wrong clock and no hub has no other copy
// of its certificate. Catches: LoadAll judging the leaf's dates by the node clock.
func TestStoredBundleLoadsWhateverTheNodeClockSays(t *testing.T) {
	f := newFixture(t)
	arrived := f.now
	cb := f.bundle(zoneSANs, f.now.Add(time.Hour), &f.nodeKey.PublicKey)
	if _, err := f.st.Accept(cb); err != nil {
		t.Fatal(err)
	}
	for _, step := range []time.Duration{-10 * 365 * 24 * time.Hour, 10 * 365 * 24 * time.Hour} {
		f.now = arrived.Add(step)
		if certs, bad := f.st.LoadAll(); len(certs) != 1 || bad != 0 {
			t.Errorf("clock off by %v: %d certs, %d bad", step, len(certs), bad)
		}
		// Arrival is still judged: there the node keeps what it has and alerts.
		if _, err := f.st.Accept(cb); err == nil {
			t.Errorf("clock off by %v: a bundle outside its dates was accepted", step)
		}
	}
}

// Catches: Prune still judging dates, which would keep an expired bundle of a zone
// that is gone for ever.
func TestPruneRemovesAnExpiredBundleOfARetiredZone(t *testing.T) {
	f := newFixture(t)
	if _, err := f.st.Accept(f.bundle(zoneSANs, f.now.Add(time.Hour), &f.nodeKey.PublicKey)); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(3 * time.Hour)
	f.st.Zones = func() []string { return []string{"dns.other.org"} }
	if gone := f.st.Prune([]string{"dns.other.org"}); len(gone) != 1 {
		t.Fatalf("removed %d bundles", len(gone))
	}
	if certs, bad := f.st.LoadAll(); len(certs) != 0 || bad != 0 {
		t.Errorf("%d certs, %d bad after Prune", len(certs), bad)
	}
}

// Catches: LoadAll dropping a read error, so the caller is told that nothing was lost.
func TestLoadAllCountsWhatItCannotRead(t *testing.T) {
	f := newFixture(t)
	if _, err := f.st.Accept(f.bundle(zoneSANs, f.now.Add(time.Hour), &f.nodeKey.PublicKey)); err != nil {
		t.Fatal(err)
	}
	dir := f.st.Root.Path(store.DirKeys)
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) == 0 {
		t.Fatalf("setup: %v, %d files", err, len(ents))
	}
	for _, e := range ents {
		if err := os.WriteFile(filepath.Join(dir, e.Name()), []byte("damaged"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if certs, bad := f.st.LoadAll(); len(certs) != 0 || bad == 0 {
		t.Errorf("damaged: %d certs, %d bad", len(certs), bad)
	}
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if certs, bad := f.st.LoadAll(); len(certs) != 0 || bad != 0 {
		t.Errorf("no directory: %d certs, %d bad", len(certs), bad)
	}
	if err := os.WriteFile(dir, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadDir(dir); errors.Is(err, fs.ErrNotExist) {
		return // Windows calls this "not found"; on Linux, where nodes run, it is "not a directory"
	}
	if _, bad := f.st.LoadAll(); bad != 1 {
		t.Errorf("unreadable directory: %d bad", bad)
	}
}

// p4n-W5b-r1-20: with no live zone known a bundle is not kept, whatever its
// names; the error says it is a matter of timing so the caller can hold it.
func TestNoZoneKnownRefusesAndStoresNothing(t *testing.T) {
	f := newFixture(t)
	f.st.Zones = nil
	_, err := f.st.Accept(f.bundle([]string{"x.test"}, f.now.Add(time.Hour), &f.nodeKey.PublicKey))
	if !errors.Is(err, ErrNoZones) {
		t.Fatalf("got %v, want ErrNoZones", err)
	}
	if certs, bad := f.st.LoadAll(); len(certs) != 0 || bad != 0 {
		t.Errorf("a bundle was stored: %d %d", len(certs), bad)
	}
	f.st.Zones = func() []string { return []string{"other.example"} }
	if _, err := f.st.Accept(f.bundle(zoneSANs, f.now.Add(time.Hour), &f.nodeKey.PublicKey)); !errors.Is(err, ErrNotLiveZone) {
		t.Fatalf("got %v, want ErrNotLiveZone", err)
	}
}

// p4n-W5b-r1-15: a bundle of a retired zone is removed from disk by Prune and a
// live one stays; with no NodeConfig at start the stored bundles still load.
func TestPruneRemovesRetiredZones(t *testing.T) {
	f := newFixture(t)
	oldSANs := []string{"dns.old.example", "*.dns.old.example", "*.verify.dns.old.example"}
	f.st.Zones = func() []string { return []string{"dns.example.net", "dns.old.example"} }
	for _, s := range [][]string{zoneSANs, oldSANs} {
		if _, err := f.st.Accept(f.bundle(s, f.now.Add(time.Hour), &f.nodeKey.PublicKey)); err != nil {
			t.Fatal(err)
		}
	}
	f.st.Zones = nil
	if certs, bad := f.st.LoadAll(); len(certs) != 2 || bad != 0 {
		t.Fatalf("with no NodeConfig: %d certs, %d bad", len(certs), bad)
	}
	gone := f.st.Prune([]string{"dns.example.net"})
	if len(gone) != 1 || !strings.Contains(strings.Join(gone[0], ","), "dns.old.example") {
		t.Fatalf("pruned %v", gone)
	}
	if certs, _ := f.st.LoadAll(); len(certs) != 1 {
		t.Fatalf("after prune: %d certs", len(certs))
	}
	if f.st.Prune(nil) != nil {
		t.Error("prune with no zones must remove nothing")
	}
}

// T345F-SEC-R5-1: a public chain uploaded with its self-signed root (a Sectigo or AddTrust
// bundle) has a self-signed certificate in it, but it is not the hub's zone CA, so it is no
// root for the probes. Taking it would pin the probes of the zone to that one public root,
// and every peer would read as down once it expires. Only a root with critical constraints
// that permit the bundle's zone counts.
func TestOnlyAZoneCAShapedRootIsAProbeRoot(t *testing.T) {
	f := newFixture(t)
	mkRoot := func(mod func(*x509.Certificate)) (*x509.Certificate, *ecdsa.PrivateKey) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "root"}, NotBefore: f.now.Add(-time.Hour),
			NotAfter: f.now.Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		mod(tpl)
		der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		if err != nil {
			t.Fatal(err)
		}
		c, _ := x509.ParseCertificate(der)
		return c, k
	}
	for name, tc := range map[string]struct {
		mod  func(*x509.Certificate)
		want int
	}{
		"zone CA shape": {func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical, c.PermittedDNSDomains = true, []string{"dns.example.net", ".dns.example.net"}
		}, 1},
		"public root, no constraints":       {func(*x509.Certificate) {}, 0},
		"constraints that are not critical": {func(c *x509.Certificate) { c.PermittedDNSDomains = []string{"dns.example.net"} }, 0},
		"constraints of another zone": {func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical, c.PermittedDNSDomains = true, []string{"dns.other.org"}
		}, 0},
		"only the dotted entry, which does not name the zone itself": {func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical, c.PermittedDNSDomains = true, []string{".dns.example.net"}
		}, 0},
		"excluded names only": {func(c *x509.Certificate) {
			c.PermittedDNSDomainsCritical, c.ExcludedDNSDomains = true, []string{"example.org"}
		}, 0},
	} {
		t.Run(name, func(t *testing.T) {
			root, rk := mkRoot(tc.mod)
			lk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			leaf := &x509.Certificate{SerialNumber: big.NewInt(9), Subject: pkix.Name{CommonName: zoneSANs[0]}, DNSNames: zoneSANs,
				NotBefore: f.now.Add(-time.Minute), NotAfter: f.now.Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
				ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
			der, err := x509.CreateCertificate(rand.Reader, leaf, root, &lk.PublicKey, rk)
			if err != nil {
				t.Fatal(err)
			}
			keyDER, _ := x509.MarshalPKCS8PrivateKey(lk)
			wrapped, err := Seal(&f.nodeKey.PublicKey, keyDER)
			if err != nil {
				t.Fatal(err)
			}
			chain := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
			chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...)
			c, err := f.st.Open(&hubv1.CertBundle{Kind: signv1.Kind_KIND_CERTS, WrappedKey: wrapped, ChainPem: chain, NotAfter: f.now.Add(time.Hour).Unix()})
			if err != nil {
				t.Fatal(err)
			}
			if len(c.Roots) != tc.want {
				t.Errorf("%d roots, want %d", len(c.Roots), tc.want)
			}
		})
	}
}

// A bundle with two plain names (a public wildcard that covers two zones) is not the three names of one zone, so no root of it is the
// zone CA, even one that names both zones.
func TestZoneCARefusesABundleWithTwoPlainNames(t *testing.T) {
	f := newFixture(t)
	two := []string{"dns.example.net", "dns.old.example", "*.dns.example.net"}
	if zoneCA(f.caCert, two) {
		t.Error("a bundle with two non-wildcard names took a root as its zone CA")
	}
	if !zoneCA(f.caCert, zoneSANs) {
		t.Error("the fixture's zone CA is not one for its own zone")
	}
}

// T345F-SEC-R6-3: the chains hubpki.IssueZoneCA and IssueLeaf really issue (Panel internal/hub/hubpki, made at 2026-12-01 with the code
// of that commit; the leaf keys are not kept) give exactly one probe root each, which is the CA: the CA of one zone, the CA of the two
// zones of a domain-change window for the new zone and for the old one, and the older CA of the old zone alone. If the hub's output
// drifted from the shape zoneCA reads, every private zone would be taken for a public one and probed against the system roots, so every
// peer would read as down. Open picks the roots with this same call over the chain.
func TestChainsMadeByHubpkiHaveOneProbeRoot(t *testing.T) {
	for file, zone := range map[string]string{"dual-new.pem": "dns.example.net", "dual-old.pem": "dns.old.example", "single-old.pem": "dns.old.example"} {
		t.Run(file, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", file))
			if err != nil {
				t.Fatal(err)
			}
			chain, err := parseChain(raw)
			if err != nil {
				t.Fatal(err)
			}
			if len(chain) != 2 || chain[0].CheckSignatureFrom(chain[1]) != nil {
				t.Fatalf("the vector is not a leaf and its CA")
			}
			sans := append([]string(nil), chain[0].DNSNames...)
			sort.Strings(sans)
			if !matchesAZone(sans, []string{zone}) {
				t.Fatalf("the leaf names %v, want the names of %s", sans, zone)
			}
			roots := 0
			for _, x := range chain {
				if zoneCA(x, sans) {
					roots++
				}
			}
			if roots != 1 || zoneCA(chain[0], sans) {
				t.Fatalf("%d probe roots, want 1 and it is the CA", roots)
			}
		})
	}
}

// NCLOCK-S1-1. Catches: a date refusal that cannot be told from a bad bundle, so the
// agent has nothing to hold; the dates judged before the other checks, so a bundle
// that is also wrong is held as if it were not; and Accept keeping what is outside its
// dates.
func TestADateRefusalIsToldApartAndNothingElseIs(t *testing.T) {
	f := newFixture(t)
	arrived := f.now
	cb := f.bundle(zoneSANs, f.now.Add(time.Hour), &f.nodeKey.PublicKey)
	foreign := f.bundle([]string{"dns.other.org", "*.dns.other.org", "*.verify.dns.other.org"}, f.now.Add(time.Hour), &f.nodeKey.PublicKey)
	f.now = arrived.Add(-time.Hour)
	if c, err := f.st.Accept(foreign); c != nil || !errors.Is(err, ErrNotLiveZone) {
		t.Errorf("another zone's bundle with a wrong clock: cert %v, %v", c != nil, err)
	}
	c, err := f.st.Accept(cb)
	if !errors.Is(err, ErrNotValidNow) || c == nil {
		t.Fatalf("cert %v, %v", c != nil, err)
	}
	if c.ValidAt(f.now) || !c.ValidAt(arrived) {
		t.Errorf("dates %d to %d", c.NotBefore, c.NotAfter)
	}
	if certs, _ := f.st.LoadAll(); len(certs) != 0 {
		t.Fatalf("Accept stored %d", len(certs))
	}
	if err := f.st.Keep(cb, c); err != nil {
		t.Fatal(err)
	}
	if certs, bad := f.st.LoadAll(); len(certs) != 1 || bad != 0 {
		t.Errorf("after Keep: %d certs, %d bad", len(certs), bad)
	}
}
