package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/zonekeys"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
)

// storedBundle is a sealed CertBundle of a zone, signed by its own key: the store
// asks no more of a chain of one.
func storedBundle(t *testing.T, node *ecdsa.PrivateKey, zone string) *hubv1.CertBundle {
	t.Helper()
	return datedBundle(t, node, zone, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
}

// datedBundle is storedBundle with a leaf of the given dates.
func datedBundle(t *testing.T, node *ecdsa.PrivateKey, zone string, notBefore, notAfter time.Time) *hubv1.CertBundle {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: zone},
		DNSNames:  []string{zone, "*." + zone, "*.verify." + zone},
		NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := zonekeys.Seal(&node.PublicKey, keyDER)
	if err != nil {
		t.Fatal(err)
	}
	return &hubv1.CertBundle{Kind: signv1.Kind_KIND_CERTS, WrappedKey: wrapped,
		ChainPem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// NODE-STATE-3. Catches: a stored zone certificate that did not load at start never
// being tried again, which leaves the node without it until the hub sends it; a retry
// that alerts on every sweep; and one that puts the file in place of a certificate
// that has arrived since.
func TestAStoredZoneKeyThatDidNotLoadIsTriedAgain(t *testing.T) {
	const zone = "dns.example.net"
	root, err := store.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	zk := &zonekeys.Store{Root: root, Key: node, Zones: func() []string { return []string{zone} }}
	if _, err := zk.Accept(storedBundle(t, node, zone)); err != nil {
		t.Fatal(err)
	}
	dir := root.Path(store.DirKeys)
	ents, err := os.ReadDir(dir)
	if err != nil || len(ents) != 1 {
		t.Fatalf("setup: %v, %d files", err, len(ents))
	}
	file := filepath.Join(dir, ents[0].Name())
	good, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	put := func(b []byte) {
		t.Helper()
		if err := os.WriteFile(file, b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	alerts := &alert.Memory{}
	a := &Agent{al: alerts, zk: zk}
	put([]byte("damaged"))
	a.loadZoneKeys()
	a.retryZoneKeys()
	if len(a.zoneKeys) != 0 || alerts.Count(alert.CertBundleUnreadable) != 1 {
		t.Fatalf("damaged: %d certs, %d alerts", len(a.zoneKeys), alerts.Count(alert.CertBundleUnreadable))
	}
	put(good)
	a.retryZoneKeys()
	a.retryZoneKeys()
	if len(a.zoneKeys) != 1 || a.zkLost {
		t.Fatalf("readable again: %d certs, still lost %v", len(a.zoneKeys), a.zkLost)
	}

	// The hub's certificate arrives while the file is still the one that was lost.
	b := &Agent{al: &alert.Memory{}, zk: zk}
	put([]byte("damaged"))
	b.loadZoneKeys()
	arrived := &zonekeys.Cert{SANs: a.zoneKeys[0].SANs, NotAfter: 1}
	b.zoneKeys = []*zonekeys.Cert{arrived}
	put(good)
	b.retryZoneKeys()
	if len(b.zoneKeys) != 1 || b.zoneKeys[0] != arrived {
		t.Fatalf("%d certs, the one held was replaced", len(b.zoneKeys))
	}
}
