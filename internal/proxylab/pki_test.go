//go:build linux && ctrlz_xraylab

package proxylab

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"slices"
	"testing"
	"time"
)

// authority is a certificate authority made for one run. Its key is only ever in this process.
type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

// leaf is a certificate an authority signed, in both the forms the lab uses.
type leaf struct {
	tls     tls.Certificate
	certPEM []byte
	keyPEM  []byte
	key     *ecdsa.PrivateKey
	spki    [32]byte
}

const serverAuth = x509.ExtKeyUsageServerAuth

func newKey(t testing.TB) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func nextSerial(t testing.TB) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func newAuthority(t testing.TB, name string) *authority {
	t.Helper()
	k := newKey(t)
	tmpl := &x509.Certificate{SerialNumber: nextSerial(t), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &authority{cert: c, key: k, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// issue signs a leaf. cn is the subject, which for the node's certificate is the node id; a long
// life keeps the agent from renewing it during a run.
func (a *authority) issue(t testing.TB, cn string, names []string, ips []net.IP, usage x509.ExtKeyUsage) leaf {
	t.Helper()
	k := newKey(t)
	tmpl := &x509.Certificate{SerialNumber: nextSerial(t), Subject: pkix.Name{CommonName: cn}, DNSNames: names, IPAddresses: ips,
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(20 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, a.cert, &k.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	l := leaf{
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		keyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}),
		key:     k, spki: sha256.Sum256(c.RawSubjectPublicKeyInfo),
	}
	l.tls, err = tls.X509KeyPair(l.certPEM, l.keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// pin is what an exit's pinnedPeerCertSha256 names. The pinned Xray verifies against the roots
// compiled into its binary and not against the host's store, so a CA of the lab is trusted by an
// exit only when the exit pins it.
func (a *authority) pin() string {
	sum := sha256.Sum256(a.cert.Raw)
	return hex.EncodeToString(sum[:])
}

// chain is what a server of the far side shows: the leaf and then the CA, because a pin of a CA is
// matched only against the certificates that the server sends.
func (a *authority) chain(l leaf) []byte { return slices.Concat(l.certPEM, a.pem) }

func (a *authority) pool() *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(a.cert)
	return p
}
