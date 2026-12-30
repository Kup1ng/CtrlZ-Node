package skew

// What a panel sends a node, built once for both sides of the test: the writer of the record
// sends it to N-1, and the test of the probation sends more of it to N.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/rules"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/zonekeys"
)

// BlockProfile is a profile blob that blocks each of blocked and lets every other name pass.
func BlockProfile(blocked ...string) ([]byte, error) {
	spec := &blob.Spec{}
	for i, name := range blocked {
		p, err := rules.Parse(name)
		if err != nil {
			return nil, err
		}
		spec.Rules = append(spec.Rules, blob.RuleSpec{ID: [16]byte{byte(i + 1)}, Pattern: p, Action: blob.ActBlock})
	}
	return blob.Build(spec)
}

// Endpoint is Endpoint n of the scenario with its profile, and the Plain DNS claim of
// 127.0.0.n that the test clients send from.
func Endpoint(n byte, profile []byte, admin commonv1.AdminState) (*policyv1.EndpointRecord, *policyv1.ClaimRecord) {
	rh := identity.RIDHash(RID(n))
	th := identity.TokenHash(Token(n))
	h := sha256.Sum256(profile)
	ep := &policyv1.EndpointRecord{
		EndpointId: EndpointID(n), RidHash: rh[:], DohTokenHash: th[:], PairId: make([]byte, 16), // as the Panel writes it: the global pair (8a.2 step 2)
		AdminState: admin, LegacyDns: true, AnalyticsLevel: commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL, ClientCap: 4,
		Base: &policyv1.StackRecord{Profile1Hash: h[:]},
	}
	claimID := EndpointID(n)
	claimID[0] += 0x40
	return ep, &policyv1.ClaimRecord{ClaimId: claimID, EndpointId: ep.EndpointId,
		Prefix: &commonv1.Prefix{Addr: []byte{127, 0, 0, n}, Bits: 32}}
}

// Catalog is one catalogue version with a table of every kind; extra adds names to the filter
// table. The tables come by their hashes.
func Catalog(version uint64, extra ...string) (*policyv1.CatalogRef, map[[32]byte][]byte, error) {
	var key [16]byte
	for i := range key {
		key[i] = byte(i + 1)
	}
	wireOf := func(s string) []byte { n := names.MustString(s); return append([]byte(nil), n.Wire()...) }
	ref := &policyv1.CatalogRef{CatalogVersion: version, Key: key[:], SysnamesVersion: 1}
	files := map[[32]byte][]byte{}
	add := func(kind policyv1.TableKind, wireID uint32, k gtable.Kind, es []gtable.Entry) error {
		b, err := (&gtable.Builder{Kind: k, CatalogVersion: version, Key: key, Entries: es}).Build()
		if err != nil {
			return err
		}
		h := sha256.Sum256(b)
		files[h] = b
		ref.Tables = append(ref.Tables, &policyv1.TableRef{WireId: wireID, Kind: kind, Hash: h[:], Size: uint64(len(b))})
		return nil
	}
	filtered := []gtable.Entry{{Name: wireOf("filtered.example")}}
	for _, n := range extra {
		filtered = append(filtered, gtable.Entry{Name: wireOf(n)})
	}
	for _, t := range []struct {
		kind   policyv1.TableKind
		wireID uint32
		k      gtable.Kind
		es     []gtable.Entry
	}{
		{policyv1.TableKind_TABLE_KIND_FILTER, sharedpolicy.FilterWire(1, 1), gtable.KindFilter, filtered},
		{policyv1.TableKind_TABLE_KIND_SERVICE, 0, gtable.KindService, []gtable.Entry{{Name: wireOf("video.example"), Wire: 7}}},
		{policyv1.TableKind_TABLE_KIND_CATEGORY, 0, gtable.KindCategory, []gtable.Entry{{Name: wireOf("video.example"), SvcCat: 101}}},
		{policyv1.TableKind_TABLE_KIND_NO_REDIRECT, 0, gtable.KindNoRedirect, []gtable.Entry{{Name: wireOf("bank.example")}}},
	} {
		if err := add(t.kind, t.wireID, t.k, t.es); err != nil {
			return nil, nil, err
		}
	}
	ref.Rewrites = []*policyv1.RewriteRow{{Name: wireOf("google.com"), Target: wireOf("forcesafesearch.google.com"),
		Kind: policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH}}
	return ref, files, nil
}

// Zone makes a certificate authority and a certificate of the zone, the leaf key sealed to the
// node's key, and returns the authority in PEM for the client. They live twenty years, so the
// record can be used long after it was made.
func Zone(node *ecdsa.PublicKey) (*hubv1.CertBundle, []byte, error) {
	until := time.Now().AddDate(20, 0, 0)
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	ctmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "zone ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: until, IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cder, err := x509.CreateCertificate(rand.Reader, ctmpl, ctmpl, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	ca, err := x509.ParseCertificate(cder)
	if err != nil {
		return nil, nil, err
	}
	lk, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: ZoneName},
		DNSNames:  []string{ZoneName, "*." + ZoneName, "*.verify." + ZoneName},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: until, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &lk.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(lk)
	if err != nil {
		return nil, nil, err
	}
	wrapped, err := zonekeys.Seal(node, kder)
	if err != nil {
		return nil, nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cder})
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), caPEM...)
	return &hubv1.CertBundle{Kind: signv1.Kind_KIND_CERTS, WrappedKey: wrapped, ChainPem: chain, NotAfter: until.Unix()}, caPEM, nil
}
