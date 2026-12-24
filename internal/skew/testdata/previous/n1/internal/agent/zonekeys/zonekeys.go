package zonekeys

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"crypto/hpke"
	"crypto/sha256"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
)

const Info = "ctrlz-certbundle-v1"

const filePrefix = "zone-"
const fileSuffix = ".cb"

const maxBundle = 1 << 20

type Cert struct {
	SANs     []string
	ChainPEM []byte
	KeyDER   []byte
	NotAfter int64

	Roots []*x509.Certificate
}

type Store struct {
	Root *store.Root
	Key  *ecdsa.PrivateKey

	Zones func() []string
	Now   func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

var (
	ErrNoZones     = errors.New("zonekeys: no live zone is known yet")
	ErrNotLiveZone = errors.New("zonekeys: the names are not those of a live zone")
)

func (s *Store) Open(cb *hubv1.CertBundle) (*Cert, error) { return s.open(cb, true) }

func (s *Store) open(cb *hubv1.CertBundle, checkZones bool) (*Cert, error) {
	if cb == nil || cb.Kind != signv1.Kind_KIND_CERTS || len(cb.WrappedKey) == 0 || len(cb.WrappedKey) > maxBundle || len(cb.ChainPem) == 0 || len(cb.ChainPem) > maxBundle {
		return nil, errors.New("zonekeys: not a certificate bundle")
	}
	keyDER, err := Unseal(s.Key, cb.WrappedKey)
	if err != nil {
		return nil, err
	}
	priv, err := x509.ParsePKCS8PrivateKey(keyDER)
	if err != nil {
		return nil, errors.New("zonekeys: the sealed key is not PKCS#8")
	}
	chain, err := parseChain(cb.ChainPem)
	if err != nil {
		return nil, err
	}
	leaf := chain[0]
	if !samePublic(leaf.PublicKey, priv) {
		return nil, errors.New("zonekeys: the key is not the leaf's key")
	}
	now := s.now()
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter) {
		return nil, errors.New("zonekeys: the leaf is not valid now")
	}
	for i := 0; i+1 < len(chain); i++ {
		if err := chain[i].CheckSignatureFrom(chain[i+1]); err != nil {
			return nil, errors.New("zonekeys: the chain is not consistent")
		}
	}
	sans := append([]string(nil), leaf.DNSNames...)
	sort.Strings(sans)
	if checkZones {
		zs := zonesOf(s.Zones)
		if len(zs) == 0 {
			return nil, ErrNoZones
		}
		if !matchesAZone(sans, zs) {
			return nil, ErrNotLiveZone
		}
	}
	c := &Cert{SANs: sans, ChainPEM: cb.ChainPem, KeyDER: keyDER, NotAfter: leaf.NotAfter.Unix()}
	for _, x := range chain {
		if x.IsCA && x.CheckSignatureFrom(x) == nil {
			c.Roots = append(c.Roots, x)
		}
	}
	return c, nil
}

func Unseal(key *ecdsa.PrivateKey, wrapped []byte) ([]byte, error) {
	if key == nil {
		return nil, errors.New("zonekeys: no node key")
	}
	if len(wrapped) == 0 || len(wrapped) > maxBundle {
		return nil, errors.New("zonekeys: not a certificate bundle")
	}
	ecdhKey, err := key.ECDH()
	if err != nil {
		return nil, errors.New("zonekeys: the node key is not usable for HPKE")
	}
	kemKey, err := hpke.NewDHKEMPrivateKey(ecdhKey)
	if err != nil {
		return nil, errors.New("zonekeys: the node key is not usable for HPKE")
	}
	keyDER, err := hpke.Open(kemKey, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(Info), wrapped)
	if err != nil {
		return nil, errors.New("zonekeys: the bundle does not open with the node's key")
	}
	return keyDER, nil
}

func zonesOf(f func() []string) []string {
	if f == nil {
		return nil
	}
	return f()
}

func Live(sans, zones []string) bool { return matchesAZone(sans, zones) }

func matchesAZone(sans, zones []string) bool {
	for _, z := range zones {
		z = strings.TrimSuffix(strings.ToLower(z), ".")
		want := []string{z, "*." + z, "*.verify." + z}
		sort.Strings(want)
		if len(sans) != len(want) {
			continue
		}
		ok := true
		for i := range want {
			if strings.ToLower(sans[i]) != want[i] {
				ok = false
			}
		}
		if ok {
			return true
		}
	}
	return false
}

func parseChain(p []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, p = pem.Decode(p)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			return nil, errors.New("zonekeys: the chain holds something that is not a certificate")
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			return nil, errors.New("zonekeys: a certificate does not parse")
		}
		out = append(out, c)
		if len(out) > 8 {
			return nil, errors.New("zonekeys: the chain is too long")
		}
	}
	if len(out) == 0 {
		return nil, errors.New("zonekeys: empty chain")
	}
	return out, nil
}

func fileName(sans []string) string {
	h := sha256.Sum256([]byte(strings.Join(sans, ",")))
	return filePrefix + hex.EncodeToString(h[:8]) + fileSuffix
}

func (s *Store) Accept(cb *hubv1.CertBundle) (*Cert, error) {
	c, err := s.Open(cb)
	if err != nil {
		return nil, err
	}
	b, err := proto.Marshal(cb)
	if err != nil {
		return nil, err
	}
	if err := s.Root.WriteKey(fileName(c.SANs), b); err != nil {
		return nil, fmt.Errorf("zonekeys: store: %w", err)
	}
	return c, nil
}

func (s *Store) LoadAll() (certs []*Cert, bad int) {
	ents, err := os.ReadDir(s.Root.Path(store.DirKeys))
	if err != nil {
		return nil, 0
	}
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, filePrefix) || !strings.HasSuffix(n, fileSuffix) {
			continue
		}
		b, err := os.ReadFile(s.Root.KeyPath(n))
		if err != nil || len(b) > maxBundle {
			bad++
			continue
		}
		cb := &hubv1.CertBundle{}
		if proto.Unmarshal(b, cb) != nil {
			bad++
			continue
		}

		c, err := s.open(cb, len(zonesOf(s.Zones)) > 0)
		if err != nil {
			bad++
			continue
		}
		certs = append(certs, c)
	}
	return certs, bad
}

func (s *Store) Prune(zones []string) [][]string {
	if len(zones) == 0 {
		return nil
	}
	ents, err := os.ReadDir(s.Root.Path(store.DirKeys))
	if err != nil {
		return nil
	}
	var gone [][]string
	for _, e := range ents {
		n := e.Name()
		if !strings.HasPrefix(n, filePrefix) || !strings.HasSuffix(n, fileSuffix) {
			continue
		}
		b, err := os.ReadFile(s.Root.KeyPath(n))
		cb := &hubv1.CertBundle{}
		if err != nil || len(b) > maxBundle || proto.Unmarshal(b, cb) != nil {
			continue
		}
		c, err := s.open(cb, false)
		if err != nil || matchesAZone(c.SANs, zones) {
			continue
		}
		if os.Remove(s.Root.KeyPath(n)) == nil {
			gone = append(gone, c.SANs)
		}
	}
	return gone
}

func CARoots(certs []*Cert) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range certs {
		for _, r := range c.Roots {
			pool.AddCert(r)
		}
	}
	return pool
}

func Seal(pub *ecdsa.PublicKey, keyDER []byte) ([]byte, error) {
	ek, err := pub.ECDH()
	if err != nil {
		return nil, err
	}
	pk, err := hpke.DHKEM(ecdh.P256()).NewPublicKey(ek.Bytes())
	if err != nil {
		return nil, err
	}
	return hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(Info), keyDER)
}

func samePublic(leafPub any, priv any) bool {
	pk, ok := priv.(interface{ Public() crypto.PublicKey })
	if !ok {
		return false
	}
	eq, ok := pk.Public().(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(leafPub)
}
