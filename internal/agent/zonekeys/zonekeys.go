// Package zonekeys keeps the zone certificates the hub sends in CertBundle
// (p4-nodes 4.3): the private key arrives sealed to the node's enrolled public
// key with HPKE, so only this node opens it; the node stores the sealed bundle
// by the leaf's SAN set and opens it again at start with no panel.
//
// What is checked before a bundle is kept: it opens with the node's key, the key
// it holds is the one in the leaf, the chain is consistent (each certificate is
// signed by the next), its names are exactly the three of a live zone of the
// NodeConfig (`<zone>`, `*.<zone>`, `*.verify.<zone>`, 4.3), and the leaf is valid
// now. The last is judged by the node clock, at arrival only, and does not by itself
// settle anything: see ErrNotValidNow and LoadAll. The leaf is not chained to a root
// here: the node has no anchor for the private zone CA in P4's key files, and the hub
// is the only party that could send the bundle. Clients and probes verify it as any
// client does. The private-CA root that the probes trust is taken from the bundle
// (CARoots).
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
	"io/fs"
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

// Info is the HPKE info string of the seal (4.3).
const Info = "ctrlz-certbundle-v1"

const filePrefix = "zone-"
const fileSuffix = ".cb"

// maxBundle bounds a CertBundle read from disk or taken from the hub.
const maxBundle = 1 << 20

// Cert is an opened zone certificate.
type Cert struct {
	SANs     []string
	ChainPEM []byte
	KeyDER   []byte // PKCS#8
	// NotBefore and NotAfter are the leaf's, in Unix seconds.
	NotBefore int64
	NotAfter  int64
	// Roots are the self-signed certificates of the chain that have the shape of the
	// hub's zone CA (zoneCA), which the probes trust in private-CA mode. A chain of a
	// public CA has none, even when its upload carries the self-signed root: that root
	// is not ours to pin (T345F-SEC-R5-1).
	Roots []*x509.Certificate
}

// ValidAt says whether t lies inside the leaf's dates.
func (c *Cert) ValidAt(t time.Time) bool { return t.Unix() >= c.NotBefore && t.Unix() < c.NotAfter }

// Store keeps the sealed bundles in keys/.
type Store struct {
	Root *store.Root
	Key  *ecdsa.PrivateKey
	// Zones returns the live zones of the NodeConfig, nil when none is known.
	Zones func() []string
	Now   func() time.Time
}

func (s *Store) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// ErrNoZones is returned by Open while the node knows no live zone, and
// ErrNotLiveZone when the bundle's names are not those of a zone it knows. Both
// are about timing, not about the bundle: the NodeConfig that names the zone may
// be on its way (CertBundle and NodeConfig are handled on separate workers, L11),
// so the caller keeps such a bundle and offers it again after the next NodeConfig.
var (
	ErrNoZones     = errors.New("zonekeys: no live zone is known yet")
	ErrNotLiveZone = errors.New("zonekeys: the names are not those of a live zone")
)

// ErrNotValidNow is returned for a bundle that passes every other check while its
// leaf is outside its dates by the node clock. It is about the moment too, and the
// clock it is judged by may be the thing that is wrong, so the opened Cert comes back
// with it: the caller decides by what it already holds whether to take it (Keep) or
// to offer it again later.
var ErrNotValidNow = errors.New("zonekeys: the leaf is not valid now")

// ErrStore is returned when a bundle that passed could not be written. It says
// nothing about the bundle (a full disk passes), so the caller keeps it and offers
// it again: the hub sends it only once a stream.
var ErrStore = errors.New("zonekeys: store")

// Open unseals and checks a CertBundle. It stores nothing. With no live zone
// known it refuses with ErrNoZones: a bundle of any names must not be kept and
// served before the zone it is for is known (4.3, exactly the three names of a
// live zone). The Cert is nil on every refusal but ErrNotValidNow.
func (s *Store) Open(cb *hubv1.CertBundle) (*Cert, error) { return s.open(cb, true, true) }

// open is Open with its two checks of the moment switched: a bundle read back from
// disk has passed both when it arrived.
func (s *Store) open(cb *hubv1.CertBundle, checkZones, checkDates bool) (*Cert, error) {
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
	c := &Cert{SANs: sans, ChainPEM: cb.ChainPem, KeyDER: keyDER, NotBefore: leaf.NotBefore.Unix(), NotAfter: leaf.NotAfter.Unix()}
	for _, x := range chain {
		if zoneCA(x, sans) {
			c.Roots = append(c.Roots, x)
		}
	}
	// Last, so that ErrNotValidNow says that nothing else is wrong with the bundle.
	if now := s.now(); checkDates && (now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter)) {
		return c, ErrNotValidNow
	}
	return c, nil
}

// zoneCA says whether x is the zone CA the hub issues for the bundle's zone
// (hubpki.IssueZoneCA): self-signed, a CA, with critical permitted-DNS-domain
// constraints that name the zone. Being self-signed is not enough. A public chain
// can end in its self-signed root (a Sectigo or an AddTrust bundle is uploaded in
// full). Panels before T345F sent such a chain on unchanged, and a node cannot
// know which panel built what it was sent; taking that root for the zone CA would
// make the probes trust only it, so every peer would read as down once it expires,
// and a zone with no bundle beside it would trust that one public CA. A public root
// carries no name constraint for the zone, so the shape separates the two. The
// panel's stripping of roots (certcheck.withoutRoots) is a separate line that
// protects nodes from before T345F, which pin every self-signed CA; this rule is
// the one that holds here, and neither makes the other redundant.
// sans are the names of the leaf; the zone is the one without a wildcard.
func zoneCA(x *x509.Certificate, sans []string) bool {
	if !x.IsCA || !x.PermittedDNSDomainsCritical || x.CheckSignatureFrom(x) != nil {
		return false
	}
	zone := ""
	for _, n := range sans {
		if strings.HasPrefix(n, "*.") {
			continue
		}
		if zone != "" {
			return false // not the three names of one zone
		}
		zone = strings.TrimSuffix(strings.ToLower(n), ".")
	}
	if zone == "" {
		return false
	}
	for _, d := range x.PermittedDNSDomains {
		if strings.TrimSuffix(strings.ToLower(d), ".") == zone {
			return true
		}
	}
	return false
}

// Unseal opens the HPKE seal of a CertBundle's wrapped_key with the node's key and
// returns the PKCS#8 private key inside. Zone bundles and block intermediates
// (p4b-proxy 10.3) are sealed the same way, so both open through here; what the
// key and the chain must satisfy is the caller's check.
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

// Live reports whether the SANs are exactly the three names of one of the zones.
func Live(sans, zones []string) bool { return matchesAZone(sans, zones) }

// matchesAZone: the SANs are exactly {zone, *.zone, *.verify.zone} for a live zone.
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

// SetKey is the file name of a SAN set.
func fileName(sans []string) string {
	h := sha256.Sum256([]byte(strings.Join(sans, ",")))
	return filePrefix + hex.EncodeToString(h[:8]) + fileSuffix
}

// Accept opens a bundle and, when it is good, keeps it. A bundle outside its dates
// is not kept and comes back with its Cert and ErrNotValidNow; so does one that
// could not be written, with ErrStore.
func (s *Store) Accept(cb *hubv1.CertBundle) (*Cert, error) {
	c, err := s.Open(cb)
	if err != nil {
		return c, err
	}
	if err := s.Keep(cb, c); err != nil {
		return c, err
	}
	return c, nil
}

// Keep stores a bundle sealed by its SAN set, replacing the earlier bundle for the
// same names. c is what Open returned for cb, with no error or with ErrNotValidNow.
func (s *Store) Keep(cb *hubv1.CertBundle, c *Cert) error {
	b, err := proto.Marshal(cb)
	if err != nil {
		return err
	}
	if err := s.Root.WriteKey(fileName(c.SANs), b); err != nil {
		return fmt.Errorf("%w: %w", ErrStore, err)
	}
	return nil
}

// LoadAll opens every stored bundle: at start, with no panel. A bundle that no
// longer opens is skipped and counted in bad.
//
// The leaf's dates are not judged here. The node's clock at start may be wrong (a
// dead RTC with the panel, its only time source, down), and a certificate refused by
// it is not looked at again until the hub sends one. Serving a leaf that really is
// outside its dates costs nothing more than serving none: the client judges them.
func (s *Store) LoadAll() (certs []*Cert, bad int) {
	ents, err := os.ReadDir(s.Root.Path(store.DirKeys))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, 0
	}
	if err != nil {
		return nil, 1 // not known how many are lost; the caller must not take it for none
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
		// A bundle on disk passed the zone check when it was accepted. With no
		// NodeConfig yet (a damaged config directory) it is still loaded, so dns has
		// its certificate; Prune drops it once the NodeConfig says it is retired.
		c, err := s.open(cb, len(zonesOf(s.Zones)) > 0, false)
		if err != nil {
			bad++
			continue
		}
		certs = append(certs, c)
	}
	return certs, bad
}

// Prune removes the stored bundles whose names are not those of a live zone and
// returns the SAN sets it removed. A bundle that no zone of the NodeConfig names
// any more (a domain change finished, a placeholder zone replaced) must not stay
// as a fallback certificate or as a root the probes trust.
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
		c, err := s.open(cb, false, false) // an expired bundle of a retired zone goes too
		if err != nil || matchesAZone(c.SANs, zones) {
			continue
		}
		if os.Remove(s.Root.KeyPath(n)) == nil {
			gone = append(gone, c.SANs)
		}
	}
	return gone
}

// CARoots is a pool of the roots of the stored bundles, for the probes in
// private-CA mode. An empty pool trusts nothing, which fails a probe closed.
func CARoots(certs []*Cert) *x509.CertPool {
	pool := x509.NewCertPool()
	for _, c := range certs {
		for _, r := range c.Roots {
			pool.AddCert(r)
		}
	}
	return pool
}

// Seal is the hub's side of the seal, for tests and for the lab hub: it seals a
// PKCS#8 key to a node's public key.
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
