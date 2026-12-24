package rootzone

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"sort"
	"time"

	"github.com/miekg/dns"
)

// The signature check of RFC 4034 3.1.8 and 6, written out. miekg/dns has a Verify, but it reads the wall
// clock, and a node must prove an old zone with no date rule, so the cryptographic test and the date test are
// kept apart here. The algorithms are the ones a root zone can use: RSA/SHA-256 (8, the root today),
// RSA/SHA-512 (10), ECDSA P-256 and P-384 (13, 14) and Ed25519 (15). SHA-1 algorithms are not accepted.

var errAlgorithm = errors.New("algorithm not supported")

// signedData is the byte string a signature covers: the RRSIG RDATA without the signature, then the RRset in
// canonical form and order with the original TTL (RFC 4034 3.1.8.1).
func signedData(sig *dns.RRSIG, set []*entry) ([]byte, error) {
	signer, err := lowerName(sig.SignerName)
	if err != nil {
		return nil, err
	}
	var b []byte
	b = binary.BigEndian.AppendUint16(b, sig.TypeCovered)
	b = append(b, sig.Algorithm, sig.Labels)
	b = binary.BigEndian.AppendUint32(b, sig.OrigTtl)
	b = binary.BigEndian.AppendUint32(b, sig.Expiration)
	b = binary.BigEndian.AppendUint32(b, sig.Inception)
	b = binary.BigEndian.AppendUint16(b, sig.KeyTag)
	sb := make([]byte, 256)
	off, err := dns.PackDomainName(signer, sb, 0, nil, false)
	if err != nil {
		return nil, err
	}
	b = append(b, sb[:off]...)

	rrs := append([]*entry(nil), set...)
	sort.SliceStable(rrs, func(i, j int) bool { return bytes.Compare(rrs[i].rdata, rrs[j].rdata) < 0 })
	var prev *entry
	for _, e := range rrs {
		if prev != nil && bytes.Equal(prev.rdata, e.rdata) {
			continue
		}
		prev = e
		// The owner as the signer saw it: when the label count of the RRSIG is below the owner's, the
		// record was made from a wildcard, and the signature covers the wildcard name.
		n := len(e.labels)
		if n > 0 && string(e.labels[0]) == "*" {
			n--
		}
		if int(sig.Labels) > n {
			return nil, errors.New("labels field above the owner's label count")
		}
		labels := e.labels
		if int(sig.Labels) < n {
			labels = append([][]byte{[]byte("*")}, e.labels[len(e.labels)-int(sig.Labels):]...)
		}
		for _, l := range labels {
			b = append(b, byte(len(l)))
			b = append(b, l...)
		}
		b = append(b, 0)
		b = binary.BigEndian.AppendUint16(b, e.rrtype)
		b = binary.BigEndian.AppendUint16(b, e.class)
		b = binary.BigEndian.AppendUint32(b, sig.OrigTtl)
		b = binary.BigEndian.AppendUint16(b, uint16(len(e.rdata)))
		b = append(b, e.rdata...)
	}
	return b, nil
}

// verifySig is the cryptographic test of one RRSIG against one key and the records it covers. It reads no
// clock; see inWindow for the dates. set must be the whole RRset the signature names.
func verifySig(sig *dns.RRSIG, key *dns.DNSKEY, set []*entry) error {
	if key.Protocol != 3 || key.Flags&flagZone == 0 || key.Flags&flagRevoke != 0 {
		return errors.New("not a usable zone key")
	}
	if key.Algorithm != sig.Algorithm || key.KeyTag() != sig.KeyTag {
		return errors.New("key does not match the signature")
	}
	signer, err := lowerName(sig.SignerName)
	if err != nil || signer != "." {
		return errors.New("signer is not the root")
	}
	if len(set) == 0 {
		return errors.New("nothing to verify")
	}
	for _, e := range set {
		if e.name != "." || e.rrtype != sig.TypeCovered {
			return errors.New("the records are not the RRset the signature covers")
		}
	}
	data, err := signedData(sig, set)
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(sig.Signature)
	if err != nil || len(raw) == 0 {
		return errors.New("bad signature encoding")
	}
	pk, err := base64.StdEncoding.DecodeString(key.PublicKey)
	if err != nil || len(pk) == 0 {
		return errors.New("bad key encoding")
	}
	switch sig.Algorithm {
	case dns.RSASHA256:
		return verifyRSA(pk, crypto.SHA256, sha256Sum(data), raw)
	case dns.RSASHA512:
		return verifyRSA(pk, crypto.SHA512, sha512Sum(data), raw)
	case dns.ECDSAP256SHA256:
		return verifyECDSA(pk, elliptic.P256(), 32, sha256Sum(data), raw)
	case dns.ECDSAP384SHA384:
		s := sha512.Sum384(data)
		return verifyECDSA(pk, elliptic.P384(), 48, s[:], raw)
	case dns.ED25519:
		if len(pk) != ed25519.PublicKeySize || !ed25519.Verify(ed25519.PublicKey(pk), data, raw) {
			return errors.New("bad Ed25519 signature")
		}
		return nil
	}
	return errAlgorithm
}

func sha256Sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }
func sha512Sum(b []byte) []byte { s := sha512.Sum512(b); return s[:] }

// verifyRSA reads the RFC 3110 key: an exponent length (one byte, or zero and then two bytes), the exponent
// and the modulus.
func verifyRSA(pk []byte, h crypto.Hash, digest, sig []byte) error {
	if len(pk) < 3 {
		return errors.New("short RSA key")
	}
	elen, rest := int(pk[0]), pk[1:]
	if elen == 0 {
		elen, rest = int(binary.BigEndian.Uint16(rest)), rest[2:]
	}
	if elen == 0 || elen > 4 || elen >= len(rest) {
		// An exponent over 4 bytes is not a key anyone signs a zone with, and Go's rsa takes an int.
		return errors.New("bad RSA exponent")
	}
	var e uint64
	for _, c := range rest[:elen] {
		e = e<<8 | uint64(c)
	}
	n := new(big.Int).SetBytes(rest[elen:])
	if e < 3 || e > 1<<31-1 || n.BitLen() < 1024 || n.BitLen() > 4096 {
		return errors.New("RSA key out of range")
	}
	if err := rsa.VerifyPKCS1v15(&rsa.PublicKey{N: n, E: int(e)}, h, digest, sig); err != nil {
		return errors.New("bad RSA signature")
	}
	return nil
}

func verifyECDSA(pk []byte, c elliptic.Curve, size int, digest, sig []byte) error {
	if len(pk) != 2*size || len(sig) != 2*size {
		return errors.New("bad ECDSA key or signature length")
	}
	x := new(big.Int).SetBytes(pk[:size])
	y := new(big.Int).SetBytes(pk[size:])
	r := new(big.Int).SetBytes(sig[:size])
	s := new(big.Int).SetBytes(sig[size:])
	if !c.IsOnCurve(x, y) || !ecdsa.Verify(&ecdsa.PublicKey{Curve: c, X: x, Y: y}, digest, r, s) {
		return errors.New("bad ECDSA signature")
	}
	return nil
}

// The RRSIG times are 32-bit counts of seconds that wrap, compared by serial arithmetic (RFC 4034 3.1.5):
// the difference as a signed 32-bit number places a time within 68 years of the caller's now.
// inWindow says whether now is within [inception, expiration] of sig.
func inWindow(sig *dns.RRSIG, now time.Time) bool {
	n := uint32(now.Unix())
	return int32(n-sig.Inception) >= 0 && int32(sig.Expiration-n) >= 0
}

// expiry places the 32-bit expiration of sig on the caller's time line. The seconds are exact, so a
// vector can pin the value.
func expiry(sig *dns.RRSIG, now time.Time) time.Time {
	d := int32(sig.Expiration - uint32(now.Unix()))
	return time.Unix(now.Unix()+int64(d), 0).UTC()
}
