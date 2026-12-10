// Package zonemake builds a small signed root zone for the tests and the golden vectors of shared/rootzone.
//
// It signs with miekg/dns's own signer and not with the code of rootzone, on purpose: a bug in rootzone's
// signature check or canonical form must not hide in the zone it is tested against. The ZONEMD digest is the
// one thing computed by rootzone (Digest), and the RFC 8976 appendix vector pins that function separately
// (rootzone's own tests).
package zonemake

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/rootzone"
)

// Spec says what to build.
type Spec struct {
	Serial                uint32
	Inception, Expiration uint32
	// Seed makes the Ed25519 keys (algorithm 15) the same on every run: the KSK from Seed, the ZSK from
	// Seed+1. For another Algorithm the keys are random and a test must not pin them.
	Seed      byte
	Algorithm uint8 // 15 (default), 8 or 13
	// NoZonemd leaves out the ZONEMD record and its RRSIG.
	NoZonemd bool
	// ZonemdDigest, when set, replaces the computed digest (a record that the zone does not match).
	ZonemdDigest string
}

// Zone is a built zone.
type Zone struct {
	// Lines are the records in presentation form, in the order a person would write them.
	Lines []string
	// Anchor is the DS line of the KSK (digest type 2), the form of root.ds.
	Anchor string
	// KSKAnchor is the DNSKEY line of the KSK, the form of root.key.
	KSKAnchor string
	// KeyTags are the tags of the KSK and the ZSK.
	KSKTag, ZSKTag uint16
}

type key struct {
	rr   *dns.DNSKEY
	priv crypto.Signer
}

func newKey(flags uint16, alg uint8, seed byte) (*key, error) {
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 172800}, Flags: flags, Protocol: 3, Algorithm: alg}
	switch alg {
	case dns.ED25519:
		priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
		k.PublicKey = base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))
		return &key{k, priv}, nil
	case dns.RSASHA256:
		priv, err := k.Generate(2048)
		if err != nil {
			return nil, err
		}
		return &key{k, priv.(crypto.Signer)}, nil
	case dns.ECDSAP256SHA256:
		priv, err := k.Generate(256)
		if err != nil {
			return nil, err
		}
		return &key{k, priv.(crypto.Signer)}, nil
	}
	return nil, fmt.Errorf("zonemake: algorithm %d", alg)
}

func rr(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(fmt.Sprintf("zonemake: %q: %v", s, err))
	}
	return r
}

// Build makes the zone: a root with two keys, a delegation with a DS, glue, an NSEC chain, and the ZONEMD
// record signed by the ZSK.
func Build(s Spec) (*Zone, error) {
	alg := s.Algorithm
	if alg == 0 {
		alg = dns.ED25519
	}
	ksk, err := newKey(257, alg, s.Seed)
	if err != nil {
		return nil, err
	}
	zsk, err := newKey(256, alg, s.Seed+1)
	if err != nil {
		return nil, err
	}

	soa := rr(fmt.Sprintf(". 86400 IN SOA a.root-servers.test. nstld.verisign-grs.test. %d 1800 900 604800 86400", s.Serial))
	apexNS := []dns.RR{rr(". 518400 IN NS a.root-servers.test."), rr(". 518400 IN NS b.root-servers.test.")}
	keys := []dns.RR{ksk.rr, zsk.rr}
	glueA := rr("a.root-servers.test. 518400 IN A 198.51.100.1")
	glueB := rr("b.root-servers.test. 518400 IN AAAA 2001:db8::2")
	irNS := rr("ir. 172800 IN NS ns1.nic.ir.")
	irDS := rr("ir. 86400 IN DS 12345 8 2 " + strings.Repeat("ab", 32))
	irGlue := rr("ns1.nic.ir. 172800 IN A 203.0.113.7")
	nsecRoot := rr(". 86400 IN NSEC ir. NS SOA RRSIG NSEC DNSKEY ZONEMD")
	nsecIR := rr("ir. 86400 IN NSEC . NS DS RRSIG NSEC")
	digest := strings.Repeat("00", 48)
	zm := rr(fmt.Sprintf(". 86400 IN ZONEMD %d 1 1 %s", s.Serial, digest))

	sign := func(k *key, set ...dns.RR) (dns.RR, error) {
		sig := &dns.RRSIG{Algorithm: alg, Inception: s.Inception, Expiration: s.Expiration, KeyTag: k.rr.KeyTag(), SignerName: "."}
		sig.Hdr.Ttl = set[0].Header().Ttl
		if err := sig.Sign(k.priv, set); err != nil {
			return nil, err
		}
		return sig, nil
	}
	var sigs []dns.RR
	for _, c := range []struct {
		k   *key
		set []dns.RR
	}{
		{ksk, keys}, {zsk, []dns.RR{soa}}, {zsk, apexNS}, {zsk, []dns.RR{nsecRoot}}, {zsk, []dns.RR{nsecIR}}, {zsk, []dns.RR{irDS}},
	} {
		sg, err := sign(c.k, c.set...)
		if err != nil {
			return nil, err
		}
		sigs = append(sigs, sg)
	}

	body := []dns.RR{soa}
	body = append(body, apexNS...)
	body = append(body, keys...)
	body = append(body, glueA, glueB, irNS, irDS, irGlue, nsecRoot, nsecIR)
	body = append(body, sigs...)
	if !s.NoZonemd {
		body = append(body, zm)
	}
	if !s.NoZonemd {
		// The digest leaves the ZONEMD RRset out, so the placeholder does not change it.
		text := render(body)
		_, d, err := rootzone.Digest([]byte(text), ".")
		if err != nil {
			return nil, err
		}
		if s.ZonemdDigest != "" {
			d = s.ZonemdDigest
		}
		zm.(*dns.ZONEMD).Digest = d
		sg, err := sign(zsk, zm)
		if err != nil {
			return nil, err
		}
		body = append(body, sg)
	}
	z := &Zone{KSKTag: ksk.rr.KeyTag(), ZSKTag: zsk.rr.KeyTag()}
	for _, r := range body {
		z.Lines = append(z.Lines, r.String())
	}
	z.Anchor = ksk.rr.ToDS(dns.SHA256).String()
	z.KSKAnchor = ksk.rr.String()
	return z, nil
}

func render(rrs []dns.RR) string {
	var b strings.Builder
	for _, r := range rrs {
		b.WriteString(r.String())
		b.WriteByte('\n')
	}
	return b.String()
}
