package rootzone

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	rz "github.com/Kup1ng/CtrlZ-Shared/rootzone"
)

// A small signed root zone for the tests, signed with miekg/dns's own signer and not with the
// code under test, so a mistake in the check cannot hide in the zone it is held against. The
// shared module has its own builder, but it is internal to that module and cannot be imported
// from here.

type testKey struct {
	rr   *dns.DNSKEY
	priv ed25519.PrivateKey
}

func newTestKey(flags uint16, seed byte) *testKey {
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	k := &dns.DNSKEY{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 172800},
		Flags: flags, Protocol: 3, Algorithm: dns.ED25519,
		PublicKey: base64.StdEncoding.EncodeToString(priv.Public().(ed25519.PublicKey))}
	return &testKey{rr: k, priv: priv}
}

func mustRR(s string) dns.RR {
	r, err := dns.NewRR(s)
	if err != nil {
		panic(fmt.Sprintf("%q: %v", s, err))
	}
	return r
}

func sign(t *testing.T, k *testKey, incep, expir time.Time, set ...dns.RR) dns.RR {
	t.Helper()
	sig := &dns.RRSIG{Algorithm: dns.ED25519, Inception: uint32(incep.Unix()), Expiration: uint32(expir.Unix()), KeyTag: k.rr.KeyTag(), SignerName: "."}
	sig.Hdr.Ttl = set[0].Header().Ttl
	if err := sig.Sign(k.priv, set); err != nil {
		t.Fatal(err)
	}
	return sig
}

// testZone is a zone and what proves it.
type testZone struct {
	Text   []byte
	Anchor string // root.ds
	ksk    *testKey
	zsk    *testKey
	serial uint32
}

// buildZone makes a zone with the serial and signatures that end at expires. glueIP is the
// address of the first name server: a copy with another glueIP and the same ZONEMD is a zone whose
// unsigned glue was changed, which only the ZONEMD digest catches.
func buildZone(t *testing.T, serial uint32, expires time.Time) *testZone {
	t.Helper()
	ksk, zsk := newTestKey(257, 1), newTestKey(256, 2)
	incep := expires.Add(-20 * 24 * time.Hour)
	soa := mustRR(fmt.Sprintf(". 86400 IN SOA a.root-servers.test. nstld.test. %d 1800 900 604800 86400", serial))
	ns := []dns.RR{mustRR(". 518400 IN NS a.root-servers.test."), mustRR(". 518400 IN NS b.root-servers.test.")}
	keys := []dns.RR{ksk.rr, zsk.rr}
	glue := []dns.RR{mustRR("a.root-servers.test. 518400 IN A 198.51.100.1"), mustRR("b.root-servers.test. 518400 IN A 198.51.100.2")}
	zm := mustRR(fmt.Sprintf(". 86400 IN ZONEMD %d 1 1 %s", serial, strings.Repeat("00", 48)))
	body := []dns.RR{soa}
	body = append(body, ns...)
	body = append(body, keys...)
	body = append(body, glue...)
	body = append(body, sign(t, ksk, incep, expires, keys...), sign(t, zsk, incep, expires, soa), sign(t, zsk, incep, expires, ns...))
	body = append(body, zm)
	_, digest, err := rz.Digest([]byte(render(body)), ".")
	if err != nil {
		t.Fatal(err)
	}
	zm.(*dns.ZONEMD).Digest = digest
	body = append(body, sign(t, zsk, incep, expires, zm))
	return &testZone{Text: []byte(render(body)), Anchor: ksk.rr.ToDS(dns.SHA256).String() + "\n", ksk: ksk, zsk: zsk, serial: serial}
}

func render(rrs []dns.RR) string {
	var b strings.Builder
	for _, r := range rrs {
		b.WriteString(r.String())
		b.WriteByte('\n')
	}
	return b.String()
}

// dnskeyAnswer is what a live root says to `. DNSKEY`, signed by the KSK for the given window.
func (z *testZone) dnskeyAnswer(t *testing.T, query []byte, incep, expir time.Time) []byte {
	t.Helper()
	var q dns.Msg
	if err := q.Unpack(query); err != nil {
		t.Fatal(err)
	}
	keys := []dns.RR{z.ksk.rr, z.zsk.rr}
	m := new(dns.Msg)
	m.SetReply(&q)
	m.Authoritative = true
	m.Answer = append(keys, sign(t, z.ksk, incep, expir, keys...))
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}
