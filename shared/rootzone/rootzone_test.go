package rootzone_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/internal/zonemake"
	"github.com/Kup1ng/CtrlZ-Shared/rootzone"
)

var (
	incep = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
	expir = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	now   = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
)

func build(t *testing.T, s zonemake.Spec) *zonemake.Zone {
	t.Helper()
	if s.Serial == 0 {
		s.Serial = 2026112400
	}
	if s.Inception == 0 {
		s.Inception = uint32(incep.Unix())
		s.Expiration = uint32(expir.Unix())
	}
	if s.Seed == 0 {
		s.Seed = 7
	}
	z, err := zonemake.Build(s)
	if err != nil {
		t.Fatal(err)
	}
	return z
}

func anchors(t *testing.T, z *zonemake.Zone) []rootzone.Anchor {
	t.Helper()
	a, err := rootzone.ParseAnchors([]byte(z.Anchor + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func text(z *zonemake.Zone) []byte { return []byte(strings.Join(z.Lines, "\n") + "\n") }

func opts(t *testing.T, z *zonemake.Zone) rootzone.Options {
	return rootzone.Options{Anchors: anchors(t, z), Now: now, Dates: true}
}

func wantCode(t *testing.T, err error, c rootzone.Code) {
	t.Helper()
	var e *rootzone.Error
	if !errors.As(err, &e) || e.Code != c {
		t.Fatalf("error = %v, want code %q", err, c)
	}
}

// The digest of the simple example of RFC 8976 appendix A.1 pins the canonical form and the sort of this
// package against the RFC, not against our own signer.
func TestDigestRFC8976A1(t *testing.T) {
	zone := `example. 86400 IN SOA ns1 admin 2018031900 1800 900 604800 86400
example. 86400 IN NS ns1
example. 86400 IN NS ns2
example. 86400 IN ZONEMD 2018031900 1 1 c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c
ns1.example. 3600 IN A 203.0.113.63
ns2.example. 3600 IN AAAA 2001:db8::63
`
	serial, d, err := rootzone.Digest([]byte(zone), "example.")
	if err != nil {
		t.Fatal(err)
	}
	if serial != 2018031900 || d != "c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c" {
		t.Fatalf("serial %d digest %s", serial, d)
	}
}

func TestCheckValid(t *testing.T) {
	for _, alg := range []uint8{dns.ED25519, dns.ECDSAP256SHA256, dns.RSASHA256} {
		t.Run(fmt.Sprint("alg", alg), func(t *testing.T) {
			z := build(t, zonemake.Spec{Algorithm: alg})
			res, err := rootzone.Check(text(z), opts(t, z))
			if err != nil {
				t.Fatal(err)
			}
			if res.Serial != 2026112400 || !res.Expires.Equal(expir) || res.Records != len(z.Lines) {
				t.Fatalf("result %d %v %d", res.Serial, res.Expires, res.Records)
			}
			// The canonical text is itself a zone that proves, to the same digest: Unbound reads this, so it
			// has to be what was proven.
			again, err := rootzone.Check(res.Canonical, opts(t, z))
			if err != nil {
				t.Fatalf("canonical text: %v", err)
			}
			if again.Digest != res.Digest || string(again.Canonical) != string(res.Canonical) {
				t.Fatal("the canonical text is not a fixed point")
			}
		})
	}
}

func TestCheckRefusals(t *testing.T) {
	z := build(t, zonemake.Spec{})
	zOther := build(t, zonemake.Spec{Seed: 40})
	base := strings.Join(z.Lines, "\n") + "\n"
	sigLine := func(typ string) string {
		for _, l := range z.Lines {
			if strings.Contains(l, "\tRRSIG\t"+typ+" ") {
				return l
			}
		}
		t.Fatalf("no RRSIG %s", typ)
		return ""
	}
	zonemdSig := sigLine("ZONEMD")
	// A second RRSIG over ZONEMD with the key tag of the real one and a signature that is not.
	fr, err := dns.NewRR(zonemdSig)
	if err != nil {
		t.Fatal(err)
	}
	fr.(*dns.RRSIG).Signature = "AAAA" + fr.(*dns.RRSIG).Signature[4:]
	falseSig := fr.String()

	cases := []struct {
		name string
		zone string
		o    func(*rootzone.Options)
		code rootzone.Code
	}{
		{"changed glue record", strings.Replace(base, "198.51.100.1", "198.51.100.9", 1), nil, rootzone.CodeZonemd},
		{"changed NS under valid signatures", strings.Replace(base, "ns1.nic.ir.", "ns9.nic.ir.", 1), nil, rootzone.CodeZonemd},
		{"absent ZONEMD", strings.Join(build(t, zonemake.Spec{NoZonemd: true}).Lines, "\n") + "\n", nil, rootzone.CodeZonemd},
		{"false digest", strings.Join(build(t, zonemake.Spec{ZonemdDigest: strings.Repeat("11", 48)}).Lines, "\n") + "\n", nil, rootzone.CodeZonemd},
		{"second false RRSIG over ZONEMD", base + falseSig + "\n", nil, rootzone.CodeSignature},
		{"SOA signature broken", strings.Replace(base, " 1800 ", " 1801 ", 1), nil, rootzone.CodeSignature},
		{"another key's anchor", base, func(o *rootzone.Options) { o.Anchors = anchors(t, zOther) }, rootzone.CodeAnchor},
		{"expired, date rule on", base, func(o *rootzone.Options) { o.Now = expir.Add(24 * time.Hour) }, rootzone.CodeDate},
		{"expires within two days", base, func(o *rootzone.Options) { o.Now = expir.Add(-47 * time.Hour) }, rootzone.CodeDate},
		{"not yet valid", base, func(o *rootzone.Options) { o.Now = incep.Add(-time.Hour) }, rootzone.CodeDate},
		{"lower serial", base, func(o *rootzone.Options) { o.HaveSerial, o.Serial = true, 2026112401 }, rootzone.CodeSerial},
		{"equal serial", base, func(o *rootzone.Options) { o.HaveSerial, o.Serial = true, 2026112400 }, rootzone.CodeSerial},
		{"serial 2^31 away", base, func(o *rootzone.Options) { o.HaveSerial, o.Serial = true, 2026112400+1<<31 }, rootzone.CodeSerial},
		{"$INCLUDE", "$INCLUDE /etc/passwd\n" + base, nil, rootzone.CodeDirective},
		{"$GENERATE", "$GENERATE 1-3 a$ A 192.0.2.$\n" + base, nil, rootzone.CodeDirective},
		{"indented $INCLUDE", "  \t$include x\n" + base, nil, rootzone.CodeDirective},
		{"empty", "", nil, rootzone.CodeSize},
		{"garbage", "this is not a zone\n", nil, rootzone.CodeParse},
		{"class CH", base + ". 3600 CH TXT \"x\"\n", nil, rootzone.CodeParse},
		{"no clock", base, func(o *rootzone.Options) { o.Now = time.Time{} }, rootzone.CodeInput},
		{"no anchor", base, func(o *rootzone.Options) { o.Anchors = nil }, rootzone.CodeInput},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := opts(t, z)
			if c.o != nil {
				c.o(&o)
			}
			_, err := rootzone.Check([]byte(c.zone), o)
			wantCode(t, err, c.code)
		})
	}
}

func TestCheckDatesOffAndSerialOK(t *testing.T) {
	z := build(t, zonemake.Spec{})
	// The date rule off: an old zone proves (an offline file in a cut, and every node state).
	o := opts(t, z)
	o.Dates, o.Now = false, expir.Add(400*24*time.Hour)
	res, err := rootzone.Check(text(z), o)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Expires.Equal(expir) {
		t.Fatalf("expires %v", res.Expires)
	}
	// A higher serial passes, an equal one only with EqualOK.
	o = opts(t, z)
	o.HaveSerial, o.Serial = true, 2026112399
	if _, err := rootzone.Check(text(z), o); err != nil {
		t.Fatal(err)
	}
	o.Serial, o.EqualOK = 2026112400, true
	if _, err := rootzone.Check(text(z), o); err != nil {
		t.Fatal(err)
	}
	// Serial arithmetic wraps: 5 is above 4294967290.
	z2 := build(t, zonemake.Spec{Serial: 5})
	o = opts(t, z2)
	o.HaveSerial, o.Serial = true, 4294967290
	if _, err := rootzone.Check(text(z2), o); err != nil {
		t.Fatal(err)
	}
	// $ORIGIN and $TTL are the two directives a zone may use.
	if _, err := rootzone.Check([]byte("$ORIGIN .\n$TTL 86400\n"+string(text(z))), opts(t, z)); err != nil {
		t.Fatal(err)
	}
}

// Names in a different case, and a record written twice, give the same digest: the canonical form folds the
// one and the digest counts the other once.
func TestCanonicalCaseAndDuplicates(t *testing.T) {
	z := build(t, zonemake.Spec{})
	s := strings.Replace(string(text(z)), "ns1.nic.ir.", "NS1.Nic.IR.", -1)
	s += z.Lines[4] + "\n" // a duplicate of a record
	if _, err := rootzone.Check([]byte(s), opts(t, z)); err != nil {
		t.Fatal(err)
	}
}

func TestCaps(t *testing.T) {
	z := build(t, zonemake.Spec{})
	big := string(text(z)) + strings.Repeat("; padding\n", rootzone.MaxBytes/10)
	_, err := rootzone.Check([]byte(big), opts(t, z))
	wantCode(t, err, rootzone.CodeSize)

	var b strings.Builder
	b.Write(text(z))
	for i := 0; i < rootzone.MaxRecords; i++ {
		fmt.Fprintf(&b, "h%d.test. 60 IN A 192.0.2.1\n", i)
	}
	_, err = rootzone.Check([]byte(b.String()), opts(t, z))
	wantCode(t, err, rootzone.CodeRecords)
}

// TestPaddedRRSIGsAreRefusedBeforeAnySignatureCheck: a zone with many distinct RRSIGs over the DNSKEY set, each
// with the anchor's key tag and algorithm, is refused by count (SH14-r1-7). Before the cap, each of them cost a
// signature verification before the zone failed.
func TestPaddedRRSIGsAreRefusedBeforeAnySignatureCheck(t *testing.T) {
	z := build(t, zonemake.Spec{})
	var real string
	for _, l := range z.Lines {
		if strings.Contains(l, "\tRRSIG\tDNSKEY ") {
			real = l
			break
		}
	}
	if real == "" {
		t.Fatal("no RRSIG over DNSKEY in the zone")
	}
	rr, err := dns.NewRR(real)
	if err != nil {
		t.Fatal(err)
	}
	lines := append([]string(nil), z.Lines...)
	for i := 1; i <= rootzone.MaxRRSIGsPerRRset; i++ {
		pad := dns.Copy(rr).(*dns.RRSIG)
		pad.Inception += uint32(i)
		lines = append(lines, pad.String())
	}
	_, err = rootzone.Check([]byte(strings.Join(lines, "\n")+"\n"), opts(t, z))
	wantCode(t, err, rootzone.CodeSignature)
	if err == nil || !strings.Contains(err.Error(), "distinct RRSIGs") {
		t.Fatalf("refused for another reason: %v", err)
	}
}

func TestAnchors(t *testing.T) {
	// The format of root.ds and root.key of dns-root-data. The digests are made up: only the form is read here.
	ds := ". IN DS 20326 8 2 E06D44B80B8F1D39A95C0B0D7C65D08458E880409BBC683457104237C7F8EC8D\n. IN DS 38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16\n"
	a, err := rootzone.ParseAnchors([]byte(ds))
	if err != nil || len(a) != 2 || !rootzone.HasTag(a, 38696) || !rootzone.HasTag(a, 20326) || rootzone.HasTag(a, 1) {
		t.Fatalf("%v %v", a, err)
	}
	z := build(t, zonemake.Spec{})
	if k, err := rootzone.ParseAnchors([]byte(z.KSKAnchor + "\n")); err != nil || len(k) != 1 || k[0].Tag != z.KSKTag {
		t.Fatalf("%v %v", k, err)
	}
	// A DNSKEY anchor proves a zone as well as the DS does.
	o := opts(t, z)
	o.Anchors, _ = rootzone.ParseAnchors([]byte(z.KSKAnchor + "\n"))
	if _, err := rootzone.Check(text(z), o); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"", "\n; nothing\n", ". IN DS 1 8 1 aabb\n", ". IN A 192.0.2.1\n", ". IN DS 1 8 2 zz\n", "$INCLUDE x\n", "example. IN DS 1 8 2 aabb\n"} {
		if _, err := rootzone.ParseAnchors([]byte(bad)); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestDecide(t *testing.T) {
	exp := now.Add(72 * time.Hour)
	f, tr := false, true
	cases := []struct {
		name  string
		in    rootzone.StateInput
		state rootzone.State
		probe bool
	}{
		{"no zone", rootzone.StateInput{Now: now}, rootzone.StateNone, false},
		{"fresh", rootzone.StateInput{Have: true, Expires: exp, Now: now, Current: rootzone.StateStaleIsolated}, rootzone.StateFresh, false},
		{"exactly 24h is stale", rootzone.StateInput{Have: true, Expires: now.Add(24 * time.Hour), Now: now, Current: rootzone.StateFresh}, rootzone.StateFresh, true},
		{"entry, no result yet", rootzone.StateInput{Have: true, Expires: now.Add(time.Hour), Now: now, Current: rootzone.StateFresh}, rootzone.StateFresh, true},
		{"entry, live answers", rootzone.StateInput{Have: true, Expires: now.Add(time.Hour), Now: now, Current: rootzone.StateFresh, Live: []bool{tr}}, rootzone.StateStaleOnline, false},
		{"entry, live does not", rootzone.StateInput{Have: true, Expires: now.Add(-time.Hour), Now: now, Current: rootzone.StateNone, Live: []bool{f}}, rootzone.StateStaleIsolated, false},
		{"online stays on two failures", rootzone.StateInput{Have: true, Expires: now, Now: now, Current: rootzone.StateStaleOnline, Live: []bool{tr, f, f}}, rootzone.StateStaleOnline, false},
		{"online to isolated on three", rootzone.StateInput{Have: true, Expires: now, Now: now, Current: rootzone.StateStaleOnline, Live: []bool{tr, f, f, f}}, rootzone.StateStaleIsolated, false},
		{"isolated to online on three", rootzone.StateInput{Have: true, Expires: now, Now: now, Current: rootzone.StateStaleIsolated, Live: []bool{f, tr, tr, tr}}, rootzone.StateStaleOnline, false},
		{"isolated stays on a mixed run", rootzone.StateInput{Have: true, Expires: now, Now: now, Current: rootzone.StateStaleIsolated, Live: []bool{tr, tr, f, tr}}, rootzone.StateStaleIsolated, false},
	}
	for _, c := range cases {
		s, p := rootzone.Decide(c.in)
		if s != c.state || p != c.probe {
			t.Errorf("%s: got %s %v, want %s %v", c.name, s, p, c.state, c.probe)
		}
	}
}

func dnskeyAnswer(t *testing.T, z *zonemake.Zone, keep func(dns.RR) bool) []byte {
	t.Helper()
	m := new(dns.Msg)
	m.SetQuestion(".", dns.TypeDNSKEY)
	m.Response = true
	for _, l := range z.Lines {
		r, err := dns.NewRR(l)
		if err != nil {
			t.Fatal(err)
		}
		switch x := r.(type) {
		case *dns.DNSKEY:
		case *dns.RRSIG:
			if x.TypeCovered != dns.TypeDNSKEY {
				continue
			}
		default:
			continue
		}
		if keep == nil || keep(r) {
			m.Answer = append(m.Answer, r)
		}
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCheckDNSKEYAnswer(t *testing.T) {
	z := build(t, zonemake.Spec{})
	a := anchors(t, z)
	if err := rootzone.CheckDNSKEYAnswer(dnskeyAnswer(t, z, nil), a, now); err != nil {
		t.Fatal(err)
	}
	// With the real date: an answer after expiration, or before inception, does not prove.
	wantCode(t, rootzone.CheckDNSKEYAnswer(dnskeyAnswer(t, z, nil), a, expir.Add(time.Hour)), rootzone.CodeDate)
	wantCode(t, rootzone.CheckDNSKEYAnswer(dnskeyAnswer(t, z, nil), a, incep.Add(-time.Hour)), rootzone.CodeDate)
	// Another anchor, no signature, a changed key.
	wantCode(t, rootzone.CheckDNSKEYAnswer(dnskeyAnswer(t, z, nil), anchors(t, build(t, zonemake.Spec{Seed: 40})), now), rootzone.CodeAnchor)
	wantCode(t, rootzone.CheckDNSKEYAnswer(dnskeyAnswer(t, z, func(r dns.RR) bool { _, sig := r.(*dns.RRSIG); return !sig }), a, now), rootzone.CodeAnchor)
	wantCode(t, rootzone.CheckDNSKEYAnswer(dnskeyAnswer(t, z, func(r dns.RR) bool { k, ok := r.(*dns.DNSKEY); return !ok || k.Flags == 257 }), a, now), rootzone.CodeAnchor)
	wantCode(t, rootzone.CheckDNSKEYAnswer([]byte{1, 2, 3}, a, now), rootzone.CodeLive)
	// A truncated answer is the agent's cue to retry over TCP, not a proof.
	var m dns.Msg
	if err := m.Unpack(dnskeyAnswer(t, z, nil)); err != nil {
		t.Fatal(err)
	}
	m.Truncated = true
	tb, _ := m.Pack()
	wantCode(t, rootzone.CheckDNSKEYAnswer(tb, a, now), rootzone.CodeLive)
}

// A forger who changes a record and recomputes the digest still cannot sign the new ZONEMD, and one who adds a
// key of his own to the DNSKEY set breaks the signature of the anchored key.
func TestForgeries(t *testing.T) {
	z := build(t, zonemake.Spec{})
	base := string(text(z))

	forged := strings.Replace(base, "198.51.100.1", "198.51.100.9", 1)
	_, d, err := rootzone.Digest([]byte(forged), ".")
	if err != nil {
		t.Fatal(err)
	}
	var old string
	for _, l := range z.Lines {
		if strings.Contains(l, "\tZONEMD\t") && !strings.Contains(l, "RRSIG") {
			old = l[strings.LastIndex(l, " ")+1:]
		}
	}
	if old == "" {
		t.Fatal("no ZONEMD line")
	}
	_, err = rootzone.Check([]byte(strings.Replace(forged, old, d, 1)), opts(t, z))
	wantCode(t, err, rootzone.CodeSignature)

	rogue := build(t, zonemake.Spec{Seed: 90})
	var extra string
	for _, l := range rogue.Lines {
		if strings.Contains(l, "\tDNSKEY\t256 ") {
			extra = l
		}
	}
	_, err = rootzone.Check([]byte(base+extra+"\n"), opts(t, z))
	wantCode(t, err, rootzone.CodeAnchor)
}
