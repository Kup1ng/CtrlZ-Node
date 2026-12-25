package vectors

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/internal/zonemake"
	"github.com/Kup1ng/CtrlZ-Shared/rootzone"
)

// generateZonemd writes zonemd.json (p6-ops 11.3). It runs as the subtest "zonemd" of TestGenerate, so the one
// switch that is off in a CI run, and the one skip the shard runner expects ("TestGenerate"), covers it: a test of
// its own would be a skip the runner does not know, and the shard would fail on it (SH14 red-1).
//
//	CTRLZ_WRITE_VECTORS=1 go test ./vectors -run 'TestGenerate$/zonemd'
//
// The zones come from internal/zonemake, which signs with miekg/dns and fixed Ed25519 seeds, and each case
// below is a named change to one of them; the expectations are filled in from rootzone only where the case
// is a success (what a success returns is what the vector pins for every other implementation), and a
// refusal names its code by hand, so the generator cannot write a refusal for the wrong reason.
func generateZonemd(t *testing.T) {
	var (
		incep = time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)
		expir = time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
		now   = time.Date(2026, 11, 24, 12, 0, 0, 0, time.UTC)
	)
	spec := func(s zonemake.Spec) *zonemake.Zone {
		if s.Serial == 0 {
			s.Serial = 2026112400
		}
		s.Inception, s.Expiration = uint32(incep.Unix()), uint32(expir.Unix())
		if s.Seed == 0 {
			s.Seed = 7
		}
		z, err := zonemake.Build(s)
		if err != nil {
			t.Fatal(err)
		}
		return z
	}
	base := spec(zonemake.Spec{})
	other := spec(zonemake.Spec{Seed: 40})
	rogue := spec(zonemake.Spec{Seed: 90})
	lines := func(z *zonemake.Zone) []string { return append([]string(nil), z.Lines...) }
	replace := func(ls []string, old, new string) []string {
		out := append([]string(nil), ls...)
		hit := false
		for i, l := range out {
			if strings.Contains(l, old) {
				out[i], hit = strings.Replace(l, old, new, 1), true
				break
			}
		}
		if !hit {
			t.Fatalf("no line holds %q", old)
		}
		return out
	}
	find := func(ls []string, sub string) string {
		for _, l := range ls {
			if strings.Contains(l, sub) {
				return l
			}
		}
		t.Fatalf("no line holds %q", sub)
		return ""
	}

	var cases []ZonemdCase
	add := func(c ZonemdCase) { cases = append(cases, c) }
	std := func(id, why string, z []string) ZonemdCase {
		return ZonemdCase{ID: id, Why: why, Op: "check", Zone: z, Anchors: []string{base.Anchor}, Now: now.Unix(), Dates: true}
	}
	refuse := func(c ZonemdCase, code string) ZonemdCase { c.Expect = ZonemdExpect{Code: code}; return c }
	accept := func(c ZonemdCase) ZonemdCase {
		anchors, err := rootzone.ParseAnchors([]byte(strings.Join(c.Anchors, "\n") + "\n"))
		if err != nil {
			t.Fatal(err)
		}
		res, err := rootzone.Check([]byte(strings.Join(c.Zone, "\n")+"\n"), rootzone.Options{
			Anchors: anchors, Now: time.Unix(c.Now, 0).UTC(), Dates: c.Dates, HaveSerial: c.HaveSerial, Serial: c.Serial, EqualOK: c.EqualOK})
		if err != nil {
			t.Fatalf("%s: %v", c.ID, err)
		}
		c.Expect = ZonemdExpect{OK: true, Serial: res.Serial, Expires: res.Expires.Unix(), Records: res.Records, Digest: res.Digest}
		return c
	}
	n := 0
	id := func() string { n++; return fmt.Sprintf("zm-%03d", n) }

	good := accept(std(id(), "A small signed zone with its ZONEMD: it proves, and Expires is the earliest RRSIG expiration", lines(base)))
	add(good)
	old := std(id(), "The same zone long after its signatures expired, with the date rule off (an old file in a cut)", lines(base))
	old.Dates, old.Now = false, expir.Add(400*24*time.Hour).Unix()
	add(accept(old))
	exp := std(id(), "The same zone with the date rule on, after expiration", lines(base))
	exp.Now = expir.Add(24 * time.Hour).Unix()
	add(refuse(exp, "date"))
	soon := std(id(), "The date rule: an RRSIG that expires in 47 hours is refused", lines(base))
	soon.Now = expir.Add(-47 * time.Hour).Unix()
	add(refuse(soon, "date"))
	later := std(id(), "49 hours before expiration passes the two-day rule", lines(base))
	later.Now = expir.Add(-49 * time.Hour).Unix()
	add(accept(later))
	early := std(id(), "Before inception the signatures are not valid yet", lines(base))
	early.Now = incep.Add(-time.Hour).Unix()
	add(refuse(early, "date"))

	add(refuse(std(id(), "One glue record changed: the digest no longer matches", replace(lines(base), "198.51.100.1", "198.51.100.9")), "zonemd"))
	add(refuse(std(id(), "The NS of a delegation changed, every RRSIG untouched: nothing signs NS, the digest does", replace(lines(base), "ns1.nic.ir.", "ns9.nic.ir.")), "zonemd"))
	add(refuse(std(id(), "A record added", append(lines(base), "extra.test.\t60\tIN\tA\t192.0.2.5")), "zonemd"))
	add(refuse(std(id(), "A record removed (the glue of the delegation)", func() []string {
		var out []string
		for _, l := range base.Lines {
			if !strings.HasPrefix(l, "ns1.nic.ir.") {
				out = append(out, l)
			}
		}
		return out
	}()), "zonemd"))
	add(refuse(std(id(), "No ZONEMD record at all", lines(spec(zonemake.Spec{NoZonemd: true}))), "zonemd"))
	add(refuse(std(id(), "A ZONEMD whose digest is wrong, correctly signed", lines(spec(zonemake.Spec{ZonemdDigest: strings.Repeat("11", 48)}))), "zonemd"))

	// A second RRSIG over ZONEMD with the real key tag and a false signature: the digest leaves it out.
	zr, err := dns.NewRR(find(base.Lines, "\tRRSIG\tZONEMD "))
	if err != nil {
		t.Fatal(err)
	}
	zr.(*dns.RRSIG).Signature = "AAAA" + zr.(*dns.RRSIG).Signature[4:]
	add(refuse(std(id(), "A second, false RRSIG over ZONEMD beside the real one is refused, not ignored", append(lines(base), zr.String())), "signature"))

	forged := replace(lines(base), "198.51.100.1", "198.51.100.9")
	_, fd, err := rootzone.Digest([]byte(strings.Join(forged, "\n")+"\n"), ".")
	if err != nil {
		t.Fatal(err)
	}
	zmLine := find(forged, "\tZONEMD\t2026112400")
	forged = replace(forged, zmLine[strings.LastIndex(zmLine, " ")+1:], fd)
	add(refuse(std(id(), "A changed record with a recomputed digest: the old RRSIG over ZONEMD does not fit it", forged), "signature"))
	add(refuse(std(id(), "The SOA changed under its RRSIG", replace(lines(base), " 1800 ", " 1801 ")), "signature"))
	add(refuse(func() ZonemdCase {
		c := std(id(), "An anchor of another key", lines(base))
		c.Anchors = []string{other.Anchor}
		return c
	}(), "anchor"))
	add(refuse(std(id(), "A key of the attacker added to the DNSKEY set: the KSK's RRSIG no longer covers the set", append(lines(base), find(rogue.Lines, "\tDNSKEY\t256 "))), "anchor"))

	ser := func(why string, have bool, serial uint32, eq bool) ZonemdCase {
		c := std(id(), why, lines(base))
		c.HaveSerial, c.Serial, c.EqualOK = have, serial, eq
		return c
	}
	add(refuse(ser("An installed serial above the new one", true, 2026112401, false), "serial"))
	add(refuse(ser("The same serial, which the panel does not take", true, 2026112400, false), "serial"))
	add(accept(ser("The same serial, which a node takes again", true, 2026112400, true)))
	add(accept(ser("A higher serial", true, 2026112399, false)))
	add(refuse(ser("A serial 2^31 away is undefined in RFC 1982 and counts as not above", true, 2026112400+1<<31, false), "serial"))
	wrap := std(id(), "Serial 5 is above 4294967290 by RFC 1982 arithmetic", lines(spec(zonemake.Spec{Serial: 5})))
	wrap.HaveSerial, wrap.Serial = true, 4294967290
	add(accept(wrap))

	add(refuse(std(id(), "An $INCLUDE line", append([]string{"$INCLUDE /etc/passwd"}, lines(base)...)), "directive"))
	add(refuse(std(id(), "A $GENERATE line", append([]string{"$GENERATE 1-3 a$ A 192.0.2.$"}, lines(base)...)), "directive"))
	add(refuse(std(id(), "An indented $include line", append([]string{"  \t$include x"}, lines(base)...)), "directive"))
	add(accept(std(id(), "$ORIGIN and $TTL are the two directives allowed", append([]string{"$ORIGIN .", "$TTL 86400"}, lines(base)...))))
	add(accept(std(id(), "Names in upper case give the same digest: the canonical form folds them", replace(lines(base), "ns1.nic.ir.", "NS1.Nic.IR."))))
	add(accept(std(id(), "A record listed twice counts once", append(lines(base), base.Lines[4]))))
	add(refuse(std(id(), "A record of class CH", append(lines(base), ".\t3600\tCH\tTXT\t\"x\"")), "parse"))
	add(refuse(std(id(), "Not a zone", []string{"this is not a zone"}), "parse"))
	key := std(id(), "A DNSKEY anchor (the form of root.key) proves the zone as well as a DS", lines(base))
	key.Anchors = []string{base.KSKAnchor}
	add(accept(key))

	// RFC 8976 appendix A.1 pins the canonical form against the RFC, not against our signer.
	add(ZonemdCase{ID: id(), Why: "RFC 8976 A.1: the digest of the simple example zone", Op: "digest", Origin: "example.", Zone: []string{
		"example. 86400 IN SOA ns1 admin 2018031900 1800 900 604800 86400",
		"example. 86400 IN NS ns1",
		"example. 86400 IN NS ns2",
		"example. 86400 IN ZONEMD 2018031900 1 1 c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c",
		"ns1.example. 3600 IN A 203.0.113.63",
		"ns2.example. 3600 IN AAAA 2001:db8::63",
	}, Expect: ZonemdExpect{OK: true, Serial: 2018031900, Digest: "c68090d90a7aed716bc459f9340e3d7c1370d4d24b7e2fc3a1ddc0b9a87153b9a9713b3c9ae5cc27777f98b8e730044c"}})

	var b strings.Builder
	fmt.Fprintf(&b, "{\n  \"format\": 1,\n  \"group\": \"zonemd\",\n  \"fixture\": \"\",\n  \"cases\": [\n")
	for i, c := range cases {
		line, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		b.WriteString("    " + string(line))
		if i < len(cases)-1 {
			b.WriteByte(',')
		}
		b.WriteByte('\n')
	}
	b.WriteString("  ]\n}\n")
	if err := os.WriteFile("zonemd.json", []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %d cases", len(cases))
}
