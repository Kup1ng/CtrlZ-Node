package rootzone

import (
	"strings"
	"time"

	"github.com/miekg/dns"
)

// apex holds the records of the zone's apex that Check reads.
type apex struct {
	soa, dnskey, zonemd []*entry
	sigs                map[uint16][]*entry // RRSIGs at the apex, by the type they cover
}

func apexOf(es []*entry, name string) *apex {
	a := &apex{sigs: map[uint16][]*entry{}}
	for _, e := range es {
		if e.name != name {
			continue
		}
		switch r := e.rr.(type) {
		case *dns.SOA:
			a.soa = append(a.soa, e)
		case *dns.DNSKEY:
			a.dnskey = append(a.dnskey, e)
		case *dns.ZONEMD:
			a.zonemd = append(a.zonemd, e)
		case *dns.RRSIG:
			a.sigs[r.TypeCovered] = append(a.sigs[r.TypeCovered], e)
		}
	}
	// A byte-identical copy of an RRSIG costs one full signature check and proves nothing more, so the repeats
	// go here, once, for every reader: the cap in Check and the loops of trustedKeys and requireSigned all count
	// and run over distinct signatures. Without this a zone padded with thousands of copies of one RRSIG passed
	// the cap and still burned the CPU the cap is there to protect (SH14-r2-2). The entries are sorted, so
	// repeats are adjacent.
	for t, s := range a.sigs {
		a.sigs[t] = distinct(s)
	}
	return a
}

// distinct drops repeats of one record from a sorted RRset.
func distinct(es []*entry) []*entry {
	var out []*entry
	for _, e := range es {
		if len(out) == 0 || !sameRR(out[len(out)-1], e) {
			out = append(out, e)
		}
	}
	return out
}

func sigOf(e *entry) *dns.RRSIG { return e.rr.(*dns.RRSIG) }

// trustedKeys proves a DNSKEY RRset of the root to the anchors: one RRSIG over it must verify with a key that an
// anchor vouches for. It returns the zone keys of the set, which then stand for the signatures over the
// rest of the zone. An RRSIG made by a key that is no anchor (a new KSK in a rollover) is not needed and not
// held against the set.
func trustedKeys(set []*entry, sigs []*entry, anchors []Anchor, now time.Time, dates bool) ([]*dns.DNSKEY, error) {
	set = distinct(set)
	var keys, anchored []*dns.DNSKEY
	for _, e := range set {
		k := e.rr.(*dns.DNSKEY)
		keys = append(keys, k)
		for _, a := range anchors {
			if a.vouches(k) {
				anchored = append(anchored, k)
				break
			}
		}
	}
	if len(anchored) == 0 {
		return nil, fail(CodeAnchor, "no key of the DNSKEY set is vouched for by a trust anchor")
	}
	late := false
	for _, se := range sigs {
		sig := sigOf(se)
		for _, k := range anchored {
			if verifySig(sig, k, set) != nil {
				continue
			}
			if dates && !inWindow(sig, now) {
				late = true
				continue
			}
			return keys, nil
		}
	}
	if late {
		return nil, fail(CodeDate, "the signature over the DNSKEY set is not valid at the time given")
	}
	return nil, fail(CodeAnchor, "no signature over the DNSKEY set verifies with an anchored key")
}

// requireSigned demands that the RRset has at least one RRSIG and that every RRSIG over it verifies with a key of
// the proven set. "Every" is deliberate: the digest leaves the RRSIGs over ZONEMD out, so an extra false one
// there is the one place a forger could add a record the digest does not see; it is refused, not ignored.
// SOA gets the same rule so that both signed anchors of the proof are held to one standard.
func requireSigned(what string, set []*entry, sigs []*entry, keys []*dns.DNSKEY, now time.Time, dates bool) error {
	set = distinct(set)
	if len(sigs) == 0 {
		return fail(CodeSignature, "the %s RRset has no RRSIG", what)
	}
	for _, se := range sigs {
		sig := sigOf(se)
		ok := false
		for _, k := range keys {
			if verifySig(sig, k, set) == nil {
				ok = true
				break
			}
		}
		if !ok {
			return fail(CodeSignature, "an RRSIG over %s does not verify with the keys of the zone", what)
		}
		if dates && !inWindow(sig, now) {
			return fail(CodeDate, "an RRSIG over %s is not valid at the time given", what)
		}
	}
	return nil
}

// serialAbove is a > b in the serial arithmetic of RFC 1982. A distance of exactly 2^31 is undefined there
// and counts as not above.
func serialAbove(a, b uint32) bool { return a != b && int32(a-b) > 0 }

// Check proves the zone text and returns what a user may take from it. See the package comment for the proof;
// the steps run in the order that gives the most specific refusal.
func Check(zone []byte, o Options) (*Result, error) {
	if o.Now.IsZero() || len(o.Anchors) == 0 {
		return nil, fail(CodeInput, "Check needs a clock and at least one trust anchor")
	}
	es, err := parseZone(zone, ".")
	if err != nil {
		return nil, err
	}
	sortEntries(es)
	ax := apexOf(es, ".")

	soas := distinct(ax.soa)
	if len(soas) != 1 {
		return nil, fail(CodeApex, "the zone has %d SOA records at the apex, want 1", len(soas))
	}
	soa := soas[0].rr.(*dns.SOA)
	if len(distinct(ax.dnskey)) == 0 {
		return nil, fail(CodeApex, "the zone has no DNSKEY at the apex")
	}

	// The record that carries the digest: scheme 1, SHA-384, for this very SOA serial. Records of another
	// scheme or hash are signed like the rest and need no reading; they do not stand in for this one.
	var want *dns.ZONEMD
	for _, e := range distinct(ax.zonemd) {
		z := e.rr.(*dns.ZONEMD)
		if z.Serial != soa.Serial || z.Scheme != zonemdSimple || z.Hash != zonemdSHA384 {
			continue
		}
		if want != nil {
			return nil, fail(CodeZonemd, "the zone has two ZONEMD records for serial %d", soa.Serial)
		}
		want = z
	}
	if want == nil {
		return nil, fail(CodeZonemd, "the zone has no ZONEMD record of scheme 1 and SHA-384 for serial %d", soa.Serial)
	}

	for _, t := range []uint16{dns.TypeDNSKEY, dns.TypeSOA, dns.TypeZONEMD} {
		if n := len(distinct(ax.sigs[t])); n > MaxRRSIGsPerRRset {
			return nil, fail(CodeSignature, "the zone has %d distinct RRSIGs over one apex RRset of type %s, at most %d are read", n, dns.TypeToString[t], MaxRRSIGsPerRRset)
		}
	}
	keys, err := trustedKeys(ax.dnskey, ax.sigs[dns.TypeDNSKEY], o.Anchors, o.Now, o.Dates)
	if err != nil {
		return nil, err
	}
	if err := requireSigned("SOA", ax.soa, ax.sigs[dns.TypeSOA], keys, o.Now, o.Dates); err != nil {
		return nil, err
	}
	if err := requireSigned("ZONEMD", ax.zonemd, ax.sigs[dns.TypeZONEMD], keys, o.Now, o.Dates); err != nil {
		return nil, err
	}

	got := zonemdDigest(es, ".")
	if got != strings.ToLower(want.Digest) {
		return nil, fail(CodeZonemd, "the ZONEMD digest does not match the zone")
	}

	// Every RRSIG of the zone is bound by the digest or by a signature just verified, so the earliest
	// expiration among them is a fact about the zone, not about the sender.
	var earliest time.Time
	for _, e := range es {
		if sig, ok := e.rr.(*dns.RRSIG); ok {
			if t := expiry(sig, o.Now); earliest.IsZero() || t.Before(earliest) {
				earliest = t
			}
		}
	}
	if o.Dates && !earliest.IsZero() {
		if d := earliest.Sub(o.Now); d < MinValidity {
			return nil, fail(CodeDate, "an RRSIG of the zone expires in %s, under the %s rule", d.Round(time.Minute), MinValidity)
		}
	}

	if o.HaveSerial {
		switch {
		case soa.Serial == o.Serial && o.EqualOK:
		case serialAbove(soa.Serial, o.Serial):
		default:
			return nil, fail(CodeSerial, "serial %d is not above the installed %d", soa.Serial, o.Serial)
		}
	}

	text, err := canonicalText(es)
	if err != nil {
		return nil, err
	}
	return &Result{Serial: soa.Serial, Expires: earliest, Records: len(es), Digest: got, Canonical: text}, nil
}

// Digest computes the ZONEMD digest (scheme 1, SHA-384) of a zone of the given origin, and its SOA serial,
// without proving anything. It exists for the tools that make a zone to test with and for the ZONEMD
// test vectors of RFC 8976; no decision may rest on it.
func Digest(zone []byte, origin string) (serial uint32, digest string, err error) {
	origin, err = lowerName(origin)
	if err != nil {
		return 0, "", fail(CodeInput, "bad origin")
	}
	es, err := parseZone(zone, origin)
	if err != nil {
		return 0, "", err
	}
	sortEntries(es)
	soas := distinct(apexOf(es, origin).soa)
	if len(soas) != 1 {
		return 0, "", fail(CodeApex, "the zone has %d SOA records at the apex, want 1", len(soas))
	}
	return soas[0].rr.(*dns.SOA).Serial, zonemdDigest(es, origin), nil
}

// CheckDNSKEYAnswer is the proof half of the node's live-root test (8.3): wire is the answer to `. DNSKEY`
// with DO, and it passes when an RRSIG over the DNSKEY set verifies to a trust anchor with the real date
// (now). The agent sends the query and reads the answer; this decides whether the answer proves itself, so it
// reads no clock and does no I/O. A truncated answer is refused: the agent retries over TCP.
func CheckDNSKEYAnswer(wire []byte, anchors []Anchor, now time.Time) error {
	if now.IsZero() || len(anchors) == 0 {
		return fail(CodeInput, "CheckDNSKEYAnswer needs a clock and at least one trust anchor")
	}
	var m dns.Msg
	if err := m.Unpack(wire); err != nil {
		return fail(CodeLive, "the answer does not unpack")
	}
	if !m.Response || m.Truncated || m.Rcode != dns.RcodeSuccess || len(m.Question) != 1 ||
		m.Question[0].Qtype != dns.TypeDNSKEY || m.Question[0].Name != "." {
		return fail(CodeLive, "the message is no complete answer to . DNSKEY")
	}
	var keys, sigs []*entry
	for _, rr := range m.Answer {
		var dst *[]*entry
		switch r := rr.(type) {
		case *dns.DNSKEY:
			dst = &keys
		case *dns.RRSIG:
			if r.TypeCovered != dns.TypeDNSKEY {
				continue
			}
			dst = &sigs
		default:
			continue
		}
		if rr.Header().Class != dns.ClassINET || rr.Header().Name != "." {
			continue
		}
		e, err := newEntry(rr)
		if err != nil {
			return fail(CodeLive, "a record of the answer cannot be put in canonical form")
		}
		*dst = append(*dst, e)
	}
	sortEntries(keys)
	if len(keys) == 0 {
		return fail(CodeLive, "the answer holds no DNSKEY")
	}
	_, err := trustedKeys(keys, sigs, anchors, now, true)
	return err
}
