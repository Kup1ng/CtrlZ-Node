package rootzone

import (
	"bytes"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"sort"
	"strings"

	"github.com/miekg/dns"
)

// entry is one parsed record with the forms the checks need: the canonical wire form of RFC 4034 6.2
// (owner and the names inside the RDATA in lower case, no compression), and the sort keys of 6.1.
type entry struct {
	rr     dns.RR   // as parsed
	canon  dns.RR   // a copy with lower-case names, for the canonical text
	name   string   // the owner, lower case, absolute
	labels [][]byte // the owner's labels, lower case, leftmost first
	rrtype uint16
	class  uint16
	ttl    uint32
	rdata  []byte // canonical RDATA
	wire   []byte // owner, type, class, TTL, RDLENGTH, RDATA
}

// lowerName folds the ASCII letters of a name the way the wire does. It goes through the wire form so that an
// escaped letter (`\065`) is folded too, which a string lower-casing would miss: a name has one canonical
// form whatever way it was written.
func lowerName(s string) (string, error) {
	buf := make([]byte, 256)
	off, err := dns.PackDomainName(s, buf, 0, nil, false)
	if err != nil {
		return "", err
	}
	buf = buf[:off]
	for i := 0; i < len(buf); {
		l := int(buf[i])
		i++
		if l == 0 {
			break
		}
		for j := i; j < i+l && j < len(buf); j++ {
			if buf[j] >= 'A' && buf[j] <= 'Z' {
				buf[j] += 'a' - 'A'
			}
		}
		i += l
	}
	out, _, err := dns.UnpackDomainName(buf, 0)
	return out, err
}

// lowerRData folds the names inside the RDATA of the types RFC 4034 6.2 lists, on a copy. NSEC and RRSIG are
// left alone on purpose (RFC 6840 5.1), as is every type not listed: an unknown type is opaque bytes.
func lowerRData(rr dns.RR) error {
	var names []*string
	switch r := rr.(type) {
	case *dns.NS:
		names = []*string{&r.Ns}
	case *dns.CNAME:
		names = []*string{&r.Target}
	case *dns.DNAME:
		names = []*string{&r.Target}
	case *dns.PTR:
		names = []*string{&r.Ptr}
	case *dns.SOA:
		names = []*string{&r.Ns, &r.Mbox}
	case *dns.MX:
		names = []*string{&r.Mx}
	case *dns.SRV:
		names = []*string{&r.Target}
	case *dns.NAPTR:
		names = []*string{&r.Replacement}
	case *dns.AFSDB:
		names = []*string{&r.Hostname}
	case *dns.RP:
		names = []*string{&r.Mbox, &r.Txt}
	case *dns.MINFO:
		names = []*string{&r.Rmail, &r.Email}
	case *dns.MB:
		names = []*string{&r.Mb}
	case *dns.MG:
		names = []*string{&r.Mg}
	case *dns.MR:
		names = []*string{&r.Mr}
	case *dns.RT:
		names = []*string{&r.Host}
	case *dns.PX:
		names = []*string{&r.Map822, &r.Mapx400}
	case *dns.KX:
		names = []*string{&r.Exchanger}
	}
	for _, p := range names {
		n, err := lowerName(*p)
		if err != nil {
			return err
		}
		*p = n
	}
	return nil
}

// newEntry builds the canonical form of rr with the given TTL (the zone's own for the digest, the RRSIG's
// original TTL for a signature check).
func newEntry(rr dns.RR) (*entry, error) {
	c := dns.Copy(rr)
	h := c.Header()
	n, err := lowerName(h.Name)
	if err != nil {
		return nil, err
	}
	h.Name = n
	if err := lowerRData(c); err != nil {
		return nil, err
	}
	buf := make([]byte, dns.Len(c)+64)
	off, err := dns.PackRR(c, buf, 0, nil, false)
	if err != nil {
		return nil, err
	}
	wire := buf[:off]
	// The owner is the first name of the wire form, uncompressed.
	var labels [][]byte
	i := 0
	for {
		if i >= len(wire) {
			return nil, fail(CodeParse, "a record packs to no owner")
		}
		l := int(wire[i])
		i++
		if l == 0 {
			break
		}
		labels = append(labels, wire[i:i+l])
		i += l
	}
	if i+10 > len(wire) {
		return nil, fail(CodeParse, "a record packs short")
	}
	e := &entry{
		rr: rr, canon: c, name: n, labels: labels,
		rrtype: binary.BigEndian.Uint16(wire[i:]),
		class:  binary.BigEndian.Uint16(wire[i+2:]),
		ttl:    binary.BigEndian.Uint32(wire[i+4:]),
		rdata:  wire[i+10:],
		wire:   wire,
	}
	return e, nil
}

// compareOwner is the canonical name order of RFC 4034 6.1: labels from the right, each as lower-case
// octets, a name that is a prefix (from the right) of another sorts first.
func compareOwner(a, b *entry) int {
	for i := 1; ; i++ {
		if i > len(a.labels) || i > len(b.labels) {
			return len(a.labels) - len(b.labels)
		}
		if c := bytes.Compare(a.labels[len(a.labels)-i], b.labels[len(b.labels)-i]); c != 0 {
			return c
		}
	}
}

// compare orders records by owner, class, type, then RDATA (RFC 8976 3.3.1.1), and by TTL last so that the
// order is total.
func compare(a, b *entry) int {
	if c := compareOwner(a, b); c != 0 {
		return c
	}
	if a.class != b.class {
		return int(a.class) - int(b.class)
	}
	if a.rrtype != b.rrtype {
		return int(a.rrtype) - int(b.rrtype)
	}
	if c := bytes.Compare(a.rdata, b.rdata); c != 0 {
		return c
	}
	switch {
	case a.ttl < b.ttl:
		return -1
	case a.ttl > b.ttl:
		return 1
	}
	return 0
}

func sortEntries(es []*entry) {
	sort.SliceStable(es, func(i, j int) bool { return compare(es[i], es[j]) < 0 })
}

// sameRR says whether two records are one record repeated (a zone file may list it twice): same owner,
// class, type and RDATA. The TTL is not part of it.
func sameRR(a, b *entry) bool {
	return compareOwner(a, b) == 0 && a.class == b.class && a.rrtype == b.rrtype && bytes.Equal(a.rdata, b.rdata)
}

// Digest scheme and hash numbers of RFC 8976: the only pair this package computes.
const (
	zonemdSimple = 1
	zonemdSHA384 = 1
)

// zonemdDigest is the simple-scheme SHA-384 of RFC 8976 3.3.1 over the sorted records of a zone. It leaves
// out the ZONEMD RRset at the apex and the RRSIGs over it, and counts a repeated record once.
func zonemdDigest(sorted []*entry, apex string) string {
	h := sha512.New384()
	var prev *entry
	for _, e := range sorted {
		if e.name == apex {
			if e.rrtype == dns.TypeZONEMD {
				continue
			}
			if sig, ok := e.rr.(*dns.RRSIG); ok && sig.TypeCovered == dns.TypeZONEMD {
				continue
			}
		}
		if prev != nil && sameRR(prev, e) {
			continue
		}
		h.Write(e.wire)
		prev = e
	}
	return hex.EncodeToString(h.Sum(nil))
}

// canonicalText writes the sorted records as zone-file lines. It is the text Result.Canonical holds.
func canonicalText(sorted []*entry) ([]byte, error) {
	var b bytes.Buffer
	var prev *entry
	for _, e := range sorted {
		if prev != nil && sameRR(prev, e) {
			continue
		}
		line := e.canon.String()
		// A presentation line holds no raw newline: the zone parser escapes one. If this ever fails, the
		// line would be two records to Unbound, so refuse the zone rather than rewrite it.
		if strings.ContainsAny(line, "\r\n") {
			return nil, fail(CodeParse, "a record of %s does not print on one line", e.name)
		}
		b.WriteString(line)
		b.WriteByte('\n')
		prev = e
	}
	return b.Bytes(), nil
}
