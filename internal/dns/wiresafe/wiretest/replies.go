package wiretest

// The hostile replies of NODE-DNS-1, as an upstream sends them: each answers the
// query it is given, a message with one question whose name is uncompressed, and
// is at most the size asked for. Their records point at the question name, which
// stays where it is when a resolver relays them.

import (
	"bytes"
	"encoding/binary"
	"strings"

	"github.com/miekg/dns"
)

// LongName is the most expensive name there is to ask for, in presentation form:
// 255 octets of a byte the library writes as four characters.
func LongName() string {
	var s strings.Builder
	for _, n := range []int{63, 63, 63, 61} {
		s.WriteString(strings.Repeat("\\001", n))
		s.WriteByte('.')
	}
	return s.String()
}

// reply is the header and the question of a reply to query, announcing qd
// questions and an answers. It holds the one question the query had.
func reply(query []byte, qd, an int) []byte {
	b := append([]byte(nil), query[:2]...) // ID
	// QR, AA, RD and RA.
	for _, v := range []int{0x8580, qd, an, 0, 0} {
		b = binary.BigEndian.AppendUint16(b, uint16(v))
	}
	end := 12
	for query[end] != 0 {
		end += int(query[end]) + 1
	}
	return append(b, query[12:end+5]...) // the root octet, the type and the class
}

// HIPReply is one HIP record whose rendezvous servers are all pointers to the
// question name.
func HIPReply(query []byte, size int) []byte {
	b := reply(query, 1, 1)
	// HIT length 0, algorithm, public key length 0, then the servers.
	rdata := []byte{0, 2, 0, 0}
	owner := namePointer
	rdata = append(rdata, bytes.Repeat(namePointer, room(size, len(b)+len(owner)+10+len(rdata), 2))...)
	return record(b, owner, dns.TypeHIP, dns.ClassINET, rdata)
}

// rrset is as many records of one type as fit, each owned by the question name
// and holding the RDATA rdata gives for its index.
func rrset(query []byte, size int, typ uint16, rdata func(i int) []byte) []byte {
	b := reply(query, 1, 0)
	n := room(size, len(b), len(namePointer)+10+len(rdata(0)))
	binary.BigEndian.PutUint16(b[6:], uint16(n))
	for i := range n {
		b = record(b, namePointer, typ, dns.ClassINET, rdata(i))
	}
	return b
}

// PTRReply is PTR records whose target is a pointer too: two long names each.
func PTRReply(query []byte, size int) []byte {
	return rrset(query, size, dns.TypePTR, func(int) []byte { return namePointer })
}

// RPReply is RP records of two pointers: three long names each.
func RPReply(query []byte, size int) []byte {
	two := append(append([]byte(nil), namePointer...), namePointer...)
	return rrset(query, size, dns.TypeRP, func(int) []byte { return two })
}

// AReply is addresses of the question name, all different and all public, so a
// resolver relays every one of them.
func AReply(query []byte, size int) []byte {
	return rrset(query, size, dns.TypeA, func(i int) []byte { return []byte{11, 1, byte(i >> 8), byte(i)} })
}

// QDCountReply is as many questions as fit, each after the first a pointer to
// the first. The count is the true one: a count that lies makes the library fail
// at the end, after the whole cost, and dnsproxy then asks and pays again.
func QDCountReply(query []byte, size int) []byte {
	b := reply(query, 1, 0)
	q := append(append([]byte(nil), namePointer...), 0, 1, 0, 1)
	n := room(size, len(b), len(q))
	binary.BigEndian.PutUint16(b[4:], uint16(1+n))
	return append(b, bytes.Repeat(q, n)...)
}
