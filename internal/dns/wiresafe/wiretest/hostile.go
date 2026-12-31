// Package wiretest builds the hostile messages of NODE-DNS-1 for the tests of
// the wire check and of the listeners that stand behind it. Each is a message a
// client can send that the DNS library reads at many times its size, and each
// is at most the size asked for.
package wiretest

import (
	"bytes"
	"encoding/binary"

	"github.com/miekg/dns"
)

// Kinds are the hostile messages by name.
var Kinds = map[string]func(size int) []byte{
	"HIP pointers":     HIP,
	"ordinary records": Records,
	"false QDCOUNT":    QDCount,
	"many options":     Options,
}

// namePointer points at the name of the first question, which starts after the
// 12-byte header.
var namePointer = []byte{0xC0, 0x0C}

// start is a query for the most expensive name there is: 255 octets of a byte
// the library writes as four characters.
func start(qd, ar int) []byte {
	b := binary.BigEndian.AppendUint16(nil, 0x4a4b) // ID
	for _, v := range []int{0x0100, qd, 0, 0, ar} { // RD
		b = binary.BigEndian.AppendUint16(b, uint16(v))
	}
	for _, n := range []int{63, 63, 63, 61} {
		b = append(append(b, byte(n)), bytes.Repeat([]byte{1}, n)...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, dns.TypeA)
	return binary.BigEndian.AppendUint16(b, dns.ClassINET)
}

// record appends an additional record.
func record(b, owner []byte, typ, class uint16, rdata []byte) []byte {
	b = append(b, owner...)
	b = binary.BigEndian.AppendUint16(b, typ)
	b = binary.BigEndian.AppendUint16(b, class)
	b = binary.BigEndian.AppendUint32(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(rdata)))
	return append(b, rdata...)
}

// room is how many units of n bytes fit in size after used bytes.
func room(size, used, n int) int { return max(0, (size-used)/n) }

// HIP is one HIP record whose rendezvous servers are all pointers to the
// question name: the library makes a new string of about 1 KB for each pointer.
func HIP(size int) []byte {
	b := start(1, 1)
	// HIT length 0, algorithm, public key length 0, then the servers.
	rdata := []byte{0, 2, 0, 0}
	rdata = append(rdata, bytes.Repeat(namePointer, room(size, len(b)+11+len(rdata), 2))...)
	return record(b, []byte{0}, dns.TypeHIP, dns.ClassINET, rdata)
}

// Records is as many empty A records as fit, each owned by a pointer to the
// question name.
func Records(size int) []byte {
	const each = 12
	b := start(1, 0)
	n := room(size, len(b), each)
	binary.BigEndian.PutUint16(b[10:], uint16(n))
	for range n {
		b = record(b, namePointer, dns.TypeA, dns.ClassINET, nil)
	}
	return b
}

// QDCount announces 65535 questions and holds as many as fit, each a pointer
// to the first.
func QDCount(size int) []byte {
	b := start(0xffff, 0)
	q := append(append([]byte(nil), namePointer...), 0, 1, 0, 1)
	return append(b, bytes.Repeat(q, room(size, len(b), len(q)))...)
}

// Options is an OPT record of as many empty options as fit.
func Options(size int) []byte {
	b := start(1, 1)
	opt := []byte{0xfd, 0xe9, 0, 0} // a code of the local range, no data
	rdata := bytes.Repeat(opt, room(size, len(b)+11, len(opt)))
	return record(b, []byte{0}, dns.TypeOPT, 1232, rdata)
}
