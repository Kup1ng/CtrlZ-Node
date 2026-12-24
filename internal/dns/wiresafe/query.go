// Package wiresafe reads a DNS message of the network before the DNS library
// does (NODE-DNS-1).
//
// The library turns every name of a message into text as it parses it, and a
// compression pointer costs its sender two bytes, so one message of 64 KiB made
// it allocate tens of megabytes. Query, for a client's message, walks the raw
// bytes by their length fields, follows no pointer, and hands the library only
// what the node reads: at most about 350 bytes of a query, so a message of about
// 2 KB comes out whatever went in, before any limit or identity has run. Reply,
// for an upstream's message, keeps the whole of it and refuses one whose names
// would cost too much.
//
// Query is no limit of step 1: it counts nothing, knows no source, and a
// well-formed query for a name of L13 always passes it, so the name-form
// exemption still runs before every limit.
package wiresafe

import (
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
)

// ErrUnreadable is a message that cannot be walked: shorter than a header, a
// question, record or option that runs past the end, a reserved label type or a
// name over 255 octets. It carries none of the message's bytes.
var ErrUnreadable = errors.New("wiresafe: unreadable message")

const (
	headerLen = 12
	// maxAdditional is OPT, SIG(0), TSIG and one to spare.
	maxAdditional = 4
	// maxName is the RFC 1035 length of an uncompressed name, root octet included.
	maxName = 255
	// maxCookie is the longest COOKIE option of RFC 7873: 8 octets of client
	// cookie and 32 of server cookie.
	maxCookie = 40
	// maxSubnet is the longest ECS option: family, two prefix lengths and an
	// IPv6 address.
	maxSubnet = 20
)

// Query parses a client's message into m. It stands where m.Unpack stood: what m
// holds is what the library makes of the same bytes, cut to the header, the
// question and one OPT with its first COOKIE and first ECS option, the only two
// options the node reads. Padding and other options, TSIG, SIG(0) and any other
// additional record are skipped by their lengths, so a client that sends them is
// answered as before.
//
// A message that is well formed but is not a query of ours (too long, a wrong
// number of records, a compressed question, a second OPT) comes back as its
// header alone and no error: after identity the caller's handler answers it
// FORMERR for opcode QUERY, as it answers any query that has no question, and
// NOTIMP for any other opcode, which it looks at first.
//
// Query may rewrite b in place, so the bytes after a nil error belong to it. It
// leaves b untouched when it returns ErrUnreadable.
func Query(m *dns.Msg, b []byte) error {
	cut, err := cutQuery(b)
	if err != nil {
		return err
	}
	if err := m.Unpack(cut); err != nil {
		// An ECS option the library refuses: unreadable, as before.
		return fmt.Errorf("wiresafe: %w", err)
	}
	return nil
}

// span is a run of bytes of the message; the zero value is empty.
type span struct{ from, to int }

// edns is what is kept of an OPT record: the offset of its type field (0 when
// there is none, since no record starts inside the header) and the options.
type edns struct {
	fixed          int
	cookie, subnet span
}

// cutQuery returns the part of b that the library may parse, moving the OPT down
// to the end of the question. Everything is walked before a byte is written, and
// every write lands at or before the byte it copies.
func cutQuery(b []byte) ([]byte, error) {
	if len(b) < headerLen {
		return nil, ErrUnreadable
	}
	header := b[:headerLen]
	flags := binary.BigEndian.Uint16(b[2:])
	// A response is not answered on any transport and an over-long message is not
	// a query of ours; neither needs a byte beyond its header. A header with
	// nothing after it is what the library itself reads as a header alone.
	if flags&0x8000 != 0 || len(b) > limits.MaxQuery || len(b) == headerLen {
		return header, nil
	}
	query := int(flags>>11)&0xF == dns.OpcodeQuery
	qd := binary.BigEndian.Uint16(b[4:])
	ar := binary.BigEndian.Uint16(b[10:])
	// A node serves no update and no transfer, so a QUERY with answer or
	// authority records (an IXFR among them) is refused whole. Another opcode is
	// answered NOTIMP from its header and question; its sections are not walked.
	if qd != 1 || (query && (binary.BigEndian.Uint32(b[6:]) != 0 || ar > maxAdditional)) {
		return header, nil
	}

	qend, pointer, err := skipName(b, headerLen)
	switch {
	case err != nil:
		return nil, err
	case pointer:
		return header, nil
	case qend+4 > len(b):
		return nil, ErrUnreadable
	}
	qend += 4 // type and class

	var o edns
	if query {
		ours := false
		if o, ours, err = additionals(b, qend, int(ar)); err != nil {
			return nil, err
		} else if !ours {
			return header, nil
		}
	}

	end, records := qend, uint16(0)
	if o.fixed != 0 {
		end, records = putOPT(b, qend, o), 1
	}
	clear(b[6:10]) // no answer and no authority record is ever passed on
	binary.BigEndian.PutUint16(b[10:], records)
	return b[:end], nil
}

// skipName walks the name at off by its length octets and returns the offset
// after it. A compression pointer ends the name: it is reported, never followed.
func skipName(b []byte, off int) (next int, pointer bool, err error) {
	wire := 1 // the root octet
	for off < len(b) {
		c := int(b[off])
		switch c & 0xC0 {
		case 0x00:
			off++
			if c == 0 {
				return off, false, nil
			}
			if wire += c + 1; wire > maxName || off+c > len(b) {
				return 0, false, ErrUnreadable
			}
			off += c
		case 0xC0:
			if off+2 > len(b) {
				return 0, false, ErrUnreadable
			}
			return off + 2, true, nil
		default: // 0x40 and 0x80 are reserved
			return 0, false, ErrUnreadable
		}
	}
	return 0, false, ErrUnreadable
}

// additionals walks the records after the question by their RDLENGTH and keeps
// where the OPT is. ours is false for a second OPT, and for an OPT whose owner
// is not the root octet (RFC 6891 6.1.2). A section that ends at a record
// boundary ends there, as the library has it.
func additionals(b []byte, off, count int) (o edns, ours bool, err error) {
	for i := 0; i < count && off < len(b); i++ {
		fixed, _, err := skipName(b, off)
		if err != nil {
			return o, false, err
		}
		// Type, class, TTL and RDLENGTH.
		if fixed+10 > len(b) {
			return o, false, ErrUnreadable
		}
		rdata := fixed + 10
		end := rdata + int(binary.BigEndian.Uint16(b[fixed+8:]))
		if end > len(b) {
			return o, false, ErrUnreadable
		}
		if binary.BigEndian.Uint16(b[fixed:]) == dns.TypeOPT {
			if o.fixed != 0 || fixed-off != 1 {
				return o, false, nil
			}
			o.fixed = fixed
			if o.cookie, o.subnet, err = options(b, rdata, end); err != nil {
				return o, false, err
			}
		}
		off = end
	}
	return o, true, nil
}

// options walks the options of an OPT by their lengths. Only the first COOKIE
// and the first ECS count: one that is too long leaves the message without it
// and no later one is read in its place (RFC 7873 5.2 reads the first).
func options(b []byte, off, end int) (cookie, subnet span, err error) {
	var seenCookie, seenSubnet bool
	for off < end {
		if off+4 > end {
			return cookie, subnet, ErrUnreadable
		}
		n := int(binary.BigEndian.Uint16(b[off+2:]))
		next := off + 4 + n
		if next > end {
			return cookie, subnet, ErrUnreadable
		}
		switch binary.BigEndian.Uint16(b[off:]) {
		case dns.EDNS0COOKIE:
			if !seenCookie && n <= maxCookie {
				cookie = span{off, next}
			}
			seenCookie = true
		case dns.EDNS0SUBNET:
			if !seenSubnet && n <= maxSubnet {
				subnet = span{off, next}
			}
			seenSubnet = true
		}
		off = next
	}
	return cookie, subnet, nil
}

// putOPT writes the kept OPT at off and returns the offset after it: the root
// owner, the record's own type, class (payload size) and TTL (extended rcode,
// version, flags), and the kept options in the order they were sent.
func putOPT(b []byte, off int, o edns) int {
	first, second := o.cookie, o.subnet
	if second.from < first.from {
		first, second = second, first // an empty span has from 0 and copies nothing
	}
	n := first.to - first.from + second.to - second.from
	b[off] = 0
	copy(b[off+1:off+9], b[o.fixed:o.fixed+8])
	binary.BigEndian.PutUint16(b[off+9:], uint16(n))
	off += 11
	off += copy(b[off:], b[first.from:first.to])
	off += copy(b[off:], b[second.from:second.to])
	return off
}
