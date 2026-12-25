package wiresafe

// The upstream half of NODE-DNS-1. A resolver passes on the RDATA of a type it
// does not decompress as it is, so the owner of a zone can put into a reply what
// a client could put into a query, and a stranger can ask for it on FREE_IP. A
// reply is not cut down as a query is (the node needs its records), so it is
// priced first and refused when the library would spend too much on it.

import (
	"encoding/binary"
	"errors"

	"github.com/miekg/dns"
)

// HIP is the one record type whose RDATA the library reads as a list of names:
// one new string of about 1 KB for every 2-byte pointer, tens of megabytes for
// one record. Without its constructor the library keeps the RDATA as opaque bytes
// (RFC 3597), which is also how it is relayed. It is taken out when the process
// starts, before any goroutine can read the table, and for the whole process, so
// the clients of dnsproxy that parse for themselves get the same.
// TestNoTypeExpandsItsRData fails when a bump of the library adds another such
// type.
func init() { delete(dns.TypeToRR, dns.TypeHIP) }

// MaxReplyNames is the most a reply may be charged for the names the library
// would make of it. 4,000 addresses of a name of 60 octets are under it, and so
// are 400 records of any other type.
const MaxReplyNames = 1 << 20

const (
	// charsPerOctet: the library writes an unprintable octet as \DDD.
	charsPerOctet = 4
	// rdataNames is charged for a record whose RDATA may hold names: two names at
	// their longest in presentation form, the most any type but HIP holds.
	rdataNames = 2 * 1004
	// maxPointers is the library's own bound on the pointers of one name.
	maxPointers = (maxName+1)/2 - 2
)

// ErrTooCostly is a reply with more than one question, or one whose names are
// charged above MaxReplyNames. It carries none of the message's bytes.
var ErrTooCostly = errors.New("wiresafe: reply too costly to read")

// Reply parses an upstream's reply into m. It stands where m.Unpack stood: a
// reply it lets through is read by the library unchanged, from the same bytes,
// so what the library accepts is still accepted. It returns ErrTooCostly before
// the library has seen a byte, and ErrUnreadable for a message that does not
// parse; the library's own error is not passed on, since it could quote the
// message.
func Reply(m *dns.Msg, b []byte) error {
	if err := price(b); err != nil {
		return err
	}
	if m.Unpack(b) != nil {
		return ErrUnreadable
	}
	return nil
}

// price walks b as the library would and charges each record before anything is
// parsed: the decompressed length of its owner name, and two more names unless it
// is an address. It allocates nothing.
func price(b []byte) error {
	if len(b) < headerLen {
		return ErrUnreadable
	}
	// Every question costs a name too, and no query of ours has more than one.
	qd := binary.BigEndian.Uint16(b[4:])
	if qd > 1 {
		return ErrTooCostly
	}
	records := int(binary.BigEndian.Uint16(b[6:])) +
		int(binary.BigEndian.Uint16(b[8:])) +
		int(binary.BigEndian.Uint16(b[10:]))

	off := headerLen
	// A header with nothing after it is a reply the library reads as its header.
	if qd == 1 && off < len(b) {
		next, _, ok := expandedName(b, off)
		if !ok {
			return ErrUnreadable
		}
		// The library takes a question that ends before its type or its class.
		for off = next; off < next+4 && off != len(b); off += 2 {
			if off+2 > len(b) {
				return ErrUnreadable
			}
		}
	}

	charge := 0
	// The library stops a section at the end of the message whatever its count
	// says, so the three counts are one walk.
	for i := 0; i < records && off < len(b); i++ {
		next, octets, ok := expandedName(b, off)
		// Type, class, TTL and RDLENGTH.
		if !ok || next+10 > len(b) {
			return ErrUnreadable
		}
		end := next + 10 + int(binary.BigEndian.Uint16(b[next+8:]))
		if end > len(b) {
			return ErrUnreadable
		}
		charge += charsPerOctet * octets
		if t := binary.BigEndian.Uint16(b[next:]); t != dns.TypeA && t != dns.TypeAAAA {
			charge += rdataNames
		}
		if charge > MaxReplyNames {
			return ErrTooCostly
		}
		off = end
	}
	return nil
}

// expandedName walks the name at off as the library reads it, pointers followed,
// and returns the offset after it in place and its length in octets once
// decompressed. It has the library's bounds, so it refuses what the library does.
func expandedName(b []byte, off int) (next, octets int, ok bool) {
	octets = 1 // the root octet
	pointers := 0
	for off < len(b) {
		c := int(b[off])
		off++
		switch c & 0xC0 {
		case 0x00:
			if c == 0 {
				if pointers == 0 {
					next = off
				}
				return next, octets, true
			}
			if octets += c + 1; octets > maxName || off+c > len(b) {
				return 0, 0, false
			}
			off += c
		case 0xC0:
			if off >= len(b) {
				return 0, 0, false
			}
			if pointers == 0 {
				next = off + 1
			}
			if pointers++; pointers > maxPointers {
				return 0, 0, false
			}
			off = (c&0x3F)<<8 | int(b[off])
		default: // 0x40 and 0x80 are reserved
			return 0, 0, false
		}
	}
	return 0, 0, false
}
