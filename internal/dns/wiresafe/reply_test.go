package wiresafe_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math/rand/v2"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/wiresafe"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/wiresafe/wiretest"
)

// withHIP runs fn with the library's HIP reader in place, which the package has
// taken out of the process. No test of this package runs in parallel.
func withHIP(fn func()) {
	dns.TypeToRR[dns.TypeHIP] = func() dns.RR { return new(dns.HIP) }
	defer delete(dns.TypeToRR, dns.TypeHIP)
	fn()
}

// No type of the library may turn its RDATA into much more than it is. Each is
// given 16 KiB of pointers to a name of 255 octets, behind 0 to 32 zero octets so
// that the fixed fields in front of a list of names are passed. A bump of the
// library that adds a type like HIP is red here. Mutation: HIP back in the table.
func TestNoTypeExpandsItsRData(t *testing.T) {
	const ceiling = 1 << 20
	worst := func(typ uint16) (most uint64) {
		query := packed(t, wiretest.LongName(), dns.TypeA)
		for zeros := range 33 {
			rdata := append(make([]byte, zeros), bytes.Repeat([]byte{0xC0, 0x0C}, 8192)...)
			wire := append([]byte(nil), query...)
			binary.BigEndian.PutUint16(wire[6:], 1)
			wire = append(wire, 0xC0, 0x0C)
			wire = binary.BigEndian.AppendUint16(wire, typ)
			wire = append(wire, 0, 1, 0, 0, 0, 0)
			wire = binary.BigEndian.AppendUint16(wire, uint16(len(rdata)))
			wire = append(wire, rdata...)
			var before, after runtime.MemStats
			var m dns.Msg
			runtime.ReadMemStats(&before)
			_ = m.Unpack(wire)
			runtime.ReadMemStats(&after)
			most = max(most, after.TotalAlloc-before.TotalAlloc)
		}
		return most
	}
	if _, ok := dns.TypeToRR[dns.TypeHIP]; ok {
		t.Fatal("HIP is in the table of the library")
	}
	for typ := range dns.TypeToRR {
		if got := worst(typ); got > ceiling {
			t.Errorf("type %s: %d bytes allocated for 16 KiB of RDATA", dns.TypeToString[typ], got)
		}
	}
	// The control: the same bytes under the HIP reader are far over, so the
	// measure sees a type that expands.
	withHIP(func() {
		if got := worst(dns.TypeHIP); got < 4*ceiling {
			t.Errorf("the HIP reader allocated only %d bytes: the test proves nothing", got)
		}
	})
}

// packed is a query of ours on the wire.
func packed(t testing.TB, name string, qtype uint16) []byte {
	m := new(dns.Msg)
	m.SetQuestion(name, qtype)
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// records is a reply to name with n records that rr gives, compressed.
func records(t testing.TB, name string, n int, rr func(dns.RR_Header) dns.RR, typ uint16) []byte {
	m := new(dns.Msg)
	m.SetQuestion(name, typ)
	m.Response, m.Compress = true, true
	for range n {
		m.Answer = append(m.Answer, rr(dns.RR_Header{Name: name, Rrtype: typ, Class: dns.ClassINET, Ttl: 60}))
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The budget: what real replies hold passes, and what costs too much is refused
// before the library sees it. Mutations: the owner's length not charged; A and
// AAAA charged as the others, or the others as A; the limit off by a power of two;
// the owner's pointer not followed.
func TestReplyBudget(t *testing.T) {
	a := func(h dns.RR_Header) dns.RR { return &dns.A{Hdr: h, A: []byte{192, 0, 2, 1}} }
	mx := func(h dns.RR_Header) dns.RR { return &dns.MX{Hdr: h, Mx: "b."} }
	sixty := strings.Repeat("a", 58) + "." // 60 octets on the wire
	long := wiretest.LongName()
	for name, tc := range map[string]struct {
		wire []byte
		want error
	}{
		"4000 addresses of a name of 60 octets": {records(t, sixty, 4000, a, dns.TypeA), nil},
		"400 other records of it":               {records(t, sixty, 400, mx, dns.TypeMX), nil},
		"500 other records of it":               {records(t, sixty, 500, mx, dns.TypeMX), wiresafe.ErrTooCostly},
		"1000 addresses of the longest name":    {records(t, long, 1000, a, dns.TypeA), nil},
		"1100 addresses of the longest name":    {records(t, long, 1100, a, dns.TypeA), wiresafe.ErrTooCostly},
		"400 other records of the longest name": {records(t, long, 400, mx, dns.TypeMX), wiresafe.ErrTooCostly},
	} {
		var m dns.Msg
		if err := wiresafe.Reply(&m, tc.wire); !errors.Is(err, tc.want) {
			t.Errorf("%s (%d bytes): %v, want %v", name, len(tc.wire), err, tc.want)
		}
	}
}

// Every hostile reply costs little: it is refused before it is parsed, or, for
// HIP, read as opaque bytes.
func TestHostileRepliesAreCheap(t *testing.T) {
	query := packed(t, wiretest.LongName(), dns.TypeA)
	for name, tc := range map[string]struct {
		build func([]byte, int) []byte
		want  error
	}{
		"HIP pointers":  {wiretest.HIPReply, nil},
		"PTR records":   {wiretest.PTRReply, wiresafe.ErrTooCostly},
		"RP records":    {wiretest.RPReply, wiresafe.ErrTooCostly},
		"addresses":     {wiretest.AReply, wiresafe.ErrTooCostly},
		"false QDCOUNT": {wiretest.QDCountReply, wiresafe.ErrTooCostly},
	} {
		wire := tc.build(query, limits.MaxDNSMessage)
		if len(wire) > limits.MaxDNSMessage || len(wire) < limits.MaxDNSMessage-32 {
			t.Fatalf("%s: %d bytes", name, len(wire))
		}
		var err error
		per := bytesPerCall(func() { var m dns.Msg; err = wiresafe.Reply(&m, wire) })
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", name, err, tc.want)
		}
		if per > 1<<20 {
			t.Errorf("%s: %d bytes allocated a call", name, per)
		}
		// The control: the library reads each of these, and at a high price. One
		// call is enough, and they are too dear to repeat.
		var lib uint64
		withHIP(func() {
			var before, after runtime.MemStats
			var m dns.Msg
			runtime.ReadMemStats(&before)
			err = m.Unpack(wire)
			runtime.ReadMemStats(&after)
			lib = after.TotalAlloc - before.TotalAlloc
		})
		if err != nil || lib < 3<<20 {
			t.Errorf("%s: the library allocates %d bytes (%v): the reply proves nothing", name, lib, err)
		}
	}
}

// anyReply is a reply of the shapes an upstream sends: names compressed or not,
// records of several types in any section, EDNS.
func anyReply(t testing.TB, r *rand.Rand) []byte {
	name := randomName(r)
	m := new(dns.Msg)
	m.SetQuestion(name, uint16(1+r.IntN(70)))
	m.Response, m.Compress = true, r.IntN(3) != 0
	rr := func() dns.RR {
		owner := name
		if r.IntN(3) == 0 {
			owner = randomName(r)
		}
		h := func(typ uint16) dns.RR_Header {
			return dns.RR_Header{Name: owner, Rrtype: typ, Class: dns.ClassINET, Ttl: r.Uint32()}
		}
		switch r.IntN(8) {
		case 0:
			return &dns.A{Hdr: h(dns.TypeA), A: []byte{192, 0, 2, byte(r.IntN(256))}}
		case 1:
			return &dns.CNAME{Hdr: h(dns.TypeCNAME), Target: randomName(r)}
		case 2:
			return &dns.SOA{Hdr: h(dns.TypeSOA), Ns: name, Mbox: randomName(r)}
		case 3:
			return &dns.RP{Hdr: h(dns.TypeRP), Mbox: name, Txt: owner}
		case 4:
			return &dns.TXT{Hdr: h(dns.TypeTXT), Txt: []string{"x", ""}}
		case 5:
			return &dns.HIP{Hdr: h(dns.TypeHIP), PublicKeyAlgorithm: 2, RendezvousServers: []string{name, randomName(r)}}
		case 6:
			return &dns.MX{Hdr: h(dns.TypeMX), Mx: randomName(r)}
		}
		return &dns.PTR{Hdr: h(dns.TypePTR), Ptr: name}
	}
	for _, section := range []*[]dns.RR{&m.Answer, &m.Ns, &m.Extra} {
		for range r.IntN(5) {
			*section = append(*section, rr())
		}
	}
	if r.IntN(2) == 0 {
		m.SetEdns0(1232, true)
	}
	b, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sameReply holds Reply to the library on any bytes: what the library accepts
// Reply accepts, unless it is over the budget; and what Reply accepts it reads as
// the library does.
func sameReply(t *testing.T, b []byte) {
	var lib, got dns.Msg
	libErr := lib.Unpack(append([]byte(nil), b...))
	in := append([]byte(nil), b...)
	err := wiresafe.Reply(&got, in)
	if !bytes.Equal(in, b) {
		t.Fatalf("Reply changed the bytes of %x", b)
	}
	switch {
	case errors.Is(err, wiresafe.ErrTooCostly):
	case (err == nil) != (libErr == nil):
		t.Fatalf("Reply says %v and the library %v for %x", err, libErr, b)
	case err == nil && !reflect.DeepEqual(got, lib):
		t.Fatalf("read as %v, the library reads %v", &got, &lib)
	}
}

// Valid replies and damaged ones. Mutations it catches: a bound on names tighter
// than the library's, the question's missing type refused, a count over the
// records that are there refused, trailing bytes refused.
func FuzzReplyMatchesLibrary(f *testing.F) {
	r := rand.New(rand.NewPCG(11, 13))
	for range 600 {
		b := anyReply(f, r)
		f.Add(b)
		f.Add(b[:r.IntN(len(b)+1)])
		for range 4 {
			d := append([]byte(nil), b...)
			for range 1 + r.IntN(4) {
				d[r.IntN(len(d))] = byte(r.Uint32())
			}
			f.Add(d)
		}
		// A count that lies high, and bytes after the last record.
		d := append(append([]byte(nil), b...), 0)
		binary.BigEndian.PutUint16(d[10:], binary.BigEndian.Uint16(d[10:])+uint16(r.IntN(3)))
		f.Add(d)
	}
	f.Add([]byte{0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0})       // a question with no type
	f.Add([]byte{0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 1}) // and one with no class
	f.Add([]byte{0, 1, 0x80, 0, 0, 1, 0, 0, 0, 0, 0, 0})          // a header alone
	f.Fuzz(func(t *testing.T, b []byte) { sameReply(t, b) })
}
