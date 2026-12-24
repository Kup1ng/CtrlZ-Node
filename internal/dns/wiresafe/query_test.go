package wiresafe_test

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/wiresafe"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/wiresafe/wiretest"
)

// ---- valid queries, against the library

// randomName is a name of up to 255 octets in presentation form, with both
// cases (0x20) and bytes the library escapes.
func randomName(r *rand.Rand) string {
	const plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_"
	var s strings.Builder
	wire := 1
	for labels := r.IntN(7); labels > 0; labels-- {
		n := 1 + r.IntN(63)
		if wire+n+1 > 255 {
			break
		}
		wire += n + 1
		for range n {
			if r.IntN(12) == 0 {
				fmt.Fprintf(&s, "\\%03d", r.IntN(256))
				continue
			}
			s.WriteByte(plain[r.IntN(len(plain))])
		}
		s.WriteByte('.')
	}
	if s.Len() == 0 {
		return "."
	}
	return s.String()
}

func randomCookie(r *rand.Rand) *dns.EDNS0_COOKIE {
	n := 8
	switch r.IntN(4) {
	case 1:
		n = 16 + r.IntN(25) // 16 to 40
	case 2:
		n = 41 + r.IntN(30) // too long to be a cookie
	}
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(r.Uint32())
	}
	return &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: hex.EncodeToString(b)}
}

func randomSubnet(r *rand.Rand) *dns.EDNS0_SUBNET {
	if r.IntN(2) == 0 {
		return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: uint8(r.IntN(33)), Address: net.IPv4(203, 0, 113, byte(r.IntN(256)))}
	}
	a := make(net.IP, 16)
	a[0], a[1], a[15] = 0x20, 0x01, byte(r.IntN(256))
	return &dns.EDNS0_SUBNET{Code: dns.EDNS0SUBNET, Family: 2, SourceNetmask: uint8(r.IntN(129)), Address: a}
}

func randomOPT(r *rand.Rand) *dns.OPT {
	o := &dns.OPT{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT}}
	o.SetUDPSize(uint16(512 + r.IntN(3600)))
	o.SetVersion(uint8(r.IntN(2)))
	if r.IntN(2) == 0 {
		o.SetDo()
	}
	var opts []dns.EDNS0
	for _, f := range []func() dns.EDNS0{
		func() dns.EDNS0 { return randomCookie(r) },
		func() dns.EDNS0 { return randomCookie(r) }, // a second one, never read
		func() dns.EDNS0 { return randomSubnet(r) },
		func() dns.EDNS0 { return randomSubnet(r) },
		func() dns.EDNS0 { return &dns.EDNS0_PADDING{Padding: make([]byte, r.IntN(2800))} },
		func() dns.EDNS0 { return &dns.EDNS0_NSID{Code: dns.EDNS0NSID} },
		func() dns.EDNS0 { return &dns.EDNS0_TCP_KEEPALIVE{Code: dns.EDNS0TCPKEEPALIVE} },
		func() dns.EDNS0 { return &dns.EDNS0_LOCAL{Code: 65001, Data: []byte("x")} },
	} {
		if r.IntN(3) == 0 {
			opts = append(opts, f())
		}
	}
	r.Shuffle(len(opts), func(i, j int) { opts[i], opts[j] = opts[j], opts[i] })
	o.Option = opts
	return o
}

func sig0() dns.RR {
	return &dns.SIG{RRSIG: dns.RRSIG{
		Hdr:       dns.RR_Header{Name: ".", Rrtype: dns.TypeSIG, Class: dns.ClassANY},
		Algorithm: dns.ECDSAP256SHA256, Inception: 1, Expiration: 2, KeyTag: 1,
		SignerName: "key.example.", Signature: base64.StdEncoding.EncodeToString(make([]byte, 64)),
	}}
}

func tsig(id uint16) dns.RR {
	return &dns.TSIG{
		Hdr:       dns.RR_Header{Name: "key.example.", Rrtype: dns.TypeTSIG, Class: dns.ClassANY},
		Algorithm: dns.HmacSHA256, TimeSigned: 1, Fudge: 300, MACSize: 32, MAC: strings.Repeat("ab", 32), OrigId: id,
	}
}

// randomQuery is a well-formed query of the kind a client sends: EDNS with
// every option the node reads and several it does not, TSIG, SIG(0), mixed
// case, at most limits.MaxQuery bytes.
func randomQuery(t *testing.T, seed uint64) []byte {
	r := rand.New(rand.NewPCG(seed, 7))
	m := new(dns.Msg)
	m.Id = uint16(r.Uint32())
	m.RecursionDesired, m.AuthenticatedData, m.CheckingDisabled = r.IntN(2) == 0, r.IntN(2) == 0, r.IntN(2) == 0
	class := uint16(dns.ClassINET)
	if r.IntN(8) == 0 {
		class = dns.ClassCHAOS
	}
	name := randomName(r)
	m.Question = []dns.Question{{Name: name, Qtype: uint16(1 + r.IntN(300)), Qclass: class}}
	var extra []dns.RR
	if r.IntN(5) != 0 {
		extra = append(extra, randomOPT(r))
	}
	if r.IntN(3) == 0 {
		extra = append(extra, sig0())
	}
	if r.IntN(3) == 0 {
		extra = append(extra, tsig(m.Id))
	}
	if r.IntN(3) == 0 { // the spare, whose owner is compressed when Compress is set
		extra = append(extra, &dns.TXT{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeTXT, Class: dns.ClassINET}, Txt: []string{"x"}})
	}
	r.Shuffle(len(extra), func(i, j int) { extra[i], extra[j] = extra[j], extra[i] })
	m.Extra = extra
	m.Compress = r.IntN(2) == 0
	wire, err := m.Pack()
	if err != nil {
		t.Fatalf("seed %d: %v", seed, err)
	}
	if len(wire) > limits.MaxQuery {
		t.Fatalf("seed %d: the builder made %d bytes", seed, len(wire))
	}
	if r.IntN(5) == 0 {
		wire = append(wire, "trailing"[:min(8, limits.MaxQuery-len(wire))]...)
	}
	return wire
}

// kept is what Query must keep of the options the library read.
func kept(o *dns.OPT) []dns.EDNS0 {
	var out []dns.EDNS0
	var cookie, subnet bool
	for _, x := range o.Option {
		switch v := x.(type) {
		case *dns.EDNS0_COOKIE:
			if !cookie && len(v.Cookie) <= 80 {
				out = append(out, v)
			}
			cookie = true
		case *dns.EDNS0_SUBNET:
			if !subnet {
				out = append(out, v)
			}
			subnet = true
		}
	}
	return out
}

// sameAsLibrary compares what Query reads of a valid query with what the
// library reads of the same bytes.
func sameAsLibrary(t *testing.T, wire []byte) {
	t.Helper()
	var lib, got dns.Msg
	if err := lib.Unpack(bytes.Clone(wire)); err != nil {
		t.Fatalf("the library refuses the query: %v", err)
	}
	if err := wiresafe.Query(&got, bytes.Clone(wire)); err != nil {
		t.Fatalf("Query: %v", err)
	}
	if got.MsgHdr != lib.MsgHdr {
		t.Fatalf("header %+v, the library reads %+v", got.MsgHdr, lib.MsgHdr)
	}
	if !reflect.DeepEqual(got.Question, lib.Question) {
		t.Fatalf("question %v, the library reads %v", got.Question, lib.Question)
	}
	want, have := lib.IsEdns0(), got.IsEdns0()
	if (want == nil) != (have == nil) {
		t.Fatalf("OPT %v, the library reads %v", have, want)
	}
	n := 0
	if want != nil {
		n = 1
		if have.Hdr.Name != "." || have.Hdr.Class != want.Hdr.Class || have.Hdr.Ttl != want.Hdr.Ttl {
			t.Fatalf("OPT header %+v, the library reads %+v", have.Hdr, want.Hdr)
		}
		if k := kept(want); len(k)+len(have.Option) != 0 && !reflect.DeepEqual(have.Option, k) {
			t.Fatalf("options %v, want %v", have.Option, k)
		}
	}
	if len(got.Answer)+len(got.Ns) != 0 || len(got.Extra) != n {
		t.Fatalf("sections beyond the OPT: %v", &got)
	}
}

// A legitimate client loses nothing the node reads. Mutations it catches: the
// OPT dropped or its class or TTL not copied (DNSSEC OK, payload size), the
// COOKIE or ECS option not kept or kept in place of the first one, a TSIG,
// SIG(0) or compressed owner name not skipped by its length, the in-place move
// overwriting what it has yet to copy.
func FuzzQueryMatchesLibrary(f *testing.F) {
	for i := range uint64(2000) {
		f.Add(i)
	}
	f.Fuzz(func(t *testing.T, seed uint64) { sameAsLibrary(t, randomQuery(t, seed)) })
}

// A query padded to exactly the cap, the largest a client may send, is read
// whole. Mutation: the cap taken one byte short.
func TestQueryAtTheCapIsRead(t *testing.T) {
	m := new(dns.Msg)
	m.SetQuestion("WwW.ExAmPle.OrG.", dns.TypeA)
	m.SetEdns0(4096, true)
	o := m.IsEdns0()
	o.Option = append(o.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"})
	wire, err := m.Pack()
	if err != nil {
		t.Fatal(err)
	}
	o.Option = append(o.Option, &dns.EDNS0_PADDING{Padding: make([]byte, limits.MaxQuery-len(wire)-4)})
	if wire, err = m.Pack(); err != nil || len(wire) != limits.MaxQuery {
		t.Fatal(len(wire), err)
	}
	sameAsLibrary(t, wire)
	var got dns.Msg
	if err := wiresafe.Query(&got, wire); err != nil || len(got.Question) != 1 || got.Question[0].Name != "WwW.ExAmPle.OrG." || !got.IsEdns0().Do() {
		t.Fatal(err, &got)
	}
}

// ---- the lines of the table: what is refused and how

// msg is a header with the given flags and counts, then the parts.
func msg(flags uint16, qd, an, ns, ar int, parts ...[]byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, 0x1234)
	b = binary.BigEndian.AppendUint16(b, flags)
	for _, v := range []int{qd, an, ns, ar} {
		b = binary.BigEndian.AppendUint16(b, uint16(v))
	}
	for _, p := range parts {
		b = append(b, p...)
	}
	return b
}

var (
	question = []byte{3, 'w', 'W', 'w', 0, 0, 1, 0, 1}
	opt      = []byte{0, 0, 41, 0x04, 0xd0, 0, 0, 0x80, 0, 0, 0}
	aRecord  = []byte{0, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 1, 2, 3, 4}
)

const rd = 0x0100

// optWith is an OPT holding the given options.
func optWith(options ...[]byte) []byte {
	data := bytes.Join(options, nil)
	b := bytes.Clone(opt[:9])
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}

func option(code, n int, data ...byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, uint16(code))
	b = binary.BigEndian.AppendUint16(b, uint16(n))
	if data == nil {
		data = make([]byte, n)
	}
	return append(b, data...)
}

// longName is a name of the given wire length, at least 193.
func longName(wire int) []byte {
	var b []byte
	for _, n := range []int{63, 63, 63, wire - 1 - 3*64 - 1} {
		b = append(append(b, byte(n)), bytes.Repeat([]byte{'a'}, n)...)
	}
	return append(b, 0)
}

// headerAlone is a well-formed message that is not a query of ours: no error,
// and nothing but the header, which the handler answers FORMERR.
var headerAlone = map[string][]byte{
	"longer than the cap":          msg(rd, 1, 0, 0, 1, question, optWith(option(12, limits.MaxQuery-len(question)-11-12-4+1))),
	"no question":                  msg(rd, 0, 0, 0, 1, opt),
	"two questions":                msg(rd, 2, 0, 0, 0, question, question),
	"a false QDCOUNT":              msg(rd, 65535, 0, 0, 0, question),
	"an answer record":             msg(rd, 1, 1, 0, 0, question, aRecord),
	"an authority record, as IXFR": msg(rd, 1, 0, 1, 0, question, aRecord),
	"five additional records":      msg(rd, 1, 0, 0, 5, question, opt, aRecord, aRecord, aRecord, aRecord),
	"a pointer in the question":    msg(rd, 1, 0, 0, 0, []byte{0xC0, 0x0C, 0, 1, 0, 1}),
	"a pointer after a label":      msg(rd, 1, 0, 0, 0, []byte{1, 'a', 0xC0, 0x0C, 0, 1, 0, 1}),
	"a second OPT":                 msg(rd, 1, 0, 0, 2, question, opt, opt),
	"an OPT owned by a name":       msg(rd, 1, 0, 0, 1, question, append([]byte{1, 'a'}, opt...)),
	"an OPT owned by a pointer":    msg(rd, 1, 0, 0, 1, question, []byte{0xC0, 0x0C}, opt[1:]),
	"a response":                   msg(0x8000|rd, 1, 0, 0, 1, question, opt),
	"a response that is garbage":   msg(0x8000, 65535, 65535, 65535, 65535, []byte{0xff, 0xff, 0xff}),
	"a header and nothing":         msg(rd, 1, 0, 0, 0),
	"NOTIFY of two questions":      msg(4<<11, 2, 0, 0, 0, question, question),
}

// unreadable cannot be walked: an error, as for a message that does not parse.
var unreadable = map[string][]byte{
	"shorter than a header":           msg(rd, 0, 0, 0, 0)[:11],
	"question past the end":           msg(rd, 1, 0, 0, 0, []byte{5, 'a'}),
	"question with no type and class": msg(rd, 1, 0, 0, 0, []byte{1, 'a', 0}),
	"question with no class":          msg(rd, 1, 0, 0, 0, []byte{1, 'a', 0, 0, 1}),
	"label type 0x40":                 msg(rd, 1, 0, 0, 0, []byte{0x40, 0, 0, 1, 0, 1}),
	"label type 0x80":                 msg(rd, 1, 0, 0, 0, []byte{0x80, 0, 0, 1, 0, 1}),
	"name of 256 octets":              msg(rd, 1, 0, 0, 0, longName(256), []byte{0, 1, 0, 1}),
	"record past the end":             msg(rd, 1, 0, 0, 1, question, opt[:10]),
	"record data past the end":        msg(rd, 1, 0, 0, 1, question, opt[:9], []byte{0, 9}),
	"record owner a cut pointer":      msg(rd, 1, 0, 0, 1, question, []byte{0xC0}),
	"record owner past the end":       msg(rd, 1, 0, 0, 1, question, []byte{9, 'a'}),
	"option header past the end":      msg(rd, 1, 0, 0, 1, question, optWith([]byte{0, 12, 0})),
	"option data past the end":        msg(rd, 1, 0, 0, 1, question, optWith(option(12, 9, 1))),
	"an ECS of no family":             msg(rd, 1, 0, 0, 1, question, optWith(option(8, 4, 0, 9, 0, 0))),
}

// Mutation: any one condition of the walk taken out, or a refusal of one
// outcome given as the other.
func TestQueryRefusals(t *testing.T) {
	for name, wire := range headerAlone {
		var m dns.Msg
		if err := wiresafe.Query(&m, bytes.Clone(wire)); err != nil {
			t.Errorf("%s: %v, want the header alone", name, err)
			continue
		}
		if len(m.Question)+len(m.Answer)+len(m.Ns)+len(m.Extra) != 0 || m.Id != 0x1234 {
			t.Errorf("%s: more than the header: %v", name, &m)
		}
	}
	for name, wire := range unreadable {
		b := bytes.Clone(wire)
		var m dns.Msg
		err := wiresafe.Query(&m, b)
		if err == nil {
			t.Errorf("%s: read as %v", name, &m)
			continue
		}
		if name != "an ECS of no family" && !errors.Is(err, wiresafe.ErrUnreadable) {
			t.Errorf("%s: %v", name, err)
		}
		// The UDP listener builds its FORMERR from the bytes of the query.
		if !bytes.Equal(b, wire) && name != "an ECS of no family" {
			t.Errorf("%s: the bytes were changed", name)
		}
	}
}

// What is well formed and unusual: the walk reads it as the library does.
func TestQueryOtherShapes(t *testing.T) {
	read := func(t *testing.T, wire []byte) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		if err := wiresafe.Query(m, bytes.Clone(wire)); err != nil {
			t.Fatal(err)
		}
		return m
	}
	t.Run("a name of 255 octets", func(t *testing.T) {
		sameAsLibrary(t, msg(rd, 1, 0, 0, 0, longName(255), []byte{0, 1, 0, 1}))
	})
	t.Run("the section ends at a record boundary", func(t *testing.T) {
		sameAsLibrary(t, msg(rd, 1, 0, 0, 3, question, opt))
		if m := read(t, msg(rd, 1, 0, 0, 3, question)); len(m.Question) != 1 || len(m.Extra) != 0 {
			t.Fatal(m)
		}
	})
	t.Run("an opcode keeps its question and nothing else", func(t *testing.T) {
		for name, wire := range map[string][]byte{
			"NOTIFY with an answer":        msg(4<<11, 1, 1, 0, 0, question, aRecord),
			"UPDATE with rubbish sections": msg(5<<11, 1, 9, 9, 9, question, []byte{0xff, 0xff}),
		} {
			m := read(t, wire)
			if len(m.Question) != 1 || m.Question[0].Name != "wWw." || len(m.Answer)+len(m.Ns)+len(m.Extra) != 0 || m.Opcode == dns.OpcodeQuery {
				t.Fatal(name, m)
			}
		}
	})
	t.Run("a cookie too long is no cookie, and the next is not read", func(t *testing.T) {
		m := read(t, msg(rd, 1, 0, 0, 1, question, optWith(option(10, 41), option(10, 8), option(8, 4, 0, 0, 0, 0), option(8, 4, 0, 0, 0, 0))))
		o := m.IsEdns0()
		if o == nil || len(o.Option) != 1 || o.Option[0].Option() != dns.EDNS0SUBNET {
			t.Fatal(m)
		}
	})
	t.Run("an ECS too long is dropped", func(t *testing.T) {
		m := read(t, msg(rd, 1, 0, 0, 1, question, optWith(option(8, 21), option(10, 8))))
		o := m.IsEdns0()
		if o == nil || len(o.Option) != 1 || o.Option[0].Option() != dns.EDNS0COOKIE {
			t.Fatal(m)
		}
	})
}

// ---- cost

func bytesPerCall(fn func()) uint64 {
	const n = 100
	fn()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range n {
		fn()
	}
	runtime.ReadMemStats(&after)
	return (after.TotalAlloc - before.TotalAlloc) / n
}

// Every hostile message costs a message of a few hundred bytes. The library
// reads the same bytes at many times that, which the second half checks so that
// this test cannot pass on a message that is not hostile. Mutation: Query
// handing the library the bytes it was given, or an option or record it skips.
func TestHostileMessagesCostLittle(t *testing.T) {
	for kind, build := range wiretest.Kinds {
		for _, size := range []int{1399, limits.MaxQuery, limits.MaxDNSMessage} {
			wire := build(size)
			if len(wire) > size || len(wire) < size-16 {
				t.Fatalf("%s: %d bytes for a size of %d", kind, len(wire), size)
			}
			scratch := make([]byte, len(wire))
			per := bytesPerCall(func() {
				copy(scratch, wire) // Query rewrites in place
				var m dns.Msg
				if err := wiresafe.Query(&m, scratch); err != nil {
					t.Fatal(err)
				}
			})
			if per > 16<<10 {
				t.Errorf("%s of %d bytes: %d bytes allocated a call", kind, size, per)
			}
		}
		if kind == "many options" {
			continue // the library's own cost of these is small until 64 KiB
		}
		wire := build(limits.MaxQuery)
		// HIP is opaque in this process (reply.go), so the control puts its reader
		// back: without it the HIP message would cost the library nothing.
		var per uint64
		withHIP(func() { per = bytesPerCall(func() { var m dns.Msg; _ = m.Unpack(wire) }) })
		if per < 256<<10 {
			t.Errorf("%s: the library allocates only %d bytes, so the message proves nothing", kind, per)
		}
	}
}

// Any bytes: no panic, no more than one question and an OPT of two options out,
// and nothing changed when the answer is an error.
func FuzzQueryBytes(f *testing.F) {
	for _, m := range []map[string][]byte{headerAlone, unreadable} {
		for _, b := range m {
			f.Add(b)
		}
	}
	for _, build := range wiretest.Kinds {
		f.Add(build(600))
		f.Add(build(limits.MaxQuery))
	}
	f.Fuzz(func(t *testing.T, wire []byte) {
		b := bytes.Clone(wire)
		var m dns.Msg
		if err := wiresafe.Query(&m, b); err != nil {
			if errors.Is(err, wiresafe.ErrUnreadable) && !bytes.Equal(b, wire) {
				t.Fatal("an unreadable message was changed")
			}
			return
		}
		if len(m.Question) > 1 || len(m.Answer)+len(m.Ns) != 0 || len(m.Extra) > 1 {
			t.Fatalf("more came out than a query holds: %v", &m)
		}
		if o := m.IsEdns0(); len(m.Extra) == 1 && (o == nil || len(o.Option) > 2) {
			t.Fatalf("an additional record that is no OPT: %v", &m)
		}
	})
}
