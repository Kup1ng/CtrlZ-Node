package unbound

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// replyServer answers every datagram on a loopback port with what reply builds from it. A nil
// reply stays silent.
func replyServer(t *testing.T, reply func(q []byte) []byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no loopback: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	go func() {
		buf := make([]byte, 512)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if r := reply(append([]byte(nil), buf[:n]...)); r != nil {
				_, _ = pc.WriteTo(r, a)
			}
		}
	}()
	return pc.LocalAddr().String()
}

// localZoneReply is what Unbound's built-in zone sends for `localhost. A`, after edit.
func localZoneReply(edit func(*dns.Msg)) func([]byte) []byte {
	return func(q []byte) []byte {
		in := new(dns.Msg)
		if in.Unpack(q) != nil || len(in.Question) != 1 {
			return nil
		}
		m := new(dns.Msg)
		m.SetReply(in)
		m.Authoritative, m.RecursionAvailable = true, true
		m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: in.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 10800},
			A: net.IPv4(127, 0, 0, 1)}}
		if edit != nil {
			edit(m)
		}
		b, err := m.Pack()
		if err != nil {
			return nil
		}
		return b
	}
}

// Each refusal is a Unbound that runs and does not resolve: taken for healthy, it would be kept
// after an upgrade. want is part of the refusal's text, so a case cannot pass because the fake
// was never reached or because the probe refuses everything for one reason.
func TestProbeLocalhost(t *testing.T) {
	rcode := func(rc int) func(*dns.Msg) {
		return func(m *dns.Msg) { m.Rcode, m.Answer = rc, nil }
	}
	other := func(name string) dns.RR {
		return &dns.A{Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(127, 0, 0, 1)}
	}
	cases := []struct {
		name  string
		reply func([]byte) []byte
		want  string // "" means the probe accepts it
	}{
		{"a good answer", localZoneReply(nil), ""},
		// Names are compared without case: a resolver may fold them.
		{"a good answer in upper case", localZoneReply(func(m *dns.Msg) {
			m.Question[0].Name, m.Answer[0].Header().Name = "LOCALHOST.", "LocalHost."
		}), ""},
		// Mutation: the rcode is not looked at (the defect this probe replaced).
		{"SERVFAIL", localZoneReply(rcode(dns.RcodeServerFailure)), "SERVFAIL"},
		{"REFUSED", localZoneReply(rcode(dns.RcodeRefused)), "REFUSED"},
		{"NXDOMAIN", localZoneReply(rcode(dns.RcodeNameError)), "NXDOMAIN"},
		// Mutation: only an error rcode is refused, the records are kept and the rcode is not read.
		{"SERVFAIL with the right record", localZoneReply(func(m *dns.Msg) { m.Rcode = dns.RcodeServerFailure }), "SERVFAIL"},
		// Mutation: NOERROR is enough.
		{"an empty NOERROR", localZoneReply(rcode(dns.RcodeSuccess)), "no 127.0.0.1"},
		{"another address", localZoneReply(func(m *dns.Msg) { m.Answer[0].(*dns.A).A = net.IPv4(10, 10, 34, 34) }), "no 127.0.0.1"},
		{"a record of another name", localZoneReply(func(m *dns.Msg) { m.Answer = []dns.RR{other("example.com.")} }), "no 127.0.0.1"},
		{"a record of another type", localZoneReply(func(m *dns.Msg) {
			m.Answer = []dns.RR{&dns.AAAA{Hdr: dns.RR_Header{Name: "localhost.", Rrtype: dns.TypeAAAA, Class: dns.ClassINET}, AAAA: net.IPv6loopback}}
		}), "no 127.0.0.1"},
		// Mutation: TC is ignored, so a reply that says it is incomplete is read as whole.
		{"truncated", localZoneReply(func(m *dns.Msg) { m.Truncated = true }), "truncated"},
		{"truncated and empty", localZoneReply(func(m *dns.Msg) { m.Truncated, m.Answer = true, nil }), "truncated"},
		// Mutation: the question of the reply is not compared with the one sent.
		{"no question", localZoneReply(func(m *dns.Msg) { m.Question = nil }), "echo the question"},
		{"another name in the question", localZoneReply(func(m *dns.Msg) { m.Question[0].Name = "localhost.example." }), "echo the question"},
		{"another type in the question", localZoneReply(func(m *dns.Msg) { m.Question[0].Qtype = dns.TypeAAAA }), "echo the question"},
		{"another class in the question", localZoneReply(func(m *dns.Msg) { m.Question[0].Qclass = dns.ClassCHAOS }), "echo the question"},
		// Mutation: the QR bit and the opcode are not looked at.
		{"a query echoed", func(q []byte) []byte { return q }, "not a reply"},
		{"another opcode", localZoneReply(func(m *dns.Msg) { m.Opcode = dns.OpcodeNotify }), "not a reply"},
		// Mutation: the id is not checked. The client waits on for the right one, so the refusal
		// is a timeout.
		{"a wrong id", localZoneReply(func(m *dns.Msg) { m.Id ^= 0xffff }), "timeout"},
		{"silence", func([]byte) []byte { return nil }, "timeout"},
		{"four bytes", func(q []byte) []byte { return []byte{q[0], q[1], 0x81, 0x80} }, "dns:"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// The deadline only shortens the two cases that end in silence.
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err := ProbeLocalhost(ctx, replyServer(t, c.reply))
			if c.want == "" {
				if err != nil {
					t.Fatalf("a working resolver was refused: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("taken for a working resolver")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Fatalf("refused for %q, want %q", err, c.want)
			}
		})
	}
}

// The probe asks what the comment on probeName says. Mutation: another name, which an Unbound
// would have to resolve through the network, so a healthy node would fail in a national cut.
func TestProbeLocalhostAsksForLocalhost(t *testing.T) {
	got := make(chan *dns.Msg, 1)
	good := localZoneReply(nil)
	addr := replyServer(t, func(q []byte) []byte {
		m := new(dns.Msg)
		if m.Unpack(q) == nil {
			select {
			case got <- m:
			default:
			}
		}
		return good(q)
	})
	if err := ProbeLocalhost(context.Background(), addr); err != nil {
		t.Fatal(err)
	}
	q := <-got
	if len(q.Question) != 1 || q.Question[0] != (dns.Question{Name: "localhost.", Qtype: dns.TypeA, Qclass: dns.ClassINET}) {
		t.Fatalf("asked %v", q.Question)
	}
}

// reply builds an answer to whatever was asked and lets edit fill it.
func reply(edit func(q, m *dns.Msg)) func([]byte) []byte {
	return func(b []byte) []byte {
		q := new(dns.Msg)
		if q.Unpack(b) != nil || len(q.Question) != 1 {
			return nil
		}
		m := new(dns.Msg)
		m.SetReply(q)
		edit(q, m)
		out, err := m.Pack()
		if err != nil {
			return nil
		}
		return out
	}
}

func code(rc int) func(q, m *dns.Msg) { return func(_, m *dns.Msg) { m.Rcode = rc } }

func rootSOA(owner string) dns.RR {
	return &dns.SOA{Hdr: dns.RR_Header{Name: owner, Rrtype: dns.TypeSOA, Class: dns.ClassINET}, Ns: "a.root-servers.net.", Mbox: "nstld.verisign-grs.com."}
}

// The two questions that go through the validator: what each takes for an answer.
func TestProbeRootSOAAndProbeRandomName(t *testing.T) {
	cases := []struct {
		name        string
		edit        func(q, m *dns.Msg)
		root, fresh string // "" means accepted
	}{
		{"the SOA of the root", func(_, m *dns.Msg) { m.Answer = []dns.RR{rootSOA(".")} }, "", ""},
		// Mutation: the root question takes any NOERROR.
		{"an empty NOERROR", code(dns.RcodeSuccess), "no SOA", ""},
		{"the SOA of another zone", func(_, m *dns.Msg) { m.Answer = []dns.RR{rootSOA("com.")} }, "no SOA", ""},
		// A name nobody has may well not exist; the root always does.
		{"NXDOMAIN", code(dns.RcodeNameError), "NXDOMAIN", ""},
		// Mutation: the rcode is not looked at.
		{"SERVFAIL", code(dns.RcodeServerFailure), "SERVFAIL", "SERVFAIL"},
		{"REFUSED", code(dns.RcodeRefused), "REFUSED", "REFUSED"},
		{"truncated", func(_, m *dns.Msg) { m.Truncated = true }, "truncated", "truncated"},
		{"another question", func(_, m *dns.Msg) { m.Question[0].Name = "example." }, "echo the question", "echo the question"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			addr := replyServer(t, reply(c.edit))
			for _, p := range []struct {
				what string
				ask  func(context.Context, string) error
				want string
			}{{"ProbeRootSOA", ProbeRootSOA, c.root}, {"ProbeRandomName", ProbeRandomName, c.fresh}} {
				err := p.ask(context.Background(), addr)
				switch {
				case p.want == "" && err != nil:
					t.Errorf("%s refused it: %v", p.what, err)
				case p.want != "" && (err == nil || !strings.Contains(err.Error(), p.want)):
					t.Errorf("%s gave %v, want %q", p.what, err, p.want)
				}
			}
		})
	}
}

// The name is new each time and under com, net or org, asked with recursion. Mutation: a fixed
// name, which a cache of answers (a cached SERVFAIL too) would answer instead of the resolver.
func TestProbeRandomNameAsksForANewName(t *testing.T) {
	seen := make(chan *dns.Msg, 64)
	addr := replyServer(t, reply(func(q, m *dns.Msg) {
		seen <- q
		m.Rcode = dns.RcodeNameError
	}))
	names, tlds := map[string]bool{}, map[string]bool{}
	for range 40 {
		if err := ProbeRandomName(context.Background(), addr); err != nil {
			t.Fatal(err)
		}
		q := <-seen
		if !q.RecursionDesired || q.Question[0].Qtype != dns.TypeA {
			t.Fatalf("asked %v, recursion desired %v", q.Question[0], q.RecursionDesired)
		}
		labels := dns.SplitDomainName(q.Question[0].Name)
		if len(labels) != 2 || len(labels[0]) < 20 || names[labels[0]] {
			t.Fatalf("asked %q", q.Question[0].Name)
		}
		names[labels[0]], tlds[labels[1]] = true, true
	}
	for tld := range tlds {
		if tld != "com" && tld != "net" && tld != "org" {
			t.Errorf("asked under %q", tld)
		}
	}
	// One of three zones picked 40 times: all the same has a chance of about 2 in 10^19.
	if len(tlds) < 2 {
		t.Errorf("asked only under %v", tlds)
	}
}

// refer makes m the referral of a root, with the glue of a server at this same address.
func refer(_, m *dns.Msg) {
	m.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: "com.", Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "a.gtld-servers.net."}}
	m.Extra = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "a.gtld-servers.net.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(127, 0, 0, 1)}}
}

// delegating is a server that answers the first query for a name as root does and the next one,
// which the walk sends to the glue, as next does.
func delegating(root, next func(q, m *dns.Msg)) func([]byte) []byte {
	asked := map[string]bool{} // one goroutine of replyServer reads and writes it
	return reply(func(q, m *dns.Msg) {
		if name := q.Question[0].Name; !asked[name] {
			asked[name] = true
			root(q, m)
			return
		}
		next(q, m)
	})
}

func TestProbeOutside(t *testing.T) {
	referral := func(next func(q, m *dns.Msg)) func([]byte) []byte { return delegating(refer, next) }
	authority := func(rc int) func(q, m *dns.Msg) {
		return func(q, m *dns.Msg) {
			m.Authoritative, m.Rcode = true, rc
			if q.RecursionDesired {
				m.Rcode = dns.RcodeRefused // an authority is not asked to recurse
			}
		}
	}
	cases := []struct {
		name  string
		reply func([]byte) []byte
		up    bool
	}{
		{"a referral that leads to an answer", referral(authority(dns.RcodeNameError)), true},
		{"a referral that leads nowhere", referral(code(dns.RcodeServerFailure)), false},
		// Mutation: an authoritative answer of the first server counts. A root does not answer for
		// such a name, so a box that sets AA on what it makes up is not the outside.
		{"an authoritative answer from the root", reply(authority(dns.RcodeNameError)), false},
		// Mutation: the RA bit is not looked at, at either step.
		{"a referral that offers recursion", delegating(func(q, m *dns.Msg) { refer(q, m); m.RecursionAvailable = true }, authority(dns.RcodeNameError)), false},
		{"an answer that offers recursion", referral(func(_, m *dns.Msg) { m.Authoritative, m.RecursionAvailable = true, true }), false},
		{"a referral with no glue", delegating(func(q, m *dns.Msg) { refer(q, m); m.Extra = nil }, authority(dns.RcodeNameError)), false},
		// Mutation: a referral alone counts, or any reply does: a box on the way answers port 53
		// with a recursive answer of its own while the line out is cut.
		{"a recursive answer on the way", reply(func(_, m *dns.Msg) { m.RecursionAvailable, m.Rcode = true, dns.RcodeNameError }), false},
		{"REFUSED", reply(authority(dns.RcodeRefused)), false},
		{"silence", func([]byte) []byte { return nil }, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			err := ProbeOutside(ctx, []netip.AddrPort{netip.MustParseAddrPort(replyServer(t, c.reply))})
			if (err == nil) != c.up {
				t.Fatalf("err = %v, want the outside up: %v", err, c.up)
			}
		})
	}
	if ProbeOutside(context.Background(), nil) == nil {
		t.Error("no root to ask read as an outside that answers")
	}
}

// One dead root server is not a cut line. Mutation: only one root is asked.
func TestProbeOutsideAsksAnotherRoot(t *testing.T) {
	good := netip.MustParseAddrPort(replyServer(t, delegating(refer, func(_, m *dns.Msg) { m.Authoritative = true })))
	dead := netip.MustParseAddrPort(replyServer(t, reply(code(dns.RcodeRefused))))
	for range 20 {
		if err := ProbeOutside(context.Background(), []netip.AddrPort{dead, dead, good}); err != nil {
			t.Fatal(err)
		}
	}
}

func TestRootServers(t *testing.T) {
	dir := t.TempDir()
	write := func(name, text string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// The shape of the root.hints of dns-root-data.
	got, err := RootServers(write("hints", `; comment
.                        3600000      NS    A.ROOT-SERVERS.NET.
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4
A.ROOT-SERVERS.NET.      3600000      AAAA  2001:503:ba3e::2:30
.                        3600000      NS    B.ROOT-SERVERS.NET.
B.ROOT-SERVERS.NET.      3600000      A     170.247.170.2
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []netip.AddrPort{netip.MustParseAddrPort("198.41.0.4:53"), netip.MustParseAddrPort("170.247.170.2:53")}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for name, p := range map[string]string{
		"missing":   filepath.Join(dir, "none"),
		"empty":     write("empty", ""),
		"not zones": write("junk", "this is no zone file\n"),
	} {
		if _, err := RootServers(p); err == nil {
			t.Errorf("%s hints gave servers", name)
		}
	}
}

// Held to the template itself: a change of the block's first line would otherwise leave every
// configuration read as one with no local root.
func TestHasRootBlock(t *testing.T) {
	for _, k := range []Kind{Identified, Free} {
		for mode, want := range map[RootMode]bool{RootOff: false, RootFresh: true, RootIsolated: true} {
			p := DefaultParams(k)
			p.Root = mode
			conf, err := Render(p)
			if err != nil {
				t.Fatal(err)
			}
			if got := HasRootBlock([]byte(conf)); got != want {
				t.Errorf("%s, shape %d: %v, want %v", k, mode, got, want)
			}
		}
	}
}
