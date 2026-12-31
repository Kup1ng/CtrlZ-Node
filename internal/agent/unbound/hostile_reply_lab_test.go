//go:build unboundlab

package unbound

// NODE-DNS-1, the upstream half (p4-nodes 7.7): what a stranger's name costs the
// node when a real Unbound relays the authority's answer. The raw upstreams of
// internal/resolve prove the bound of the client; whether Unbound hands such
// bytes on is Unbound's doing, so it is asked here. The authority of the lab is
// the hostile root of the injection test, which for one name of 255 octets
// answers with the bytes of the test: a HIP record of compression pointers, and
// as many addresses as a reply holds.

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/wiresafe/wiretest"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve"
)

// heavy answers the two hostile questions with bytes of its own and leaves every
// other one, the minimised ones included, to the hostile root.
type heavy struct {
	*hostile
	name string
}

func (h heavy) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	var build func([]byte, int) []byte
	if len(r.Question) == 1 && strings.EqualFold(r.Question[0].Name, h.name) {
		switch r.Question[0].Qtype {
		case dns.TypeHIP:
			build = wiretest.HIPReply
		case dns.TypeA:
			build = wiretest.AReply
		}
	}
	if build == nil {
		h.hostile.ServeDNS(w, r)
		return
	}
	// Too large for UDP: truncated, so Unbound asks over TCP.
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		m := new(dns.Msg)
		m.SetReply(r)
		m.Authoritative, m.Truncated = true, true
		m.SetEdns0(1232, false)
		_ = w.WriteMsg(m)
		return
	}
	query, err := r.Pack() // the question as asked, its case included
	if err != nil {
		return
	}
	// Room is left for the OPT here and for the one Unbound writes to its client.
	b := build(query, 60000)
	b = append(b, 0, 0, byte(dns.TypeOPT), 0x04, 0xd0, 0, 0, 0, 0, 0, 0)
	binary.BigEndian.PutUint16(b[10:], 1) // one additional record
	_, _ = w.Write(b)
}

func startHeavy(t *testing.T, h heavy) {
	t.Helper()
	addr := net.JoinHostPort(rootAddr, "53")
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatalf("the lab root cannot bind udp %s: %v (scripts/unbound-lab.sh adds the address)", addr, err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		_ = pc.Close()
		t.Fatalf("the lab root cannot bind tcp %s: %v", addr, err)
	}
	started := make(chan struct{}, 2)
	us := &dns.Server{PacketConn: pc, Handler: h, NotifyStartedFunc: func() { started <- struct{}{} }}
	ts := &dns.Server{Listener: ln, Handler: h, NotifyStartedFunc: func() { started <- struct{}{} }}
	go func() { _ = us.ActivateAndServe() }()
	go func() { _ = ts.ActivateAndServe() }()
	for range 2 {
		select {
		case <-started:
		case <-time.After(5 * time.Second):
			t.Fatal("the lab root did not start")
		}
	}
	t.Cleanup(func() { _ = us.Shutdown(); _ = ts.Shutdown() })
}

// TestHostileReplyLab: a real Unbound relays the hostile bytes, and the node's
// udp client reads them at a bounded cost. Mutations it catches: the library's
// Unpack in the plain client (the addresses are read, at several times their
// size); HIP back in dns.TypeToRR (35 MB a reply); dnsproxy's client built for
// the udp kind again.
func TestHostileReplyLab(t *testing.T) {
	dir := t.TempDir()
	u, err := user.Current()
	if err != nil {
		t.Fatal(err)
	}
	p := labParams(t, Identified, dir, "identified", u.Username)
	name := wiretest.LongName()
	startHeavy(t, heavy{
		hostile: &hostile{zone: map[string]labAnswer{}, seen: map[string]map[string]bool{},
			which: func(int) string { return "identified" }},
		name: name,
	})

	anchor := &dns.DNSKEY{
		Hdr:       dns.RR_Header{Name: "invalid.", Rrtype: dns.TypeDNSKEY, Class: dns.ClassINET, Ttl: 3600},
		Flags:     257,
		Protocol:  3,
		Algorithm: dns.ECDSAP256SHA256,
	}
	if _, err := anchor.Generate(256); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "anchor.key"), []byte(anchor.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	hints := ". 3600000 IN NS A.ROOT-SERVERS.NET.\nA.ROOT-SERVERS.NET. 3600000 IN A " + rootAddr + "\n"
	if err := os.WriteFile(filepath.Join(dir, "root.hints"), []byte(hints), 0o600); err != nil {
		t.Fatal(err)
	}
	startUnbound(t, labBinary(t, dir), dir, "identified", p, nil)

	up, err := resolve.NewUpstream(resolve.Config{
		Kind: commonv1.UpstreamKind_UPSTREAM_KIND_UDP, Address: p.Listen.String(), Timeout: 15 * time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = up.Close() })

	// exchange gives the outcome of a second exchange and what it allocated in
	// the whole test process, the lab root included.
	exchange := func(qtype uint16) (resp *dns.Msg, used uint64, err error) {
		req := new(dns.Msg)
		req.SetQuestion(name, qtype)
		_, _ = up.Exchange(context.Background(), req)
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		resp, err = up.Exchange(context.Background(), req)
		runtime.ReadMemStats(&after)
		return resp, after.TotalAlloc - before.TotalAlloc, err
	}
	const ceiling = 8 << 20

	t.Run("HIP", func(t *testing.T) {
		resp, got, err := exchange(dns.TypeHIP)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("%d bytes a reply", got)
		if got > ceiling {
			t.Errorf("%d bytes allocated, ceiling %d", got, ceiling)
		}
		if len(resp.Answer) != 1 {
			t.Fatalf("%d records (rcode %s): Unbound did not relay the HIP record", len(resp.Answer), dns.RcodeToString[resp.Rcode])
		}
		// Byte for byte, pointers and all: what would cost 35 MB read as names.
		rr, ok := resp.Answer[0].(*dns.RFC3597)
		if !ok || !strings.HasPrefix(rr.Rdata, "00020000") || len(rr.Rdata) < 100_000 ||
			strings.Count(rr.Rdata[8:], "c00c")*4 != len(rr.Rdata)-8 {
			t.Fatalf("the HIP record came as %T, not as the authority's bytes", resp.Answer[0])
		}
	})

	t.Run("addresses", func(t *testing.T) {
		// The control: Unbound does relay the set, far over the budget of 1 MiB
		// of names (4 characters an octet of 255, so about 1030 records).
		c := &dns.Client{Net: "tcp", Timeout: 15 * time.Second}
		req := new(dns.Msg)
		req.SetQuestion(name, dns.TypeA)
		r, _, err := c.Exchange(req, p.Listen.String())
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Answer) < 1100 {
			t.Fatalf("Unbound relayed %d addresses (rcode %s): the lab shows nothing", len(r.Answer), dns.RcodeToString[r.Rcode])
		}
		_, got, err := exchange(dns.TypeA)
		t.Logf("%d bytes a reply", got)
		if !errors.Is(err, resolve.ErrBadReply) {
			t.Errorf("got %v, want ErrBadReply", err)
		}
		if got > ceiling {
			t.Errorf("%d bytes allocated, ceiling %d", got, ceiling)
		}
	})
}
