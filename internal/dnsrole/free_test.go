package dnsrole

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// freeBase is the config of the DNS_IP server a freeListeners copies: a handler that
// says whether the query reached a Free listener (REFUSED when it did not).
func freeBase(port int) listen.Config {
	return listen.Config{
		Ports: listen.Ports{DNS: uint16(port), TLS: uint16(port + 1), HTTPS: uint16(port + 2)},
		Handler: listen.HandlerFunc(func(_ context.Context, r *listen.Request) listen.Reply {
			m := new(dns.Msg)
			m.SetReply(r.Msg)
			if r.Free {
				m.Rcode = dns.RcodeSuccess
			} else {
				m.Rcode = dns.RcodeRefused
			}
			return listen.Reply{Msg: m}
		}),
	}
}

func askAt(addr string, tcp bool) (*dns.Msg, error) {
	c := &dns.Client{Timeout: 2 * time.Second}
	if tcp {
		c.Net = "tcp"
	}
	q := new(dns.Msg)
	q.SetQuestion("free.example.org.", dns.TypeA)
	r, _, err := c.Exchange(q, addr)
	return r, err
}

func dead(addr string) bool {
	_, err := askAt(addr, true)
	return err != nil
}

// The FREE_IP listeners open from a NodeConfig, serve Plain UDP and TCP with every request
// marked Free, move to a new address without touching anything else, close when the
// address is cleared, and open nothing on the encrypted ports (SC 5.2b, On FREE_IP).
func TestFreeListenersOpenMoveAndClose(t *testing.T) {
	port, _, _ := freePorts(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	f := newFreeListeners(ctx, freeBase(port), nil, nil)
	defer f.Close()

	a1, a2 := "127.0.0.2", "127.0.0.3"
	hp := func(ip string, p int) string { return net.JoinHostPort(ip, strconv.Itoa(p)) }

	f.Set(netip.MustParseAddr(a1))
	for _, tcp := range []bool{false, true} {
		r, err := askAt(hp(a1, port), tcp)
		if err != nil || r.Rcode != dns.RcodeSuccess {
			t.Fatalf("tcp=%v: %v %v", tcp, r, err)
		}
	}
	// Nothing else listens there: no DoT, no DoH.
	if !dead(hp(a1, port+1)) || !dead(hp(a1, port+2)) {
		t.Fatal("a FREE_IP listener answered on an encrypted port")
	}

	f.Set(netip.MustParseAddr(a2)) // a moved address
	if !dead(hp(a1, port)) {
		t.Fatal("the old FREE_IP still answers")
	}
	if r, err := askAt(hp(a2, port), true); err != nil || r.Rcode != dns.RcodeSuccess {
		t.Fatalf("the new FREE_IP: %v %v", r, err)
	}

	f.Set(netip.Addr{}) // cleared
	if !dead(hp(a2, port)) {
		t.Fatal("a cleared FREE_IP still answers")
	}
}

// A free bind that fails (the address is not on the host) closes only the free listeners:
// the DNS_IP server of the same config keeps serving, the failure is reported, and the
// next Set (a NodeConfig) tries again.
func TestAFailedFreeBindLeavesDNSIPServing(t *testing.T) {
	port, _, _ := freePorts(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	base := freeBase(port)
	base.Bind = netip.MustParseAddr("127.0.0.1")
	base.Transports = []listen.Transport{listen.UDP, listen.TCP}
	set, err := limits.NewSet(limits.Default())
	if err != nil {
		t.Fatal(err)
	}
	base.Limits = set
	dnsSrv, err := listen.Start(ctx, base)
	if err != nil {
		t.Skip(err)
	}
	defer dnsSrv.Close()

	sink := newSink(func(*sock.Msg) bool { return true })
	f := newFreeListeners(ctx, base, sink, nil)
	defer f.Close()
	// 192.0.2.1 is not an address of this host.
	f.Set(netip.MustParseAddr("192.0.2.1"))
	sink.mu.Lock()
	failed := sink.freeBindFailed
	sink.mu.Unlock()
	if !failed {
		t.Fatal("a bind that failed was not reported")
	}
	if r, err := askAt(net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), true); err != nil || r.Rcode != dns.RcodeRefused {
		t.Fatalf("DNS_IP stopped serving: %v %v", r, err)
	}
	// The next NodeConfig brings a good address: it opens and the report is cleared.
	f.Set(netip.MustParseAddr("127.0.0.2"))
	sink.mu.Lock()
	still := sink.freeBindFailed
	sink.mu.Unlock()
	if still {
		t.Fatal("the failure report was not cleared by a bind that worked")
	}
	if r, err := askAt(net.JoinHostPort("127.0.0.2", strconv.Itoa(port)), false); err != nil || r.Rcode != dns.RcodeSuccess {
		t.Fatalf("the free listener after the retry: %v %v", r, err)
	}
}
