//go:build ctrlz_xraylab

package xraylab

// The far ends of the lab's `direct` cases (T-057, T-528): a listener that counts what reaches it, a SOCKS
// client for an inbound, a resolver that stands where the identified Unbound does, and the addresses of the
// host the cases need.

import (
	"bytes"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// Sink is a listener that greets whoever connects and counts it. "Nothing reached the target" is then two
// numbers and one missing greeting, not the absence of a log line.
type Sink struct {
	Addr netip.AddrPort
	// Banner is what this sink says first. It names the address, so that a client that read a greeting can be
	// told which sink it was connected to.
	Banner string

	accepts, received atomic.Int64
}

// NewSink listens on addr ("127.0.0.1:0") and closes with the test.
func NewSink(t testing.TB, addr string) *Sink {
	t.Helper()
	s, err := listenSink(t, addr)
	if err != nil {
		t.Fatalf("a listener for the lab: %v", err)
	}
	return s
}

// NewSinkPair listens with two sinks on the same port of two addresses: the two answers of a rebinding name.
func NewSinkPair(t testing.TB, a, b netip.Addr) (*Sink, *Sink) {
	t.Helper()
	var err error
	for range 32 {
		first := NewSink(t, netip.AddrPortFrom(a, 0).String())
		var second *Sink
		if second, err = listenSink(t, netip.AddrPortFrom(b, first.Addr.Port()).String()); err == nil {
			return first, second
		}
	}
	t.Fatalf("no port is free on both addresses: %v", err)
	return nil, nil
}

func listenSink(t testing.TB, addr string) (*Sink, error) {
	ln, err := net.Listen("tcp", addr) // the address picks the family: [::1]:0 is an IPv6 sink
	if err != nil {
		return nil, err
	}
	ap := netip.MustParseAddrPort(ln.Addr().String())
	s := &Sink{Addr: ap, Banner: "sink " + ap.String() + "\n"}
	var mu sync.Mutex
	var conns []net.Conn
	t.Cleanup(func() {
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.accepts.Add(1)
			mu.Lock()
			conns = append(conns, c)
			mu.Unlock()
			go func() {
				defer c.Close()
				if _, err := c.Write([]byte(s.Banner)); err != nil {
					return
				}
				buf := make([]byte, 4096)
				for {
					n, err := c.Read(buf)
					s.received.Add(int64(n))
					if err != nil {
						return
					}
				}
			}()
		}
	}()
	return s, nil
}

// Accepts is how many connections reached the sink.
func (s *Sink) Accepts() int64 { return s.accepts.Load() }

// Received is how many bytes reached it.
func (s *Sink) Received() int64 { return s.received.Load() }

// Connect asks the SOCKS inbound at socks for host:port, as the proxy does: greeting and CONNECT in one write,
// a name as a name. Xray answers success before it has judged or dialled the target, so a nil error says only
// that the inbound took the request.
func Connect(socks, host string, port uint16) (net.Conn, error) {
	c, err := net.DialTimeout("tcp", socks, 5*time.Second)
	if err != nil {
		return nil, err
	}
	req := []byte{5, 1, 0, 5, 1, 0}
	// A literal goes as its family's address type, as a client's would; sent as a name, an IPv6 literal would
	// be judged on another path of Xray than the one under test.
	switch ip, err := netip.ParseAddr(host); {
	case err != nil:
		req = append(append(req, 3, byte(len(host))), host...)
	case ip.Is4():
		a := ip.As4()
		req = append(append(req, 1), a[:]...)
	default:
		a := ip.As16()
		req = append(append(req, 4), a[:]...)
	}
	req = append(req, byte(port>>8), byte(port))
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	// The method reply, the CONNECT reply and an IPv4 bound address: what a SOCKS inbound on IPv4 answers,
	// whatever the family of the target.
	var rep [12]byte
	_, err = c.Write(req)
	if err == nil {
		_, err = io.ReadFull(c, rep[:])
	}
	if err == nil && !bytes.Equal(rep[:6], []byte{5, 0, 5, 0, 0, 1}) {
		err = errors.New("xraylab: the inbound refused the CONNECT")
	}
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	_ = c.SetDeadline(time.Time{})
	return c, nil
}

// Talk connects through socks to host:port, sends a few bytes and returns whatever came back within wait, up
// to one greeting of a Sink. The error is of the CONNECT alone: an inbound that is not there must not read as a
// refused target.
func Talk(socks, host string, port uint16, wait time.Duration) (string, error) {
	c, err := Connect(socks, host, port)
	if err != nil {
		return "", err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(wait))
	if _, err := c.Write([]byte("ping\n")); err != nil {
		return "", nil
	}
	var got []byte
	buf := make([]byte, 256)
	for !bytes.HasSuffix(got, []byte("\n")) {
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			break
		}
	}
	return string(got), nil
}

// Resolver stands where the identified Unbound does for Xray (`tcp+local`, TCP only). A name with several
// addresses answers them in turn, one a query, with the shortest TTL: that is a rebinding name.
type Resolver struct {
	addr string

	mu    sync.Mutex
	names map[string][]netip.Addr
	given map[string][]netip.Addr
}

// NewResolver listens on loopback and closes with the test.
func NewResolver(t testing.TB) *Resolver {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &Resolver{addr: ln.Addr().String(), names: map[string][]netip.Addr{}, given: map[string][]netip.Addr{}}
	started := make(chan struct{})
	srv := &dns.Server{Listener: ln, Handler: r, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return r
}

// Addr is ip:port, the form of xray.Options.Unbound.
func (r *Resolver) Addr() string { return r.addr }

// Set gives a name its IPv4 answers.
func (r *Resolver) Set(name string, addrs ...netip.Addr) {
	r.mu.Lock()
	r.names[dns.Fqdn(name)] = addrs
	r.mu.Unlock()
}

// Given lists the addresses answered for a name so far, in order.
func (r *Resolver) Given(name string) []netip.Addr {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]netip.Addr(nil), r.given[dns.Fqdn(name)]...)
}

// ServeDNS implements dns.Handler.
func (r *Resolver) ServeDNS(w dns.ResponseWriter, q *dns.Msg) {
	m := new(dns.Msg)
	m.SetReply(q)
	if len(q.Question) == 1 {
		name := strings.ToLower(q.Question[0].Name)
		r.mu.Lock()
		all, ok := r.names[name]
		switch {
		case !ok:
			m.Rcode = dns.RcodeNameError
		case q.Question[0].Qtype == dns.TypeA:
			a := all[len(r.given[name])%len(all)]
			r.given[name] = append(r.given[name], a)
			m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA,
				Class: dns.ClassINET, Ttl: 1}, A: a.AsSlice()})
		}
		r.mu.Unlock()
	}
	_ = w.WriteMsg(m)
}

// EnvPublicAddrs names two public IPv4 addresses, comma separated, that the xray-lab job has put on lo. The
// cases where `direct` must dial need an address that finalRules allow, and every address a runner has by
// itself is private or loopback.
const EnvPublicAddrs = "CTRLZ_LAB_PUBLIC_ADDRS"

// PublicAddrs returns the two addresses of EnvPublicAddrs, or skips the test when it is unset (the job fails
// on a skip). A value that cannot serve fails the test.
func PublicAddrs(t testing.TB) (netip.Addr, netip.Addr) {
	t.Helper()
	v := os.Getenv(EnvPublicAddrs)
	if v == "" {
		t.Skipf("%s names no address on lo: this test runs only in the xray-lab job", EnvPublicAddrs)
	}
	var out []netip.Addr
	for _, s := range strings.Split(v, ",") {
		a, err := netip.ParseAddr(strings.TrimSpace(s))
		if err != nil || !a.Is4() || a.IsPrivate() || a.IsLoopback() || !a.IsGlobalUnicast() {
			t.Fatalf("%s: %q is not a public IPv4 address", EnvPublicAddrs, s)
		}
		ln, err := net.Listen("tcp4", netip.AddrPortFrom(a, 0).String())
		if err != nil {
			t.Fatalf("%s: %s is not an address of this host: %v", EnvPublicAddrs, a, err)
		}
		_ = ln.Close()
		out = append(out, a)
	}
	if len(out) != 2 || out[0] == out[1] {
		t.Fatalf("%s must name two different addresses", EnvPublicAddrs)
	}
	return out[0], out[1]
}

// EnvPublicAddr6 names one public IPv6 address that the xray-lab job has put on lo. ::1 and the other
// non-public ranges stay in finalRules even without ::/0 (nets.NonPublic), so only an address outside all of
// them shows that the whole family is refused.
const EnvPublicAddr6 = "CTRLZ_LAB_PUBLIC_ADDR6"

// PublicAddr6 returns the address of EnvPublicAddr6, or skips the test when it is unset (the job fails on a
// skip). A value that cannot serve fails the test.
func PublicAddr6(t testing.TB) netip.Addr {
	t.Helper()
	v := os.Getenv(EnvPublicAddr6)
	if v == "" {
		t.Skipf("%s names no address on lo: this test runs only in the xray-lab job", EnvPublicAddr6)
	}
	a, err := netip.ParseAddr(strings.TrimSpace(v))
	if err != nil || !a.Is6() || a.Is4In6() || a.IsPrivate() || a.IsLoopback() || !a.IsGlobalUnicast() {
		t.Fatalf("%s: %q is not a public IPv6 address", EnvPublicAddr6, v)
	}
	ln, err := net.Listen("tcp", netip.AddrPortFrom(a, 0).String())
	if err != nil {
		t.Fatalf("%s: %s is not an address of this host: %v", EnvPublicAddr6, a, err)
	}
	_ = ln.Close()
	return a
}

// PrivateAddr is a private IPv4 address of this host that is not loopback, for the "private network" half of
// T-057. A runner always has one; a host with none fails, so the case is never dropped in silence.
func PrivateAddr(t testing.TB) netip.Addr {
	t.Helper()
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range ifs {
		if i.Flags&net.FlagUp == 0 || i.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := i.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			p, err := netip.ParsePrefix(a.String())
			if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() {
				continue
			}
			ln, err := net.Listen("tcp4", netip.AddrPortFrom(p.Addr(), 0).String())
			if err != nil {
				continue
			}
			_ = ln.Close()
			return p.Addr()
		}
	}
	t.Fatal("this host has no private IPv4 address but loopback")
	return netip.Addr{}
}
