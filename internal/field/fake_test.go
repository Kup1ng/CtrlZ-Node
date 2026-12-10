package field

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// The fake node: every service of a node on 127.0.0.x, so each part of the tool runs
// against something that answers, resets, stays silent or sends a byte back. DNS_IP is
// 127.0.0.1, PROXY_IP 127.0.0.2, FREE_IP 127.0.0.3 and the fallback 127.0.0.4.
const (
	fDNS      = "127.0.0.1"
	fProxy    = "127.0.0.2"
	fFree     = "127.0.0.3"
	fFallback = "127.0.0.4"

	// Endpoint data the report must never hold.
	fDoH  = "ab12cd34ef56.dns.fieldtest.invalid"
	fDoT  = "ab12cd34ef56-client.dns.fieldtest.invalid"
	fDoQ  = "ab12cd34ef56.dns.fieldtest.invalid"
	fPath = "/dns-query/tok9z8y7x6w5v4u3"
)

type fake struct {
	t          *testing.T
	ports      Ports
	cert       tls.Certificate
	pool       *x509.CertPool
	done       chan struct{}
	closers    []func()
	proxyClose func()

	mu       sync.Mutex
	redirect map[string]bool   // names whose answer is PROXY_IP
	inject   map[string]string // names answered with a made-up address
	proxy    map[string]string // SNI or Host to behaviour: ok, reset, silent, leak, alert

	refusePlain atomic.Bool // Plain DNS on DNS_IP answers REFUSED (an unclaimed line)
	held        atomic.Bool // the primary stops answering: the failover hold

	hello atomic.Int32 // ClientHellos the proxy saw
	tlsOK atomic.Int32
}

func testCert(t *testing.T, names []string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "field test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true, DNSNames: names,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k, Leaf: leaf}, pool
}

// handed out keeps freePort from returning one port twice in the process: the listeners it
// found free are closed before the next is asked for, so the OS may offer the same port again.
var (
	handedMu sync.Mutex
	handed   = map[int]bool{}
)

// freePort finds a port that is free for TCP and UDP on every address of the fake node. The
// fake binds the same port on 127.0.0.1 to 127.0.0.4 (the proxy on .2), and a port that was
// free on 127.0.0.1 alone was found taken on 127.0.0.2 in CI, where other test processes run
// beside this one and their sockets (an ephemeral source port on that address) hold ports of
// the same range.
func freePort(t *testing.T) int {
	t.Helper()
	hosts := []string{fDNS, fProxy, fFree, fFallback}
	for i := 0; i < 200; i++ {
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		port := pc.LocalAddr().(*net.UDPAddr).Port
		pc.Close()
		handedMu.Lock()
		taken := handed[port]
		handedMu.Unlock()
		if taken {
			continue
		}
		var held []io.Closer
		ok := true
		for _, h := range hosts {
			a := net.JoinHostPort(h, strconv.Itoa(port))
			l, err := net.Listen("tcp", a)
			if err != nil {
				ok = false
				break
			}
			held = append(held, l)
			u, err := net.ListenPacket("udp", a)
			if err != nil {
				ok = false
				break
			}
			held = append(held, u)
		}
		for _, c := range held {
			c.Close()
		}
		if ok {
			handedMu.Lock()
			handed[port] = true
			handedMu.Unlock()
			return port
		}
	}
	t.Fatal("no free port")
	return 0
}

func newFake(t *testing.T, names ...string) *fake {
	t.Helper()
	all := append([]string{fDoH, fDoT, fDoQ, DefaultNoGrantName, "exit-ok.example.com", "exit-leak.example.com"}, names...)
	f := &fake{t: t, done: make(chan struct{}), redirect: map[string]bool{}, inject: map[string]string{}, proxy: map[string]string{}}
	f.cert, f.pool = testCert(t, all)
	f.ports = Ports{Plain: freePort(t), DoT: freePort(t), DoH: freePort(t), DoQ: freePort(t), DoH3: freePort(t),
		ProxyHTTP: freePort(t), ProxyTLS: freePort(t), ProxyQUIC: freePort(t)}
	// Registered first: a listener that fails to open ends the test with Fatal, and the ones
	// opened before it must still be closed.
	t.Cleanup(f.close)
	f.startDNS(fDNS, false)
	f.startDNS(fFallback, false)
	f.startDNS(fFree, true)
	f.startProxy()
	return f
}

func (f *fake) close() {
	close(f.done)
	for _, c := range f.closers {
		c()
	}
}

func (f *fake) setProxy(name, behaviour string) {
	f.mu.Lock()
	f.proxy[name] = behaviour
	f.mu.Unlock()
}

func (f *fake) behaviour(name string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if b, ok := f.proxy[name]; ok {
		return b
	}
	return "reset"
}

func (f *fake) redirectNames(names ...string) {
	f.mu.Lock()
	for _, n := range names {
		f.redirect[n] = true
	}
	f.mu.Unlock()
}

// answer is the one DNS logic every protocol shares. plainOnDNS marks Plain DNS on
// DNS_IP, which refuses an unclaimed line.
func (f *fake) answer(m *dns.Msg, ip string, plainOnDNS bool) *dns.Msg {
	r := new(dns.Msg)
	r.SetReply(m)
	if plainOnDNS && f.refusePlain.Load() {
		r.Rcode = dns.RcodeRefused
		return r
	}
	name := strings.TrimSuffix(strings.ToLower(m.Question[0].Name), ".")
	addr := "93.184.216.34"
	f.mu.Lock()
	switch {
	case f.redirect[name]:
		addr = fProxy
	case f.inject[name] != "":
		addr = f.inject[name]
	case name == fDoH:
		addr = ip
	}
	f.mu.Unlock()
	r.Answer = append(r.Answer, &dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP(addr)})
	return r
}

// stall holds a request of the primary while it is held, until the test ends.
func (f *fake) stall(ip string) {
	if ip == fDNS && f.held.Load() {
		<-f.done
	}
}

func (f *fake) startDNS(ip string, plainOnly bool) {
	t := f.t
	h := func(plain bool) dns.HandlerFunc {
		return func(w dns.ResponseWriter, m *dns.Msg) {
			f.stall(ip)
			_ = w.WriteMsg(f.answer(m, ip, plain && ip == fDNS))
		}
	}
	addr := func(p int) string { return net.JoinHostPort(ip, strconv.Itoa(p)) }
	pc, err := net.ListenPacket("udp", addr(f.ports.Plain))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr(f.ports.Plain))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []*dns.Server{{PacketConn: pc, Handler: h(true)}, {Listener: ln, Handler: h(true)}} {
		go s.ActivateAndServe()
		f.closers = append(f.closers, func() { _ = s.Shutdown() })
	}
	if plainOnly {
		return
	}
	// DoT
	tl, err := tls.Listen("tcp", addr(f.ports.DoT), &tls.Config{Certificates: []tls.Certificate{f.cert}})
	if err != nil {
		t.Fatal(err)
	}
	ds := &dns.Server{Listener: tl, Handler: h(false)}
	go ds.ActivateAndServe()
	f.closers = append(f.closers, func() { _ = ds.Shutdown() })

	// DoH over TCP (HTTP/2)
	mux := http.NewServeMux()
	mux.HandleFunc("/", f.dohHandler(ip))
	hl, err := net.Listen("tcp", addr(f.ports.DoH))
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: mux, TLSConfig: &tls.Config{Certificates: []tls.Certificate{f.cert}}}
	go hs.ServeTLS(hl, "", "")
	f.closers = append(f.closers, func() { _ = hs.Close() })

	// DoH3
	h3pc, err := net.ListenPacket("udp", addr(f.ports.DoH3))
	if err != nil {
		t.Fatal(err)
	}
	h3 := &http3.Server{Handler: mux, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{f.cert}})}
	go h3.Serve(h3pc)
	f.closers = append(f.closers, func() { _ = h3.Close(); _ = h3pc.Close() })

	// DoQ
	ql, err := quic.ListenAddr(addr(f.ports.DoQ), &tls.Config{Certificates: []tls.Certificate{f.cert}, NextProtos: []string{"doq"}}, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	f.closers = append(f.closers, func() { cancel(); _ = ql.Close() })
	go func() {
		for {
			c, err := ql.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					s, err := c.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						f.stall(ip)
						b, err := io.ReadAll(s)
						if err != nil || len(b) < 2 {
							return
						}
						m := new(dns.Msg)
						if m.Unpack(b[2:]) != nil {
							return
						}
						out, _ := f.answer(m, ip, false).Pack()
						_, _ = s.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
						_ = s.Close()
					}()
				}
			}()
		}
	}()
}

func (f *fake) dohHandler(ip string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		f.stall(ip)
		if r.URL.Path != fPath {
			http.NotFound(w, r)
			return
		}
		b, _ := io.ReadAll(r.Body)
		m := new(dns.Msg)
		if m.Unpack(b) != nil {
			http.Error(w, "bad", 400)
			return
		}
		out, _ := f.answer(m, ip, false).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}
}

func (f *fake) startProxy() {
	t := f.t
	tl, err := net.Listen("tcp", net.JoinHostPort(fProxy, strconv.Itoa(f.ports.ProxyTLS)))
	if err != nil {
		t.Fatal(err)
	}
	hl, err := net.Listen("tcp", net.JoinHostPort(fProxy, strconv.Itoa(f.ports.ProxyHTTP)))
	if err != nil {
		t.Fatal(err)
	}
	f.proxyClose = func() { _ = tl.Close(); _ = hl.Close() }
	f.closers = append(f.closers, f.proxyClose)
	go f.acceptLoop(tl, f.serveTLS)
	go f.acceptLoop(hl, f.serveHTTP)
}

func (f *fake) acceptLoop(l net.Listener, serve func(net.Conn)) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go serve(c)
	}
}

func rst(c net.Conn) {
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetLinger(0)
	}
	_ = c.Close()
}

func (f *fake) serveTLS(c net.Conn) {
	defer c.Close()
	cfg := &tls.Config{GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
		f.hello.Add(1)
		switch f.behaviour(hi.ServerName) {
		case "reset":
			rst(hi.Conn)
			return nil, io.EOF
		case "silent":
			<-f.done
			return nil, io.EOF
		case "alert":
			return nil, io.ErrUnexpectedEOF
		}
		return &tls.Config{Certificates: []tls.Certificate{f.cert}}, nil
	}}
	tc := tls.Server(c, cfg)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if tc.Handshake() == nil {
		f.tlsOK.Add(1)
	}
}

func (f *fake) serveHTTP(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 2048)
	n, _ := c.Read(buf)
	host := ""
	for _, l := range strings.Split(string(buf[:n]), "\r\n") {
		if v, ok := strings.CutPrefix(l, "Host: "); ok {
			host = v
		}
	}
	if f.behaviour(host) == "leak" {
		_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nhi"))
	}
}

// config is a Config for the fake: short timeouts, no system resolver.
func (f *fake) config() *Config {
	c := &Config{
		DNSIP: netip.MustParseAddr(fDNS), ProxyIP: netip.MustParseAddr(fProxy),
		DoHName: fDoH, DoTName: fDoT, DoQName: fDoQ, DoHPath: fPath,
		Ports: f.ports, RootCAs: f.pool, Timeout: 700 * time.Millisecond,
		Parallel: 4, Repeat: 2, NoSysResolvers: true,
		TTLStep: 100 * time.Millisecond, TTLWindow: 200 * time.Millisecond,
		FailoverLead: 600 * time.Millisecond, FailoverDuration: 2500 * time.Millisecond,
		Log: io.Discard,
	}
	c.WithDefaults()
	c.Lookup = func(ctx context.Context, name string) ([]netip.Addr, error) {
		// Every Endpoint host name (DoH, DoT and DoQ may differ) resolves to the
		// primary, and to the fallback while it is held: a reconnecting client of
		// any protocol looks up its own host name.
		if name == fDoH || name == fDoT || name == fDoQ {
			if f.held.Load() {
				return []netip.Addr{netip.MustParseAddr(fFallback)}, nil
			}
			return []netip.Addr{netip.MustParseAddr(fDNS)}, nil
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		if a := f.inject[name]; a != "" {
			return []netip.Addr{netip.MustParseAddr(a)}, nil
		}
		return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
	}
	return c
}
