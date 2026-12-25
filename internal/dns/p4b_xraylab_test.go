//go:build ctrlz_xraylab

package dns

// The whole proxy path with nothing standing in for Xray (p4b-proxy 5, 7.4, 15.2, 15.3; T-055, T-528): a real
// DNS query makes the Grant, the real proxy (production dialers) asks the real Grants over the real link on a
// unix socket, and the SOCKS inbounds it dials are those of the pinned Xray that the real manager runs. The
// other p4b tests of this package replace those inbounds with a fake that answers for them.
//
// What is not production here: the ports the proxy binds (80 and 443 need a capability), the path of
// proxy.sock and the account dns accepts on it (this process's own), and no nftables.
// Without CTRLZ_XRAY_BIN the tests skip, and the xray-lab job fails on a skip.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/link"
	"github.com/Kup1ng/CtrlZ-Node/internal/proxy"
	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

// labProxy is the running proxy: where its two ports listen and which SOCKS inbounds it has dialled.
type labProxy struct {
	mu     sync.Mutex
	bound  map[string]string // logical port "80" or "443" to the address bound
	dialed []string
}

func (p *labProxy) addr(port string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bound[port]
}

// mark and since read the dials made after a point of the test.
func (p *labProxy) mark() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.dialed)
}

func (p *labProxy) since(mark int) []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.dialed[mark:])
}

// startLabProxy serves g on a unix socket and runs the proxy against it.
func startLabProxy(t *testing.T, g *Grants) *labProxy {
	t.Helper()
	// Not t.TempDir: the path of a unix socket must fit sun_path.
	dir, err := os.MkdirTemp("", "xlp")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	path := filepath.Join(dir, "proxy.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatalf("a unix socket cannot be made here: %v", err)
	}
	// Get is left nil: the real SO_PEERCRED, with the proxy running as this process.
	srv := link.New(link.Config{Backend: g, ProxyUID: uint32(os.Getuid()), HelloWithin: 3 * time.Second})
	g.o.End = srv.End
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = ln.Close() })

	lp := &labProxy{bound: map[string]string{}}
	o := proxy.ProductionOptions()
	o.DialLink = func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", path)
	}
	o.DialServe = func(context.Context) (net.Conn, error) { return nil, net.ErrClosed } // no block process here
	listen, dial := o.Listen, o.DialTarget
	o.Listen = func(addr string) (net.Listener, error) {
		l, err := listen("127.0.0.1:0")
		if err == nil {
			_, port, _ := net.SplitHostPort(addr)
			lp.mu.Lock()
			lp.bound[port] = l.Addr().String()
			lp.mu.Unlock()
		}
		return l, err
	}
	o.DialTarget = func(ctx context.Context, addr string) (net.Conn, error) {
		lp.mu.Lock()
		lp.dialed = append(lp.dialed, addr)
		lp.mu.Unlock()
		return dial(ctx, addr)
	}
	o.Retry = 20 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	p := proxy.New(o)
	go func() { _ = p.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return lp
}

// labPath joins the lab's Xray to the proxy world: the manager's own locations list is what the Grants build
// their targets from, with one config for each location asked for, each with an exit of its own. The test
// profiles redirect to location 5 (tenant 1) and 6 (tenant 2).
func labPath(t *testing.T, lab *xraylab.Lab, w *world, g *Grants, locations ...uint16) (*labProxy, []*xraylab.Exit) {
	t.Helper()
	lp := startLabProxy(t, g)
	lab.Pub.OnPublish(func(m *sock.Msg) { g.OnAgent(m) })
	lab.Start()
	var exits []*xraylab.Exit
	var configs []*hubv1.XrayConfig
	var frags []string
	for i, loc := range locations {
		e := xraylab.NewExit(t, fmt.Sprintf("exit%d", i+1))
		exits = append(exits, e)
		frags = append(frags, e.Fragment())
		configs = append(configs, xraylab.XC(byte(i+1), uint32(loc), 1, e.Fragment()))
	}
	lab.Config(configs...)
	for i := range configs {
		lab.WaitApplied(byte(i+1), frags[i])
		lab.WaitHealthy(byte(i + 1))
	}
	lab.Eventually("the Grants hold the lab's list and the proxy listens", func() bool {
		v := g.locs.Load()
		for _, loc := range locations {
			if !v.Healthy(loc) {
				return false
			}
		}
		return v.direct != "" && v.direct == lab.Pub.Last().Direct && lp.addr("80") != "" && lp.addr("443") != "" && g.Listening()
	})
	return lp, exits
}

// labCert is a self-signed certificate for the lab's sites and the pool that trusts it.
func labCert(t *testing.T, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "lab site"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: names,
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// labSite is a web server that counts its connections. It answers with how it was reached, so a client can
// tell that its own name arrived: the TLS server name on 443, the Host header on 80.
type labSite struct {
	addr  string
	conns atomic.Int64
}

// serveLabSite listens on addr; with a certificate it speaks TLS.
func serveLabSite(t *testing.T, addr string, cert *tls.Certificate) *labSite {
	t.Helper()
	ln, err := net.Listen("tcp4", addr)
	if err != nil {
		// Below 1024 the job must have lowered net.ipv4.ip_unprivileged_port_start.
		t.Fatalf("the lab site cannot listen on %s: %v", addr, err)
	}
	s := &labSite{addr: ln.Addr().String()}
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		ConnState: func(_ net.Conn, st http.ConnState) {
			if st == http.StateNew {
				s.conns.Add(1)
			}
		},
		Handler: http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			if r.TLS != nil {
				_, _ = io.WriteString(rw, "tls "+r.TLS.ServerName)
				return
			}
			_, _ = io.WriteString(rw, "http "+r.Host)
		}),
	}
	t.Cleanup(func() { _ = srv.Close() })
	if cert == nil {
		go func() { _ = srv.Serve(ln) }()
	} else {
		srv.TLSConfig = &tls.Config{Certificates: []tls.Certificate{*cert}, MinVersion: tls.VersionTLS12}
		go func() { _ = srv.ServeTLS(ln, "", "") }()
	}
	return s
}

// fetch is one request through the proxy for name: HTTPS with the name as SNI when roots is set, else plain
// HTTP with the name as Host. It returns the body of a 200.
func fetch(t *testing.T, addr, name string, roots *x509.CertPool) string {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
	c := raw
	if roots != nil {
		c = tls.Client(raw, &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS12})
	}
	if _, err := io.WriteString(c, "GET / HTTP/1.1\r\nHost: "+name+"\r\nConnection: close\r\n\r\n"); err != nil {
		t.Fatalf("%s: the request through the proxy failed: %v", name, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("%s: no response through the proxy: %v", name, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("%s: status %d, %v", name, resp.StatusCode, err)
	}
	return string(body)
}

// nothingThrough sends the first bytes a client of name would send and asserts that the proxy closes the
// connection having sent none back.
func nothingThrough(t *testing.T, addr string, first []byte, why string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(first); err != nil {
		t.Fatal(err)
	}
	// Longer than the 5 s the proxy gives a target for its first byte.
	_ = c.SetReadDeadline(time.Now().Add(15 * time.Second))
	n, err := c.Read(make([]byte, 1))
	var ne net.Error
	if n != 0 || err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("%s: the proxy did not close the connection with no byte: n=%d err=%v", why, n, err)
	}
}

// T-055: a client with the SNI, or the Host header, of a redirected name reaches the site through the proxy, a
// SOCKS inbound of Xray and the location's exit. With no Grant, and with a name the Grant was not made for,
// nothing reaches the site or an exit, although every exit would carry the connection there. A second
// tenant's name then leaves through the second tenant's location, from the same source address.
//
// Catches: a proxy that forwards without a verdict, or on the Grant of another name; a SOCKS dialogue that
// Xray does not accept; a target that is not the sniffed name; the locations list not reaching the Grants;
// one tenant's name leaving through the other tenant's location.
func TestXrayLabProxyReachesTheServerThroughXray(t *testing.T) {
	lab := xraylab.New(t, nil)
	const name, second, unknown = "pub.example.com", "pub3.example.com", "other.example.net"
	w, g, _ := openWorld(t, map[string][]string{name: {"93.184.216.34"}, second: {"93.184.216.35"}})
	lp, exits := labPath(t, lab, w, g, 5, 6)
	exit1, exit2 := exits[0], exits[1]

	cert, roots := labCert(t, name, second, unknown)
	secure := serveLabSite(t, "127.0.0.1:0", &cert)
	plain := serveLabSite(t, "127.0.0.1:0", nil)
	// Each exit resolves every one of the names to the lab sites: only the proxy path can stop them.
	for _, e := range exits {
		for _, n := range []string{name, second, unknown} {
			e.Route(net.JoinHostPort(n, "443"), secure.addr)
			e.Route(net.JoinHostPort(n, "80"), plain.addr)
		}
	}
	reachNothing := func(n, why string) {
		t.Helper()
		https, http := secure.conns.Load(), plain.conns.Load()
		nothingThrough(t, lp.addr("443"), e2eClientHello(t, n), why+", SNI "+n)
		nothingThrough(t, lp.addr("80"), httpGet(n), why+", Host "+n)
		if exit1.SawContaining(n) || exit2.SawContaining(n) || secure.conns.Load() != https || plain.conns.Load() != http {
			t.Fatalf("%s: %s reached an exit or the site: %v %v", why, n, exit1.Seen(), exit2.Seen())
		}
	}
	// opens fetches n over both ports and asserts that every dial of the proxy went to the inbound of
	// config number c.
	opens := func(n string, c byte) {
		t.Helper()
		mark := lp.mark()
		if got := fetch(t, lp.addr("443"), n, roots); got != "tls "+n {
			t.Fatalf("over 443 the site answered %q", got)
		}
		if got := fetch(t, lp.addr("80"), n, nil); got != "http "+n {
			t.Fatalf("over 80 the site answered %q", got)
		}
		if got := lp.since(mark); !slices.Equal(got, []string{lab.Socks(c), lab.Socks(c)}) {
			t.Fatalf("%s was dialled through %v, want the inbound %s", n, got, lab.Socks(c))
		}
	}
	asks := func(ep byte, n string) {
		t.Helper()
		if got := aAddrs(w.dot(ep, n, dns.TypeA).Msg); len(got) == 0 || got[0] != selfDNSIP {
			t.Fatalf("the redirected name %s did not get the node's address: %v", n, got)
		}
		g.waitWarm(t)
	}

	reachNothing(name, "before any DNS query, so no Grant")

	asks(epP1, name)
	opens(name, 1)
	// The exit was asked for the name (it resolves it), on the logical port.
	if !exit1.Saw(name+":443") || !exit1.Saw(name+":80") {
		t.Fatalf("the exit was not asked for the name on both ports: %v", exit1.Seen())
	}

	// The same source now has a Grant, for one name only.
	reachNothing(second, "a redirected name that was never asked")
	reachNothing(unknown, "a name the profile does not redirect")

	asks(epP2, second)
	opens(second, 2)
	if !exit2.Saw(second+":443") || exit1.SawContaining(second) || exit2.SawContaining(name) {
		t.Fatalf("a tenant's name left through the other location: %v %v", exit1.Seen(), exit2.Seen())
	}
}

// T-528: a name whose address is Iranian leaves through `direct` with that numeric address and opens; the
// location's exit sees nothing of it. A name whose address is another node's is Iranian and public, so dns
// sends it to `direct` too, and there the finalRules of the real Xray stop it: dns has no rule of its own for
// node addresses. The client is closed at once on both ports.
//
// Catches: a `direct` inbound that the proxy cannot use or that refuses public addresses; an Iranian address
// sent to the exit; node addresses missing from the finalRules that the manager renders; a block rule that
// keeps the refused connection open (over 443 the silence rule would close it after 5 s, over 80 nothing
// would for 30 to 90 s).
func TestXrayLabProxyDialsAnIranianAddressDirect(t *testing.T) {
	lab := xraylab.New(t, nil)
	iranian, node := xraylab.PublicAddrs(t)
	lab.Configure(func(o *xray.Options) { o.NodeAddrs = func() []netip.Addr { return []netip.Addr{node} } })
	const name, atNode = "ir.example.com", "pub2.example.com"
	w, g, _ := openWorld(t, map[string][]string{name: {iranian.String()}, atNode: {node.String()}})
	w.h.cfg.Geo = geoFn(func(a netip.Addr) [2]byte {
		if a == iranian || a == node {
			return iranIn
		}
		return [2]byte{}
	})
	lp, exits := labPath(t, lab, w, g, 5)
	exit := exits[0]

	cert, roots := labCert(t, name)
	// The sites listen on the ports the client used: `direct` dials the address on those.
	serveLabSite(t, netip.AddrPortFrom(iranian, 443).String(), &cert)
	serveLabSite(t, netip.AddrPortFrom(iranian, 80).String(), nil)
	nodeSecure := xraylab.NewSink(t, netip.AddrPortFrom(node, 443).String())
	nodePlain := xraylab.NewSink(t, netip.AddrPortFrom(node, 80).String())
	for _, n := range []string{name, atNode} {
		w.dot(epP1, n, dns.TypeA)
	}
	g.waitWarm(t)
	direct := lab.Pub.Last().Direct

	mark := lp.mark()
	if got := fetch(t, lp.addr("443"), name, roots); got != "tls "+name {
		t.Fatalf("over 443 the site answered %q", got)
	}
	if got := fetch(t, lp.addr("80"), name, nil); got != "http "+name {
		t.Fatalf("over 80 the site answered %q", got)
	}
	if got := lp.since(mark); !slices.Equal(got, []string{direct, direct}) {
		t.Fatalf("an Iranian address was dialled through %v, want the direct inbound %s", got, direct)
	}

	mark = lp.mark()
	// Under the 5 s of the proxy's silence rule: the close is Xray's refusal and not the proxy giving up.
	refusedAtOnce := func(port string, first []byte) {
		t.Helper()
		start := time.Now()
		nothingThrough(t, lp.addr(port), first, "a node's address over "+port)
		if d := time.Since(start); d > 4*time.Second {
			t.Fatalf("a node's address over %s: closed after %v, want at once", port, d)
		}
	}
	refusedAtOnce("443", e2eClientHello(t, atNode))
	refusedAtOnce("80", httpGet(atNode))
	// The proxy did ask `direct` for it, so it was not dns that stopped the connection.
	if got := lp.since(mark); !slices.Equal(got, []string{direct, direct}) {
		t.Fatalf("the node address was dialled through %v, want the direct inbound %s", got, direct)
	}
	if nodeSecure.Accepts() != 0 || nodePlain.Accepts() != 0 {
		t.Fatalf("direct connected to a node's address: %d and %d connections", nodeSecure.Accepts(), nodePlain.Accepts())
	}
	for _, s := range []string{name, atNode, iranian.String(), node.String()} {
		if exit.SawContaining(s) {
			t.Fatalf("the exit was asked for %s: %v", s, exit.Seen())
		}
	}
}
