package dns

// T-526 across the pieces (p4b-proxy 15.2): the real Grants as the backend of the
// real link server, the real proxy in front of it, and a fake exit that counts what it
// is given. A Grant that must not be used (forged, or made before the name joined the
// never-proxied list, or while the node held no catalogue set) ends with the client
// closed, no dial of the exit and no byte at it; the control Grant opens the exit.
//
// The proxyRig below also lets a test cut the link or restart dns under the proxy
// (p4b_proxy_lab_test.go), and the fake exit speaks enough SOCKS5 to say which inbound
// was dialled and for which target (T-528).

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock/sockfake"
	"github.com/Kup1ng/CtrlZ-Node/internal/link"
	"github.com/Kup1ng/CtrlZ-Node/internal/proxy"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// exitMarker is the one byte the fake exit answers with once it has the client's first
// bytes. A client that reads it has been carried to the exit and back: that is what
// "opens" means here, not only that a dial was made.
const exitMarker = 'X'

// exitDial is one SOCKS leg the proxy opened: the inbound it dialled and the target
// it asked that inbound for.
type exitDial struct {
	socks  string // the inbound's ip:port (what DialTarget was given)
	target string // host:port of the SOCKS CONNECT: a name for the exit, a literal for the direct inbound
}

// fakeExit stands where the SOCKS inbounds of Xray would be: the proxy's dial of one is
// counted, every byte written to it is counted, and the legs are recorded.
type fakeExit struct {
	dials  atomic.Int64
	bytes  atomic.Int64
	closed atomic.Int64 // legs the proxy has closed

	mu   sync.Mutex
	recs []exitDial
}

func (x *fakeExit) dial(_ context.Context, addr string) (net.Conn, error) {
	x.dials.Add(1)
	a, b := net.Pipe()
	go x.serve(addr, b)
	return a, nil
}

// serve is the far end of one leg: the SOCKS5 greeting and CONNECT the proxy writes in
// one go, the success reply, then the client's first bytes, answered with exitMarker.
func (x *fakeExit) serve(socks string, b net.Conn) {
	defer x.closed.Add(1)
	defer b.Close()
	read := func(n int) ([]byte, bool) {
		buf := make([]byte, n)
		if _, err := io.ReadFull(b, buf); err != nil {
			return nil, false
		}
		x.bytes.Add(int64(n))
		return buf, true
	}
	h, ok := read(7) // 05 01 00 | 05 01 00 atyp
	if !ok {
		return
	}
	var host string
	switch h[6] {
	case 1:
		a, ok := read(4)
		if !ok {
			return
		}
		host = netip.AddrFrom4([4]byte(a)).String()
	case 4:
		a, ok := read(16)
		if !ok {
			return
		}
		host = netip.AddrFrom16([16]byte(a)).String()
	case 3:
		l, ok := read(1)
		if !ok {
			return
		}
		a, ok := read(int(l[0]))
		if !ok {
			return
		}
		host = string(a)
	default:
		return
	}
	p, ok := read(2)
	if !ok {
		return
	}
	port := int(p[0])<<8 | int(p[1])
	x.mu.Lock()
	x.recs = append(x.recs, exitDial{socks: socks, target: net.JoinHostPort(host, itoa(port))})
	x.mu.Unlock()
	if _, err := b.Write([]byte{5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	buf := make([]byte, 4096)
	first := true
	for {
		n, err := b.Read(buf)
		x.bytes.Add(int64(n))
		if first && n > 0 {
			first = false
			if _, werr := b.Write([]byte{exitMarker}); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

// mark and since read the recorded legs: a test notes the length before it connects
// and reads what came after.
func (x *fakeExit) mark() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return len(x.recs)
}

func (x *fakeExit) since(mark int) []exitDial {
	x.mu.Lock()
	defer x.mu.Unlock()
	return append([]exitDial(nil), x.recs[mark:]...)
}

type e2eListener struct {
	c    chan net.Conn
	done chan struct{}
	once sync.Once
}

func (l *e2eListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.c:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *e2eListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *e2eListener) Addr() net.Addr { return &net.UnixAddr{} }

func e2eClientHello(t *testing.T, name string) []byte {
	t.Helper()
	a, b := net.Pipe()
	go func() { _ = tls.Client(a, &tls.Config{ServerName: name, InsecureSkipVerify: true}).Handshake() }()
	buf := make([]byte, 16<<10)
	_ = b.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := b.Read(buf)
	if err != nil {
		t.Fatal(err)
	}
	_ = a.Close()
	_ = b.Close()
	return buf[:n]
}

// httpGet is the first request of a port 80 connection for a Host header.
func httpGet(host string) []byte {
	return []byte("GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: lab\r\n\r\n")
}

// proxyRig is the real proxy and the real link server around one Grants, with the means
// to cut the link and to put a new dns (a new Grants with an empty table) behind the
// same proxy, the way a restart of ctrlz-dns would.
type proxyRig struct {
	t    *testing.T
	w    *world
	exit *fakeExit

	mu    sync.Mutex
	g     *Grants
	ln    *e2eListener
	up    bool                    // DialLink hands out a link only while this is set
	cut   func()                  // closes both ends of the current link
	bound map[string]net.Listener // the newest listener of each port, "80" and "443"
	all   []net.Listener
}

func newProxyRig(t *testing.T, w *world, g *Grants, exit *fakeExit) *proxyRig {
	t.Helper()
	return newProxyRigWith(t, w, g, exit, func(*proxy.Options) {})
}

// newProxyRigWith is newProxyRig with the proxy's options changed by mod: a way to
// ctrlz-block, or real dials in place of the fake exit.
func newProxyRigWith(t *testing.T, w *world, g *Grants, exit *fakeExit, mod func(*proxy.Options)) *proxyRig {
	t.Helper()
	r := &proxyRig{t: t, w: w, exit: exit, up: true, bound: map[string]net.Listener{}, cut: func() {}}
	r.serve(g)
	t.Cleanup(func() {
		r.mu.Lock()
		ln := r.ln
		r.mu.Unlock()
		_ = ln.Close()
	})

	o := proxy.Options{
		DialLink: func(ctx context.Context) (net.Conn, error) {
			r.mu.Lock()
			defer r.mu.Unlock()
			if !r.up {
				return nil, errors.New("proxyRig: the link is down")
			}
			dnsEnd, proxyEnd := sockfake.LinkPair()
			r.cut = func() { _ = dnsEnd.Conn.Close(); _ = proxyEnd.Conn.Close() }
			select {
			case r.ln.c <- dnsEnd.Conn:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return proxyEnd.Conn, nil
		},
		// Nothing of most of these tests reaches ctrlz-block.
		DialServe:  func(context.Context) (net.Conn, error) { return nil, net.ErrClosed },
		DialTarget: exit.dial,
		Listen: func(addr string) (net.Listener, error) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err == nil {
				r.mu.Lock()
				r.bound[addr[strings.LastIndex(addr, ":")+1:]] = l
				r.all = append(r.all, l)
				r.mu.Unlock()
			}
			return l, err
		},
		Sys:   proxy.NewSys(),
		Retry: 20 * time.Millisecond,
	}
	mod(&o)
	p := proxy.New(o)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = p.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		r.mu.Lock()
		for _, l := range r.all {
			_ = l.Close()
		}
		r.mu.Unlock()
	})
	r.waitServing()
	return r
}

// serve puts g behind a new link server. The End of the Grants is the server's own,
// as the node wires it, so an end that dns decides reaches the proxy.
func (r *proxyRig) serve(g *Grants) {
	srv := link.New(link.Config{Backend: g, Get: sockfake.GetUID, ProxyUID: sockfake.UIDProxy, HelloWithin: 3 * time.Second})
	g.o.End = srv.End
	ln := &e2eListener{c: make(chan net.Conn, 4), done: make(chan struct{})}
	go func() { _ = srv.Serve(ln) }()
	r.mu.Lock()
	r.g, r.ln = g, ln
	r.mu.Unlock()
}

// addr is where the proxy listens for a logical port ("80" or "443"), empty while it
// does not.
func (r *proxyRig) addr(port string) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if l := r.bound[port]; l != nil {
		return l.Addr().String()
	}
	return ""
}

// waitServing waits until the proxy listens on both ports and dns knows it does.
func (r *proxyRig) waitServing() {
	r.t.Helper()
	r.mu.Lock()
	g := r.g
	r.mu.Unlock()
	for deadline := time.Now().Add(5 * time.Second); r.addr("80") == "" || r.addr("443") == "" || !g.Listening(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			r.t.Fatal("the proxy did not come up behind dns")
		}
	}
}

// cutLink drops the link and waits until the proxy has closed both listeners (5.1: a
// client then gets a refused connection and tries the other address). It fails when a
// connection to the old address is still accepted.
func (r *proxyRig) cutLink() {
	r.t.Helper()
	r.mu.Lock()
	r.up = false
	cut := r.cut
	old := []string{r.addrLocked("80"), r.addrLocked("443")}
	r.bound = map[string]net.Listener{}
	r.mu.Unlock()
	cut()
	for _, a := range old {
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			c, err := net.DialTimeout("tcp", a, time.Second)
			if err != nil {
				break
			}
			_ = c.Close()
			if time.Now().After(deadline) {
				r.t.Fatalf("the proxy still accepts at %s with its link cut", a)
			}
		}
	}
}

func (r *proxyRig) addrLocked(port string) string {
	if l := r.bound[port]; l != nil {
		return l.Addr().String()
	}
	return ""
}

// restoreLink lets the proxy reconnect to the same dns.
func (r *proxyRig) restoreLink() {
	r.mu.Lock()
	r.up = true
	r.mu.Unlock()
}

// restartDNS is a restart of ctrlz-dns: the link is cut, the Grants are a new table with
// nothing in it, and the proxy (and its open connections) is the same. The link is
// given back at once.
func (r *proxyRig) restartDNS() *Grants {
	r.t.Helper()
	r.cutLink()
	rec := &agentRec{}
	g := newGrants(r.w.h, ProxyOptions{Send: rec.send, Facts: func() ProxyFacts {
		return ProxyFacts{Self: [16]byte(storetest.NodeID(0)), ProxyBind: netip.MustParseAddr("127.0.0.1"), DNSBind: netip.MustParseAddr("127.0.0.2")}
	}})
	g.OnLocations(locs(true, "127.0.0.20:20001"))
	r.w.h.grants = g
	r.mu.Lock()
	old := r.ln
	r.mu.Unlock()
	_ = old.Close()
	r.serve(g)
	r.restoreLink()
	return g
}

// startProxy runs the real proxy against g over the fake socket and returns the
// address of its port 443.
func startProxy(t *testing.T, w *world, g *Grants, exit *fakeExit) string {
	t.Helper()
	return newProxyRig(t, w, g, exit).addr("443")
}

// refusedWith sends first to addr and asserts the proxy closes the connection without
// sending a byte (a refused verdict), and the exit saw nothing new.
func refusedWith(t *testing.T, addr string, exit *fakeExit, first []byte, name, why string) {
	t.Helper()
	dials, got := exit.dials.Load(), exit.bytes.Load()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(first); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := c.Read(make([]byte, 1))
	if n != 0 || !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) && !isReset(err) {
		t.Fatalf("%s (%s): the proxy did not close the connection with no byte: n=%d err=%v", name, why, n, err)
	}
	if exit.dials.Load() != dials || exit.bytes.Load() != got {
		t.Fatalf("%s (%s): the exit was dialled or given bytes", name, why)
	}
}

// closedWithNoByte is refusedWith for a TLS client of the name (port 443).
func closedWithNoByte(t *testing.T, addr string, exit *fakeExit, name, why string) {
	t.Helper()
	refusedWith(t, addr, exit, e2eClientHello(t, name), name, why)
}

// closedOnHTTP is refusedWith for a request with the Host header (port 80).
func closedOnHTTP(t *testing.T, addr string, exit *fakeExit, host, why string) {
	t.Helper()
	refusedWith(t, addr, exit, httpGet(host), host, why)
}

func isReset(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && !ne.Timeout()
}

// connectsToExit sends first to addr and waits for the fake exit's marker byte, which
// reaches the client only if the proxy dialled the exit, sent it the bytes and carried
// its answer back. The open connection is returned.
func connectsToExit(t *testing.T, addr string, first []byte, label string) net.Conn {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Write(first); err != nil {
		_ = c.Close()
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	if n, err := c.Read(b[:]); n != 1 || b[0] != exitMarker {
		_ = c.Close()
		t.Fatalf("%s: the control connection did not reach the exit and back: n=%d err=%v", label, n, err)
	}
	_ = c.SetReadDeadline(time.Time{})
	return c
}

// opensTheExit is the control: a Grant that stands makes the proxy dial the exit and
// carry the answer back.
func opensTheExit(t *testing.T, addr string, exit *fakeExit, name string) {
	t.Helper()
	connectsToExit(t, addr, e2eClientHello(t, name), name).Close()
}

// opensOnHTTP is opensTheExit for port 80.
func opensOnHTTP(t *testing.T, addr string, exit *fakeExit, host string) {
	t.Helper()
	connectsToExit(t, addr, httpGet(host), host).Close()
}

func TestForgedAndOldGrantsReachNoExitThroughTheRealProxy(t *testing.T) {
	w, g, _ := iranWorld(t, map[string][]string{"pub.example.com": {"93.184.216.34"}})
	var cur atomic.Pointer[sharedpolicy.CatalogSet]
	cur.Store(openFixtureSet(t))
	useSet(w, &cur)
	exit := &fakeExit{}
	addr := startProxy(t, w, g, exit)

	// The Grant of a real query, then the ones nobody asked DNS for.
	w.dot(epP1, "pub.example.com", dns.TypeA)
	g.waitWarm(t)
	opensTheExit(t, addr, exit, "pub.example.com")

	forged := []string{"www.bank.example", "shop.ir", "metadata.google.internal", "printer.lan", "intranet"}
	for _, n := range forged {
		g.plant(t, n, epP1, 5)
	}
	stopped := g.count("never_proxied")
	for _, n := range forged {
		closedWithNoByte(t, addr, exit, n, "forged Grant")
	}
	if g.count("never_proxied") <= stopped {
		t.Fatal("the name on the catalogue list was not stopped by the verdict's NeverProxied")
	}

	// The list changes after the Grant: the same connection that opened a moment ago is closed.
	cur.Store(neverSet(t, 2, "pub.example.com"))
	stopped = g.count("never_proxied")
	closedWithNoByte(t, addr, exit, "pub.example.com", "a name added to the list after the Grant")
	if g.count("never_proxied") <= stopped {
		t.Fatal("the old Grant was not stopped by the list")
	}
	// A node with no set (or a set with no list) closes everything.
	for label, s := range map[string]*sharedpolicy.CatalogSet{"no set": nil, "a set with no list": {Version: 3}} {
		cur.Store(s)
		closedWithNoByte(t, addr, exit, "pub.example.com", label)
	}
	// The list that does not hold the name is back, and the Grant still opens the exit: the
	// refusals above were the set's, not a lost Grant.
	cur.Store(openFixtureSet(t))
	opensTheExit(t, addr, exit, "pub.example.com")
}
