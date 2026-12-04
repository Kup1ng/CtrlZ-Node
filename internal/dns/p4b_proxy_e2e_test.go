package dns

// T-526 across the pieces (p4b-proxy 15.2): the real Grants as the backend of the
// real link server, the real proxy in front of it, and a fake exit that counts what it
// is given. A Grant that must not be used (forged, or made before the name joined the
// never-proxied list, or while the node held no catalogue set) ends with the client
// closed, no dial of the exit and no byte at it; the control Grant opens the exit.

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock/sockfake"
	"github.com/Kup1ng/CtrlZ-Node/internal/link"
	"github.com/Kup1ng/CtrlZ-Node/internal/proxy"
)

// fakeExit stands where a SOCKS inbound of Xray would be: the proxy's dial of it
// is counted, and so is every byte written to it.
type fakeExit struct {
	dials atomic.Int64
	bytes atomic.Int64
}

func (x *fakeExit) dial(context.Context, string) (net.Conn, error) {
	x.dials.Add(1)
	a, b := net.Pipe()
	go func() {
		buf := make([]byte, 512)
		for {
			n, err := b.Read(buf)
			x.bytes.Add(int64(n))
			if err != nil {
				return
			}
		}
	}()
	return a, nil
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

// startProxy runs the real proxy against g over the fake socket and returns the
// address of its port 443.
func startProxy(t *testing.T, g *Grants, exit *fakeExit) string {
	t.Helper()
	srv := link.New(link.Config{Backend: g, Get: sockfake.GetUID, ProxyUID: sockfake.UIDProxy, HelloWithin: 3 * time.Second})
	ln := &e2eListener{c: make(chan net.Conn, 4), done: make(chan struct{})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = ln.Close() })

	var lmu sync.Mutex
	var listeners []net.Listener
	dnsEnd, proxyEnd := sockfake.LinkPair()
	dialed := make(chan struct{}, 1)
	p := proxy.New(proxy.Options{
		DialLink: func(ctx context.Context) (net.Conn, error) {
			select {
			case dialed <- struct{}{}:
				ln.c <- dnsEnd.Conn
				return proxyEnd.Conn, nil
			default:
				<-ctx.Done()
				return nil, ctx.Err()
			}
		},
		DialServe:  func(context.Context) (net.Conn, error) { return nil, net.ErrClosed },
		DialTarget: exit.dial,
		Listen: func(string) (net.Listener, error) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err == nil {
				lmu.Lock()
				listeners = append(listeners, l)
				lmu.Unlock()
			}
			return l, err
		},
		Sys:   proxy.NewSys(),
		Retry: 20 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = p.Run(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		<-done
		lmu.Lock()
		for _, l := range listeners {
			_ = l.Close()
		}
		lmu.Unlock()
	})
	var addr string
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline) && addr == ""; time.Sleep(10 * time.Millisecond) {
		lmu.Lock()
		if len(listeners) > 1 {
			addr = listeners[1].Addr().String() // [0] is port 80, [1] port 443
		}
		lmu.Unlock()
	}
	if addr == "" {
		t.Fatal("the proxy never listened")
	}
	for deadline := time.Now().Add(5 * time.Second); !g.Listening(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("dns never learned that the proxy listens")
		}
	}
	return addr
}

// closedWithNoByte connects as a client of the name and asserts the proxy closes the
// connection without sending a byte (a refused verdict), and the exit saw nothing new.
func closedWithNoByte(t *testing.T, addr string, exit *fakeExit, name, why string) {
	t.Helper()
	dials, got := exit.dials.Load(), exit.bytes.Load()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(e2eClientHello(t, name)); err != nil {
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

func isReset(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && !ne.Timeout()
}

// opensTheExit is the control: a Grant that stands makes the proxy dial the exit and
// write to it (the SOCKS greeting).
func opensTheExit(t *testing.T, addr string, exit *fakeExit, name string) {
	t.Helper()
	dials := exit.dials.Load()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write(e2eClientHello(t, name)); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); exit.dials.Load() == dials || exit.bytes.Load() == 0; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: the control connection did not reach the exit (dials %d, bytes %d)", name, exit.dials.Load()-dials, exit.bytes.Load())
		}
	}
}

func TestForgedAndOldGrantsReachNoExitThroughTheRealProxy(t *testing.T) {
	w, g, _ := iranWorld(t, map[string][]string{"pub.example.com": {"93.184.216.34"}})
	var cur atomic.Pointer[sharedpolicy.CatalogSet]
	cur.Store(openFixtureSet(t))
	useSet(w, &cur)
	exit := &fakeExit{}
	addr := startProxy(t, g, exit)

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
