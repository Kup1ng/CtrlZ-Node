//go:build ctrlz_xraylab

package dns

// A location that goes down and comes back with nothing standing in for Xray (p4b-proxy 6.5 item
// 13, 15.11): the manager's own probes through the real Xray decide the health, the real proxy asks
// the real Grants, and a down location is answered by the real ctrlz-block. Only the agent's end of
// the block socket is the test's (startBlockUnit).
// Without CTRLZ_XRAY_BIN the test skips, and the xray-lab job fails on a skip.

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"sync"
	"testing"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/proxy"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

// valve is a TCP relay in front of a lab exit, so that the exit can go away and come back on the
// same port: the fragment Xray runs names that port, and a new config would be another test.
type valve struct {
	port int

	mu    sync.Mutex
	shut  bool
	conns []net.Conn
}

func newValve(t *testing.T, to int) *valve {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	v := &valve{port: ln.Addr().(*net.TCPAddr).Port}
	t.Cleanup(func() { _ = ln.Close(); v.set(true) })
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			v.mu.Lock()
			if v.shut {
				v.mu.Unlock()
				_ = in.Close()
				continue
			}
			out, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", to))
			if err != nil {
				v.mu.Unlock()
				_ = in.Close()
				continue
			}
			v.conns = append(v.conns, in, out)
			v.mu.Unlock()
			go func() { _, _ = io.Copy(out, in); _ = out.Close() }()
			go func() { _, _ = io.Copy(in, out); _ = in.Close() }()
		}
	}()
	return v
}

// set closes the exit (with every connection it carries) or opens it again.
func (v *valve) set(shut bool) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.shut = shut
	if shut {
		for _, c := range v.conns {
			_ = c.Close()
		}
		v.conns = nil
	}
}

// The exit of a location stops: the manager's probes turn the location down, the site keeps its
// Redirect and a connection gets our page. The exit starts again and the next connection reaches
// the site with no new DNS query. It fails when the health Xray gives does not reach the verdict
// (the connection is closed, or still goes to the dead exit), or the page stays after the return.
func TestXrayLabADownLocationShowsThePageUntilItIsBack(t *testing.T) {
	lab := xraylab.New(t, nil)
	const name = "pub.example.com" // tenant 1 redirects it to location 5
	w, g, _ := openWorld(t, map[string][]string{name: {"93.184.216.34"}})

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	site := &http.Server{Handler: http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(rw, "the site")
	})}
	go func() { _ = site.Serve(ln) }()
	t.Cleanup(func() { _ = site.Close() })
	exit := xraylab.NewExit(t, "exit1")
	exit.Route(name+":80", ln.Addr().String())
	door := newValve(t, exit.Port())
	frag := fmt.Sprintf(`{"outbounds":[{"protocol":"socks","settings":{"address":"127.0.0.1","port":%d}}]}`, door.port)

	lab.Pub.OnPublish(func(m *sock.Msg) { g.OnAgent(m) })
	lab.Start()
	lab.Config(xraylab.XC(1, 5, 1, frag))
	lab.WaitApplied(1, frag)
	lab.WaitHealthy(1)

	unit := startBlockUnit(t)
	rig := newProxyRigWith(t, w, g, &fakeExit{}, func(o *proxy.Options) {
		o.DialServe = unit.dial
		o.DialTarget = func(ctx context.Context, addr string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", addr)
		}
	})
	// The list the Grants hold is the lab's (its address of the config), not the fake one the
	// world started with, and says this of location 5.
	healthy := func(want bool) func() bool {
		return func() bool {
			v := g.locs.Load()
			return v.locOf[lab.Socks(1)] == 5 && len(v.locOf) == 1 && v.Healthy(5) == want
		}
	}
	lab.Eventually("the Grants hold the location as healthy", healthy(true))
	connect := func() (*http.Response, string) {
		t.Helper()
		c, err := net.Dial("tcp", rig.addr("80"))
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return pageOver(t, c, name, "en")
	}
	opens := func(when string) {
		t.Helper()
		if resp, body := connect(); resp.StatusCode != http.StatusOK || body != "the site" {
			t.Fatalf("%s: status %d body %q", when, resp.StatusCode, body)
		}
	}

	wantA(t, "up", w.dot(epP1, name, dns.TypeA), selfDNSIP, peerProxyIP)
	g.waitWarm(t)
	opens("with the exit up")

	door.set(true)
	lab.Eventually("the location is down", healthy(false))
	asked := len(exit.Seen())
	resp, body := connect()
	wantDownPage(t, resp, body, "en")
	for _, s := range exit.Seen()[asked:] {
		if s == name+":80" {
			t.Fatal("the site was asked of the exit while the location was down")
		}
	}
	wantA(t, "a query while down", w.dot(epP1, name, dns.TypeA), selfDNSIP)

	door.set(false)
	lab.Eventually("the location is back", healthy(true))
	opens("after the exit returned, on the same Grant")
}
