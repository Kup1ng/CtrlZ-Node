package dns

// LAB rows of the P4b gate: T-526 over port 80 and under faults, T-528 through the
// real proxy (p4b-proxy 15.2, 15.3, 15.6). They use the proxyRig of p4b_proxy_e2e_test.go:
// the real proxy, the real link server, the real Grants and a fake exit that counts.
// The cases with a real Xray direct inbound are in p4b_xraylab_test.go (build tag ctrlz_xraylab).

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
)

// openWorld is a proxy world whose catalogue set is the open fixture, with a handle to
// change the set under it.
func openWorld(t *testing.T, addrs map[string][]string) (*world, *Grants, *atomic.Pointer[sharedpolicy.CatalogSet]) {
	t.Helper()
	w, g, _ := iranWorld(t, addrs)
	cur := &atomic.Pointer[sharedpolicy.CatalogSet]{}
	cur.Store(openFixtureSet(t))
	useSet(w, cur)
	return w, g, cur
}

// ask makes the Grant of a real query for the name and waits until it is warm.
func ask(t *testing.T, w *world, g *Grants, name string) {
	t.Helper()
	w.dot(epP1, name, dns.TypeA)
	g.waitWarm(t)
}

// ---- T-526 on port 80

// The same refusals as on 443, with an HTTP Host header: a Grant that nobody asked
// DNS for, the spellings of a listed name, a Grant that the list has overtaken, and a
// request that names one host in its target and another in Host. None of them reaches
// the exit; the control opens it.
func TestForgedAndOldGrantsOnPort80ReachNoExitThroughTheRealProxy(t *testing.T) {
	w, g, cur := openWorld(t, map[string][]string{"pub.example.com": {"93.184.216.34"}})
	exit := &fakeExit{}
	r := newProxyRig(t, w, g, exit)
	a80 := r.addr("80")

	ask(t, w, g, "pub.example.com")
	opensOnHTTP(t, a80, exit, "pub.example.com")
	// Spellings of an allowed name are the same name (15.2), so they open too: the
	// refusals below are the list's and not a parser that refuses what it is given.
	for _, h := range []string{"PUB.Example.COM", "pub.example.com.", "pub.example.com:80"} {
		opensOnHTTP(t, a80, exit, h)
	}

	forged := []string{"www.bank.example", "shop.ir", "metadata.google.internal", "printer.lan", "intranet"}
	for _, n := range forged {
		g.plant(t, n, epP1, 5)
	}
	for _, n := range forged {
		before := g.count("never_proxied") + g.count("unsafe") // a single-label or internal name is the verdict's "unsafe", a listed one its NeverProxied
		closedOnHTTP(t, a80, exit, n, "forged Grant")
		if g.count("never_proxied")+g.count("unsafe") <= before {
			t.Fatalf("%s: the forged Grant was stopped by neither check of the verdict", n)
		}
	}
	// A listed name in every spelling a client may use for it.
	for _, h := range []string{"WWW.Bank.Example", "www.bank.example.", "www.bank.example:80"} {
		before := g.count("never_proxied")
		closedOnHTTP(t, a80, exit, h, "a spelling of a listed name")
		if g.count("never_proxied") <= before {
			t.Fatalf("%s: the verdict did not see the listed name", h)
		}
	}

	// One name in the target and another in Host (15.2: absolute-form with another
	// host), and a CONNECT. The allowed name pub.example.com, which has a live Grant, is
	// the target of each, so that only the proxy's own check can refuse it: were that
	// check gone, the proxy would judge pub.example.com, find the Grant and dial the exit.
	// dns must also count nothing new, which shows the refusal came before it was asked.
	opensOnHTTP(t, a80, exit, "pub.example.com")
	verdicts := func() uint64 {
		return g.count("lookup_none") + g.count("never_proxied") + g.count("unsafe")
	}
	seen := verdicts()
	for label, req := range map[string]string{
		"CONNECT to the allowed name":                  "CONNECT pub.example.com:443 HTTP/1.1\r\nHost: pub.example.com\r\n\r\n",
		"allowed target, Host of a name with no Grant": "GET http://pub.example.com/ HTTP/1.1\r\nHost: other.example.net\r\n\r\n",
		"allowed target, Host of a listed name":        "GET http://pub.example.com/ HTTP/1.1\r\nHost: www.bank.example\r\n\r\n",
		"listed target, Host of the allowed name":      "GET http://www.bank.example/ HTTP/1.1\r\nHost: pub.example.com\r\n\r\n",
	} {
		refusedWith(t, a80, exit, []byte(req), "pub.example.com", label)
	}
	if verdicts() != seen {
		t.Fatal("dns was asked about a request the proxy must refuse before asking (15.2)")
	}
	alike := []byte("GET http://pub.example.com/ HTTP/1.1\r\nHost: pub.example.com\r\n\r\n")
	connectsToExit(t, a80, alike, "an absolute-form target that agrees with Host").Close()

	// The list overtakes the Grant, then the node loses its set, then the list that does
	// not hold the name returns and the Grant opens again.
	cur.Store(neverSet(t, 2, "pub.example.com"))
	before := g.count("never_proxied")
	closedOnHTTP(t, a80, exit, "pub.example.com", "a name added to the list after the Grant")
	if g.count("never_proxied") <= before {
		t.Fatal("the old Grant was not stopped by the list")
	}
	for label, s := range map[string]*sharedpolicy.CatalogSet{"no set": nil, "a set with no list": {Version: 3}} {
		cur.Store(s)
		closedOnHTTP(t, a80, exit, "pub.example.com", label)
	}
	cur.Store(openFixtureSet(t))
	opensOnHTTP(t, a80, exit, "pub.example.com")
}

// ---- T-526 under faults

// holdOpen connects, waits for the exit's answer and keeps the connection.
func holdOpen(t *testing.T, addr, name string) net.Conn {
	t.Helper()
	return connectsToExit(t, addr, e2eClientHello(t, name), name)
}

// stillOpen says whether the proxy has left a held connection alone for a short time.
func stillOpen(c net.Conn) bool {
	_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	var b [1]byte
	_, err := c.Read(b[:])
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// ended waits until the proxy has closed a held connection and its leg to the exit. The
// held connection is the only one still live when it is called, so the leg check is that
// every leg ever dialled is closed: counting closes from a snapshot would let the late
// close of an earlier leg stand for the held one.
func ended(t *testing.T, c net.Conn, exit *fakeExit, why string) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	n, err := c.Read(b[:])
	if n != 0 || err == nil {
		t.Fatalf("%s: the held connection was not closed: n=%d err=%v", why, n, err)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("%s: the held connection was still open after 5 s", why)
	}
	for deadline := time.Now().Add(5 * time.Second); exit.closed.Load() < exit.dials.Load(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: the leg to the exit was left open", why)
		}
	}
}

// What a Grant that already exists can do when the link is cut or dns restarts: it is
// never a way past the list. While the link is down the proxy listens on nothing; this
// world has a usable peer, so dns names that one and not its own address (4.4; with no
// peer it holds its own for a grace, the next test). A connection that is open stays open through a
// cut and a restart that change nothing, and is ended at the link-up that finds its
// name on the list; a Grant that was made before the cut or the restart reaches the
// exit only through the list's verdict, and a restarted dns, whose table is empty,
// gives no verdict at all for a name that was not asked again.
func TestAGrantDoesNotOutliveACutLinkOrARestartedDNSPastTheList(t *testing.T) {
	w, g, cur := openWorld(t, map[string][]string{"pub.example.com": {"93.184.216.34"}})
	exit := &fakeExit{}
	r := newProxyRig(t, w, g, exit)
	const name = "pub.example.com"
	open := openFixtureSet(t)
	listed := neverSet(t, 2, name)

	ask(t, w, g, name)
	opensTheExit(t, r.addr("443"), exit, name)
	opensOnHTTP(t, r.addr("80"), exit, name)
	held := holdOpen(t, r.addr("443"), name)
	defer held.Close()

	// A: the link is cut and comes back, the list is the same.
	dials := exit.dials.Load()
	r.cutLink() // fails when a port still answers
	if exit.dials.Load() != dials {
		t.Fatal("the exit was dialled while the link was cut")
	}
	for deadline := time.Now().Add(5 * time.Second); g.Listening(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("dns still believed the proxy listened with the link cut")
		}
	}
	// With a usable peer to name, dns must not hand out the address of a proxy that is not there.
	for _, a := range aAddrs(w.dot(epP1, name, dns.TypeA).Msg) {
		if a == selfDNSIP {
			t.Fatalf("dns answered with the proxy address %s with the link cut", a)
		}
	}
	r.restoreLink()
	r.waitServing()
	if !stillOpen(held) {
		t.Fatal("an open connection was closed by a cut link that changed nothing (5.1: open connections go on)")
	}
	ask(t, w, g, name)
	opensTheExit(t, r.addr("443"), exit, name)

	// B: the name joins the list while the link is down. The link-up ends the held
	// connection, and what the old Grant may do is nothing.
	r.cutLink()
	cur.Store(listed)
	r.restoreLink()
	r.waitServing()
	ended(t, held, exit, "the name joined the list while the link was cut")
	dials, got := exit.dials.Load(), exit.bytes.Load()
	before := g.count("never_proxied") + g.count("lookup_none")
	closedWithNoByte(t, r.addr("443"), exit, name, "old Grant, list changed during the cut")
	closedOnHTTP(t, r.addr("80"), exit, name, "old Grant, list changed during the cut")
	if g.count("never_proxied")+g.count("lookup_none") <= before {
		t.Fatal("neither the list nor a missing Grant is what stopped the connection")
	}
	if exit.dials.Load() != dials || exit.bytes.Load() != got {
		t.Fatal("the exit was reached by an old Grant after the link came back")
	}
	cur.Store(open)
	ask(t, w, g, name)
	opensTheExit(t, r.addr("443"), exit, name)
	held = holdOpen(t, r.addr("443"), name)

	// C: dns restarts and the list is the same. The open connection lives on (15.6:
	// the link comes up and none is closed); the Grant does not: a client that did
	// not ask again is closed with no byte.
	g2 := r.restartDNS()
	r.waitServing()
	if !stillOpen(held) {
		t.Fatal("a restart of dns closed an open connection whose name is not on the list")
	}
	dials, got = exit.dials.Load(), exit.bytes.Load()
	closedWithNoByte(t, r.addr("443"), exit, name, "dns restarted, the name was not asked again")
	closedOnHTTP(t, r.addr("80"), exit, name, "dns restarted, the name was not asked again")
	if g2.count("lookup_none") == 0 {
		t.Fatal("the restarted dns did not answer none for a name it holds no Grant for")
	}
	ask(t, w, g2, name)
	opensTheExit(t, r.addr("443"), exit, name)
	opensOnHTTP(t, r.addr("80"), exit, name)

	// D: the name joins the list, then dns restarts. The new dns reads the open list of
	// the proxy and ends the connection whose name is listed, before the proxy listens.
	cur.Store(listed)
	r.restartDNS()
	r.waitServing()
	ended(t, held, exit, "dns restarted with the name on the list")
	dials, got = exit.dials.Load(), exit.bytes.Load()
	closedWithNoByte(t, r.addr("443"), exit, name, "dns restarted with the name on the list")
	closedOnHTTP(t, r.addr("80"), exit, name, "dns restarted with the name on the list")
	if exit.dials.Load() != dials || exit.bytes.Load() != got {
		t.Fatal("the exit was reached by a name on the list after dns restarted")
	}
	// The list that does not hold the name is back: a new query opens again, so the
	// refusals were the list's.
	cur.Store(open)
	ask(t, w, r.g, name)
	opensTheExit(t, r.addr("443"), exit, name)
}

// 4.4 through the real proxy, with no usable peer: the link dns loses is one a proxy really
// held, and the listening that ends the grace is that proxy's own report. The clock of dns is
// the test's, so that the grace ends when the test says. Mutations it catches: no grace for a
// lost link (the site's own address while the proxy is away); a grace that does not end; a
// report of the real proxy that does not bring our address back.
func TestARedirectStaysOnOurAddressWhileTheRealProxyIsAway(t *testing.T) {
	const name, address = "pub.example.com", "93.184.216.34"
	w, g, _ := openWorld(t, map[string][]string{name: {address}})
	noPeer(w)
	exit := &fakeExit{}
	r := newProxyRig(t, w, g, exit)
	w.setNow(time.Now())
	ask(t, w, g, name)
	opensTheExit(t, r.addr("443"), exit, name)

	r.cutLink() // fails when a port still answers
	for deadline := time.Now().Add(5 * time.Second); g.Listening(); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("dns still believed the proxy listened with the link cut")
		}
	}
	held(t, "the proxy is away", w, epP1, name)
	w.advance(proxyGrace)
	direct(t, "it stays away", w, epP1, name, address)

	r.restoreLink()
	r.waitServing()
	held(t, "it is back", w, epP1, name)
	ask(t, w, g, name)
	opensTheExit(t, r.addr("443"), exit, name)
}

// ---- T-528 through the real proxy

// The names are the ones the test profile redirects (pub, pub2, ir, private).
// 5.3 and 15.3 with the real proxy: the SOCKS inbound the proxy dials and the target
// it asks for are the ones the verdict names. A name with an Iranian address dials
// only the direct inbound, with that numeric address, and opens; a foreign name dials
// the exit inbound with the name, and opens; a stale or empty GeoIP changes only that
// route and never refuses; an Iranian address that is private is not dialled at all.
func TestIranianAndForeignNamesDialTheRightInboundThroughTheRealProxy(t *testing.T) {
	w, g, _ := openWorld(t, map[string][]string{
		"ir.example.com":      {"5.200.1.1"},
		"pub.example.com":     {"93.184.216.34"},
		"pub2.example.com":    {"93.184.216.34", "5.200.1.9"},
		"private.example.com": {"5.200.1.1", "192.168.1.5"},
	})
	exit := &fakeExit{}
	r := newProxyRig(t, w, g, exit)

	const exitSocks = "127.0.0.20:20001"
	// A GeoIP that is wrong about a private range too, as in the gate test.
	greedy := geoFn(func(a netip.Addr) [2]byte {
		if a.Is4() && (a.As4()[0] == 5 && a.As4()[1] == 200 || a.As4()[0] == 192) {
			return iranIn
		}
		return [2]byte{}
	})
	type route struct {
		label string
		geo   sharedpolicy.GeoView
		name  string
		socks string // "" means the connection must be refused with no dial
		host  string
	}
	cases := []route{
		{"Iranian address", fakeGeo{}, "ir.example.com", directSocks, "5.200.1.1"},
		{"foreign address", fakeGeo{}, "pub.example.com", exitSocks, "pub.example.com"},
		{"foreign first, Iranian second", fakeGeo{}, "pub2.example.com", directSocks, "5.200.1.9"},
		{"Iranian name, no GeoIP at all", nil, "ir.example.com", exitSocks, "ir.example.com"},
		{"Iranian name, empty GeoIP", geoFn(func(netip.Addr) [2]byte { return [2]byte{} }), "ir.example.com", exitSocks, "ir.example.com"},
		{"Iranian name, stale GeoIP that says DE", geoFn(func(netip.Addr) [2]byte { return [2]byte{'D', 'E'} }), "ir.example.com", exitSocks, "ir.example.com"},
		{"foreign name, stale GeoIP that says IR", geoFn(func(netip.Addr) [2]byte { return iranIn }), "pub.example.com", directSocks, "93.184.216.34"},
		{"Iranian address beside a private one", greedy, "private.example.com", "", ""},
	}
	for _, port := range []string{"443", "80"} {
		for _, c := range cases {
			w.h.cfg.Geo = c.geo
			if c.geo == nil {
				w.h.cfg.Geo = nil
			}
			if c.socks != "" {
				ask(t, w, g, c.name)
			}
			addr := r.addr(port)
			first := e2eClientHello(t, c.name)
			if port == "80" {
				first = httpGet(c.name)
			}
			label := c.label + " on port " + port
			if c.socks == "" {
				// A real query for this name is refused at Put, so no Grant would exist and
				// the connection would close for lack of one. Plant the Grant instead, so
				// that only the verdict's address checks can stop it, and see them do it.
				g.plant(t, c.name, epP1, 5)
				unsafe := g.count("unsafe")
				refusedWith(t, addr, exit, first, c.name, label)
				if g.count("unsafe") <= unsafe {
					t.Errorf("%s: the verdict did not stop an Iranian address beside a private one as unsafe", label)
				}
				continue
			}
			mark := exit.mark()
			connectsToExit(t, addr, first, label).Close()
			legs := exit.since(mark)
			if len(legs) != 1 || legs[0].socks != c.socks || legs[0].target != net.JoinHostPort(c.host, port) {
				t.Errorf("%s: the proxy opened %+v, want one leg of %s to %s:%s", label, legs, c.socks, c.host, port)
			}
		}
	}
}
