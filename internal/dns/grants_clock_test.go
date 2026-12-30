package dns

import (
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
)

// NODE-STATE-1: hub time is the node clock plus the offset of the panel clock, so a
// panel clock that is set moves it by the whole step. Nothing that measures a length
// of time may follow it. Each step here is longer than the 4 h a Grant lives.
const hubStep = 5 * time.Hour

// openProxied opens connections for name until one is not proxied and returns how
// many got in. They stay open.
func openProxied(t *testing.T, g *Grants, name string, from uint64) int {
	t.Helper()
	for i := 0; i < 500; i++ {
		if g.look(from+uint64(i), name).Kind != sock.VerdictProxy {
			return i
		}
	}
	t.Fatal("setup: the opened-lately window never refused")
	return 0
}

// Catches: newGrants handing Handler.now (hub time) to the table or the connections,
// or New ignoring Config.Steady. Forward, hub time would empty the 30 s window and
// expire every Grant; back, it would keep the window full for the whole step.
func TestGrantsHubClockStepsWhileConnectionsOpen(t *testing.T) {
	w, g, _ := newProxyWorld(t, func(l *grant.Limits) { l.OpenedLast30s = 16 })
	w.setNow(time.Now().Truncate(time.Second))
	// Two tenants, each with a Grant of its own.
	w.dot(epP1, "pub.example.com", dns.TypeA)
	w.dot(epP2, "pub2.example.com", dns.TypeA)
	if n := g.Table().Holders(); n != 2 {
		t.Fatalf("setup: %d holders", n)
	}
	for i, step := range []time.Duration{hubStep, -hubStep, 0} {
		base := uint64(10_000 * (i + 1))
		// Fill the window, then step the panel clock under it.
		w.advance(31 * time.Second)
		g.conns.Tick()
		if openProxied(t, g, "pub.example.com", base) == 0 {
			t.Fatalf("before hub %v: nothing was admitted 31 s later", step)
		}
		w.hubSkew.Store(int64(step))
		g.pass() // the Grants are judged again, at the stepped hub time
		if n := g.Table().Holders(); n != 2 {
			t.Fatalf("hub %v: %d holders, both Grants have 4 h to live", step, n)
		}
		// The step itself is not 30 s: the window is as full as it was.
		if n := openProxied(t, g, "pub.example.com", base+1000); n != 0 {
			t.Fatalf("hub %v: %d more got in with no time passed", step, n)
		}
		// 31 s do pass: the window is empty again, whatever the panel says.
		w.advance(31 * time.Second)
		g.conns.Tick()
		if openProxied(t, g, "pub2.example.com", base+2000) == 0 {
			t.Fatalf("hub %v: the second tenant's Grant no longer opens", step)
		}
	}
}

// Catches: lastPass kept in hub time or in Unix seconds: after a step back the
// periodic pass waits for the old time to return (and after a step forward runs at
// once).
func TestGrantsPassSpacingIgnoresTheHubClock(t *testing.T) {
	w, g, _ := newProxyWorld(t)
	if !newGrants(w.h, ProxyOptions{}).passDue() {
		t.Fatal("the first pass must be due at once")
	}
	w.setNow(time.Now().Truncate(time.Second))
	for _, step := range []time.Duration{hubStep, -hubStep} {
		w.hubSkew.Store(0)
		g.pass()
		w.hubSkew.Store(int64(step))
		if g.passDue() {
			t.Fatalf("hub %v: a pass is due with no time passed", step)
		}
		w.advance(passEvery)
		if !g.passDue() {
			t.Fatalf("hub %v: no pass 5 s after the last one", step)
		}
	}
}

// Catches: offer() sending the holder's expiry as the table keeps it, or
// decideForward taking the hub time of a forward as a time of the table. With the hub
// back, the peer would refuse the first (more than 5 h ahead) and keep the second for
// minutes; forward, it would get an expiry already near.
func TestGrantsForwardExpiryCrossesInHubTime(t *testing.T) {
	// 3.5 h: more than the 1 h by which the peer lets an expiry pass 4 h.
	const step = 3*time.Hour + 30*time.Minute
	const src, name = "127.0.0.1", "pub.example.com"
	for _, skew := range []time.Duration{step, -step} {
		a, b := newPNode(t, 0), newPNode(t, 1)
		base := time.Now().Truncate(time.Second)
		for _, n := range []*pnode{a, b} {
			n.w.setNow(base)
			n.w.hubSkew.Store(int64(skew))
		}
		a.w.dot(epP1, name, dns.TypeA)
		a.pump(b)
		hs := b.holdersOf(src, name)
		if len(hs) != 1 {
			t.Fatalf("hub %v: the peer holds %d", skew, len(hs))
		}
		if left := b.g.Table().Left(&hs[0]); left < grant.HolderLife-5*time.Second || left > grant.HolderLife {
			t.Fatalf("hub %v: the copy has %v to live, want 4 h", skew, left)
		}
		if h, ok := a.holder(src, name); !ok || h.Alone {
			t.Fatalf("hub %v: the forward was not accepted: %+v", skew, h)
		}
	}
}

// NCLOCK-C1-2. The production wiring (querypath.Join) leaves Config.Steady nil and
// gives hub time as Config.Now. Catches: New taking Now as the default of Steady,
// which brings all of NODE-STATE-1 back while every test that sets Steady passes.
func TestGrantsWithSteadyLeftNilIgnoreTheHubClock(t *testing.T) {
	w, _, rec := newProxyWorld(t)
	lim := grant.DefaultLimits()
	lim.OpenedLast30s = 16
	cfg := w.h.cfg
	cfg.Steady = nil
	cfg.Proxy = &ProxyOptions{Limits: lim, Send: rec.send, End: rec.end, Facts: w.h.grants.o.Facts}
	h, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h.SetSettings(w.settings)
	h.SetImage(w.img)
	h.SetZoneState(&ZoneState{Table: w.img.Zone()})
	w.h = h
	g := h.Grants()
	g.linkUp.Store(true)
	g.listening.Store(true)
	g.OnLocations(locs(true, "127.0.0.20:20001"))

	// Two tenants, each with a Grant of its own, and the 30 s window full.
	w.dot(epP1, "pub.example.com", dns.TypeA)
	w.dot(epP2, "pub2.example.com", dns.TypeA)
	if n := g.Table().Holders(); n != 2 {
		t.Fatalf("setup: %d holders", n)
	}
	if openProxied(t, g, "pub.example.com", 10_000) == 0 {
		t.Fatal("setup: nothing admitted")
	}
	g.pass()
	for i, step := range []time.Duration{hubStep, -hubStep} {
		w.hubSkew.Store(int64(step))
		if g.passDue() {
			t.Fatalf("hub %v: a pass is due with no time passed", step)
		}
		g.pass()
		g.conns.Tick()
		if n := g.Table().Holders(); n != 2 {
			t.Fatalf("hub %v: %d holders", step, n)
		}
		if n := openProxied(t, g, "pub.example.com", uint64(20_000+1000*i)); n != 0 {
			t.Fatalf("hub %v: %d more got in: the opened-lately window moved", step, n)
		}
	}
}
