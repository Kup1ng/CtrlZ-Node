package dns

// T-404-proxy-grant-3: an exit that a `locations` list no longer holds keeps no connection,
// wherever the list arrives between the verdict's lookup and the proxy's use of it (p4b-proxy 4.6).

import (
	"context"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// atExchange runs a hook while a lookup of the verdict waits for its answer.
type atExchange struct {
	*scriptBackend
	hook func()
}

func (a atExchange) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	a.hook()
	return a.scriptBackend.Exchange(ctx, req)
}

// without is the list of the proxy world with location 5's first config replaced.
func withoutFirstExit() *sock.Locations { return locs(true, "127.0.0.20:20009") }

// Mutation: the list not read again once the connection is charged.
func TestAnExitRemovedWhileTheVerdictWaitsGetsNoVerdictAndNoCharge(t *testing.T) {
	w, g, _ := newProxyWorld(t)
	var fired atomic.Int64 // the lookup runs on a goroutine of the resolver
	w.res.Backend = atExchange{newScript(map[string][]string{"pub.example.com": {"93.184.216.34"}}), func() {
		fired.Add(1)
		g.OnLocations(withoutFirstExit())
	}}
	g.plant(t, "pub.example.com", epP1, 5) // no DNS query, so the verdict has to look the name up
	if v := g.look(1, "pub.example.com"); v.Kind != sock.VerdictNone {
		t.Fatalf("a verdict with a removed exit: %+v", v)
	}
	if fired.Load() == 0 {
		t.Fatal("the lookup never waited, so this test proves nothing")
	}
	if a, b := g.Conns().Open(); a != 0 || b != 0 {
		t.Fatalf("the refused connection stays charged: %d, %d", a, b)
	}
	if n := g.count("exit_gone"); n != 1 {
		t.Fatalf("exit_gone %d", n)
	}
}

// A list that comes after the charge finds a connection proxy has no address for yet: it is ended
// by its id.
//
// Mutation: `end` sent by address alone.
func TestAnExitRemovedAfterTheChargeEndsTheConnectionByID(t *testing.T) {
	_, g, rec := newProxyWorld(t)
	g.plant(t, "pub.example.com", epP1, 5)
	v := g.look(7, "pub.example.com")
	if v.Kind != sock.VerdictProxy || len(v.Targets) == 0 || v.Targets[0].Socks != "127.0.0.20:20001" {
		t.Fatalf("setup: %+v", v)
	}
	g.OnLocations(withoutFirstExit())
	if ids := rec.endedIDs(); !slices.Contains(ids, 7) {
		t.Fatalf("ended %v, want the connection 7", ids)
	}
}

// proxy may move a connection onto a target of an older verdict after the list that removed it
// was looked at. The next pass of the node, at most 5 s later, ends it.
//
// Mutation: a pass with no look for stale addresses.
func TestAConnectionMovedOntoARemovedExitIsEndedByAPass(t *testing.T) {
	w, g, rec := newProxyWorld(t)
	w.dot(epP1, "pub.example.com", dns.TypeA) // a holder the pass keeps
	g.waitWarm(t)
	if v := g.look(7, "pub.example.com"); v.Kind != sock.VerdictProxy {
		t.Fatalf("setup: %+v", v)
	}
	// The second config of the location goes; the connection is on the first.
	l := locs(true, "127.0.0.20:20001")
	l.Configs = slices.DeleteFunc(l.Configs, func(c sock.LocationConfig) bool { return c.Socks == "127.0.0.20:20002" })
	g.OnLocations(l)
	g.pass()
	if ids := rec.endedIDs(); len(ids) != 0 {
		t.Fatalf("setup: ended %v before the move", ids)
	}
	g.Moved(&sock.LinkMoved{ID: 7, Socks: "127.0.0.20:20002"})
	g.pass()
	if ids := rec.endedIDs(); !slices.Contains(ids, 7) {
		t.Fatalf("ended %v, want the connection 7", ids)
	}
}
