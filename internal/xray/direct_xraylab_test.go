//go:build ctrlz_xraylab

package xray_test

// The `direct` inbound of a real Xray (p4b-proxy 7.4, 15.2, 15.3; T-057, T-528): what finalRules refuse and
// what they let through. The unit tests of this package judge only the rendered JSON; whether the pinned binary
// applies it, before and after it resolves a name, is decided here. nftables, the second layer, is not part of
// this lab (no root for the slots' uid).

import (
	"net"
	"net/netip"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

// refusedWait bounds a CONNECT through `direct`. The block rule carries delay 0 (p4b-proxy 7.4), so a refusal
// is a close with no byte within milliseconds, and so is a dial on loopback that delivers. The wait runs out
// only when nothing closes: a rule without its delay, which Xray holds for 30 to 90 s (B0 E07).
const refusedWait = 3 * time.Second

// lateAccept is how long a sink is given to see a dial after the client was closed. The close comes at once,
// so counters read right after it could miss a release that dials first and cuts the client afterwards.
const lateAccept = 300 * time.Millisecond

// directUp starts the lab with one config (a slot only runs with one, and it is the control) and returns the
// SOCKS addresses of `direct` and of that config.
func directUp(lab *xraylab.Lab, exit *xraylab.Exit) (direct, control string) {
	lab.T.Helper()
	lab.Start()
	frag := exit.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, frag))
	lab.WaitApplied(1, frag)
	lab.WaitHealthy(1)
	direct = lab.Pub.Last().Direct
	if direct == "" {
		lab.T.Fatal("the locations list names no direct inbound while a slot runs")
	}
	return direct, lab.Socks(1)
}

// delivers asserts that a CONNECT reaches the sink and bytes go both ways.
func delivers(t *testing.T, lab *xraylab.Lab, socks, host string, sink *xraylab.Sink) {
	t.Helper()
	before := sink.Received()
	got, err := xraylab.Talk(socks, host, sink.Addr.Port(), 10*time.Second)
	if err != nil || got != sink.Banner {
		t.Fatalf("%s did not deliver: read %q, %v\n%s", host, got, err, lab.Diag())
	}
	lab.Eventually("the bytes of "+host+" at the target", func() bool { return sink.Received() > before })
}

// refusesAll asserts that `direct` takes the CONNECT and then closes with no byte either way: the sink is not
// even connected to, since a block rule acts before the dial for a literal and for a name that was resolved.
func refusesAll(t *testing.T, direct, host string, sink *xraylab.Sink) {
	t.Helper()
	accepts, received := sink.Accepts(), sink.Received()
	start := time.Now()
	got, err := xraylab.Talk(direct, host, sink.Addr.Port(), refusedWait)
	took := time.Since(start)
	if err != nil {
		t.Fatalf("%s: the direct inbound did not take the CONNECT, so its silence proves nothing: %v", host, err)
	}
	if got != "" {
		t.Fatalf("%s: direct delivered %q from a target it must refuse", host, got)
	}
	// Talk reads "" both for a close and for its wait running out; only the time tells them apart.
	if took >= refusedWait {
		t.Fatalf("%s: direct left the refused connection open for %v, want a close at once", host, took)
	}
	time.Sleep(lateAccept)
	if sink.Accepts() != accepts || sink.Received() != received {
		t.Fatalf("%s: direct reached the refused target: %d connections, %d bytes",
			host, sink.Accepts()-accepts, sink.Received()-received)
	}
}

// T-057: CONNECT through `direct` to the host's loopback and to its private network delivers no byte, by
// address and by a name that resolves to one, and to the IPv6 loopback by address (the resolver gives no AAAA,
// as `direct` asks for none). The same targets are reachable through a location's exit, so the
// listeners, the SOCKS client and Xray all work and only `direct` says no.
//
// Catches: finalRules missing from `direct` or without 127/8 and RFC 1918; a name dialled without its resolved
// address being judged; a pinned binary that does not apply an IPv6 prefix to an IPv6 literal.
func TestXrayLabDirectRefusesPrivateTargets(t *testing.T) {
	lab := xraylab.New(t, nil)
	res := xraylab.NewResolver(t)
	lab.Configure(func(o *xray.Options) { o.Unbound = res.Addr() })
	loop := xraylab.NewSink(t, "127.0.0.1:0")
	lan := xraylab.NewSink(t, netip.AddrPortFrom(xraylab.PrivateAddr(t), 0).String())
	loop6 := xraylab.NewSink(t, "[::1]:0")
	res.Set("loop.lab", loop.Addr.Addr())
	res.Set("lan.lab", lan.Addr.Addr())

	targets := []struct {
		host string
		sink *xraylab.Sink
	}{
		{loop.Addr.Addr().String(), loop}, {"loop.lab", loop},
		{lan.Addr.Addr().String(), lan}, {"lan.lab", lan},
		{loop6.Addr.Addr().String(), loop6},
	}
	// The exit is asked for the target as the client wrote it, a name included.
	exit := xraylab.NewExit(t, "exit1")
	for _, tg := range targets {
		exit.Route(net.JoinHostPort(tg.host, strconv.Itoa(int(tg.sink.Addr.Port()))), tg.sink.Addr.String())
	}
	direct, control := directUp(lab, exit)

	for _, tg := range targets {
		delivers(t, lab, control, tg.host, tg.sink)
	}
	for _, tg := range targets {
		refusesAll(t, direct, tg.host, tg.sink)
	}
	// The names were refused for what they resolved to, not because the lookup failed.
	for _, n := range []string{"loop.lab", "lan.lab"} {
		if len(res.Given(n)) == 0 {
			t.Fatalf("Xray never resolved %s through its resolver, so finalRules did not judge it", n)
		}
	}
}

// T-057, the other family: `direct` refuses an IPv6 literal that no list of non-public ranges names (the
// node has no IPv6 egress, 5.5), while the same target is delivered through a location's exit.
//
// Catches: ::/0 dropped from blockedRanges, which the ::1 case above cannot see because ::1/128 is listed too.
func TestXrayLabDirectRefusesPublicIPv6(t *testing.T) {
	lab := xraylab.New(t, nil)
	sink := xraylab.NewSink(t, netip.AddrPortFrom(xraylab.PublicAddr6(t), 0).String())
	host := sink.Addr.Addr().String()
	exit := xraylab.NewExit(t, "exit1")
	exit.Route(sink.Addr.String(), sink.Addr.String())
	direct, control := directUp(lab, exit)

	delivers(t, lab, control, host, sink)
	refusesAll(t, direct, host, sink)
}

// T-528 and T-057: `direct` dials a public address, by literal and by name (the control without which every
// refusal above could be a dead inbound), refuses a public address that is a node's, and judges a name whose
// answer changes between connections anew on each of them.
//
// A change between the two lookups of one connection (the one that judges the name and the one that dials it)
// is not exercised: Xray's DNS cache holds a record for at least a second and so answers both alike. What
// stands there is Xray's second check of the dialled address, unproven here, and nftables (xray_out).
//
// Catches: finalRules that refuse everything (a matcher where ::/0 also covers IPv4 would); the node addresses
// left out of the list; a verdict on a name kept for later connections.
func TestXrayLabDirectDialsPublicAddressesOnly(t *testing.T) {
	lab := xraylab.New(t, nil)
	public, node := xraylab.PublicAddrs(t)
	res := xraylab.NewResolver(t)
	lab.Configure(func(o *xray.Options) {
		o.Unbound = res.Addr()
		o.NodeAddrs = func() []netip.Addr { return []netip.Addr{node} }
	})
	open := xraylab.NewSink(t, netip.AddrPortFrom(public, 0).String())
	peer := xraylab.NewSink(t, netip.AddrPortFrom(node, 0).String())
	loopback := netip.MustParseAddr("127.0.0.1")
	before, after := xraylab.NewSinkPair(t, public, loopback)
	res.Set("open.lab", public)
	res.Set("peer.lab", node)
	res.Set("rebind.lab", public, loopback)
	exit := xraylab.NewExit(t, "exit1")
	exit.Route(peer.Addr.String(), peer.Addr.String())
	direct, control := directUp(lab, exit)

	delivers(t, lab, direct, public.String(), open)
	delivers(t, lab, direct, "open.lab", open)
	delivers(t, lab, control, node.String(), peer)
	refusesAll(t, direct, node.String(), peer)
	refusesAll(t, direct, "peer.lab", peer)

	// A new lookup each time: the answer lives one second.
	delivered := 0
	for range 6 {
		got, err := xraylab.Talk(direct, "rebind.lab", before.Addr.Port(), refusedWait)
		if err != nil {
			t.Fatalf("the direct inbound did not take the CONNECT: %v", err)
		}
		switch got {
		case before.Banner:
			delivered++
		case "":
		default:
			t.Fatalf("a rebinding name delivered %q", got)
		}
		time.Sleep(1500 * time.Millisecond)
	}
	given := res.Given("rebind.lab")
	if !slices.Contains(given, public) || !slices.Contains(given, loopback) {
		t.Fatalf("the name did not change under Xray (answers %v), so no rebinding was tried", given)
	}
	if after.Received() != 0 {
		t.Fatalf("%d bytes reached the loopback target of a rebinding name", after.Received())
	}
	// The first answer is the public one, so a run with nothing delivered tried nothing.
	if delivered == 0 {
		t.Fatalf("no connection delivered from the public answer (answers %v)\n%s", given, lab.Diag())
	}
	// Accepts without bytes are only logged: the second check acts on the connected socket, so a lookup pair
	// that did straddle a change may connect to loopback and be cut before a byte.
	t.Logf("rebind.lab: %d of 6 connections delivered from the public address, %d connections at the loopback target, answers %v",
		delivered, after.Accepts(), given)
}
