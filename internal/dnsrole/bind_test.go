package dnsrole

import (
	"context"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

func startMain(t *testing.T, port int, a netip.Addr) (*mainListeners, *Env, *atomic.Int32) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	base := freeBase(port)
	base.Transports = []listen.Transport{listen.UDP, listen.TCP}
	set, err := limits.NewSet(limits.Default())
	if err != nil {
		t.Fatal(err)
	}
	base.Limits = set
	cfg := base
	cfg.Bind = a
	srv, err := listen.Start(ctx, cfg)
	if err != nil {
		t.Skip(err)
	}
	e := newEnv()
	var readies atomic.Int32
	m := newMainListeners(ctx, base, srv, a, newDrainCtl(e), e, func(*listen.Server) { readies.Add(1) }, 50*time.Millisecond)
	t.Cleanup(m.Close)
	return m, e, &readies
}

// 9.1: a moved dns_bind_ip starts a second Server on the new address and closes the old
// one after it, with no restart. dns says the address it serves on, not the one it was
// asked for, so the agent can tell a move that is done from one that waits.
func TestDNSBindMovesToTheNewAddress(t *testing.T) {
	port, _, _ := freePorts(t)
	a1, a2 := netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3")
	hp := func(a netip.Addr) string { return net.JoinHostPort(a.String(), strconv.Itoa(port)) }
	m, e, readies := startMain(t, port, a1)
	if e.Bound() != a1 {
		t.Fatalf("bound %v", e.Bound())
	}
	if r, err := askAt(hp(a1), true); err != nil || r == nil {
		t.Fatalf("the first address: %v", err)
	}
	first := m.Server()

	m.Set(a2)
	if e.Bound() != a2 || m.Server() == first {
		t.Fatalf("bound %v after the move", e.Bound())
	}
	if r, err := askAt(hp(a2), true); err != nil || r == nil {
		t.Fatalf("the new address: %v", err)
	}
	if !dead(hp(a1)) {
		t.Fatal("the old address still answers")
	}
	if readies.Load() != 1 {
		t.Fatalf("ready called %d times for the second server", readies.Load())
	}
	second := m.Server()
	m.Set(a2) // the same address again moves nothing
	if m.Server() != second || readies.Load() != 1 {
		t.Fatal("a NodeConfig with the same address started a server")
	}
}

// While the new address does not bind, the old one serves, dns keeps saying so, and a
// later try (every few seconds, and at each NodeConfig) moves it.
func TestDNSBindKeepsServingWhileTheNewAddressFailsAndRetries(t *testing.T) {
	port, _, _ := freePorts(t)
	a1, a2 := netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3")
	hp := func(a netip.Addr) string { return net.JoinHostPort(a.String(), strconv.Itoa(port)) }
	m, e, _ := startMain(t, port, a1)

	// Something else holds the port of the new address.
	blocker, err := net.Listen("tcp", hp(a2))
	if err != nil {
		t.Skip(err)
	}
	m.Set(a2)
	if e.Bound() != a1 {
		t.Fatalf("dns says %v while the move failed", e.Bound())
	}
	if _, err := askAt(hp(a1), true); err != nil {
		t.Fatalf("the old address stopped serving: %v", err)
	}
	_ = blocker.Close()
	eventually(t, "the retry to move dns", func() bool { return e.Bound() == a2 })
	if _, err := askAt(hp(a2), true); err != nil {
		t.Fatalf("after the retry: %v", err)
	}
	if !dead(hp(a1)) {
		t.Fatal("the old address answers after the move")
	}
}

// B10N-r1-2: a NodeConfig stored while the first listeners opened found no mainListeners
// to tell; followConfigBind, run once after it is published, catches that config up.
func TestDNSBindFollowsAConfigThatArrivedBeforeTheListenersWerePublished(t *testing.T) {
	port, _, _ := freePorts(t)
	a1, a2 := netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.3")
	m, e, _ := startMain(t, port, a1)
	e.setConfig(mustMarshal(nodeConfig(t, a2.String())))
	if e.Config() == nil {
		t.Fatal("the config was refused")
	}
	followConfigBind(m, e)
	eventually(t, "the move to the stored address", func() bool { return e.Bound() == a2 })
}
