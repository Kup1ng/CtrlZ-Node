package agent

import (
	"context"
	"net/netip"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/rolehold"
)

func bindAgent(t *testing.T, applied *hubv1.NodeConfig, local ...string) (*Agent, *time.Time) {
	t.Helper()
	a := roleAgent(t.TempDir(), applied, nil)
	now := time.Unix(1_000_000, 0)
	a.now = func() time.Time { return now }
	a.bindRun.wake = make(chan struct{}, 1)
	a.cfg.LocalAddrs = func() ([]netip.Addr, error) {
		var out []netip.Addr
		for _, s := range local {
			out = append(out, netip.MustParseAddr(s))
		}
		return out, nil
	}
	return a, &now
}

func bindCfg(version uint64, dns, proxy byte) *hubv1.NodeConfig {
	return &hubv1.NodeConfig{Version: version, DnsBindIp: []byte{10, 0, 0, dns}, ProxyBindIp: []byte{10, 0, 1, proxy}}
}

// 9.1: a new address that is not on this host is replaced by the one in use; an address
// that is on the host, or that is the one in use already, is left alone.
func TestLocalizeLeavesOutAnAddressThatIsNotOnTheHost(t *testing.T) {
	a, _ := bindAgent(t, bindCfg(1, 1, 1), "10.0.0.1", "10.0.1.1", "10.0.1.2")
	// dns not local, proxy local
	c, dnsNL, proxyNL := a.localize(bindCfg(2, 9, 2))
	if !dnsNL || proxyNL {
		t.Fatalf("flags dns=%v proxy=%v", dnsNL, proxyNL)
	}
	if string(c.DnsBindIp) != string([]byte{10, 0, 0, 1}) || string(c.ProxyBindIp) != string([]byte{10, 0, 1, 2}) {
		t.Fatalf("dns %v proxy %v", c.DnsBindIp, c.ProxyBindIp)
	}
	// both not local
	if _, d, p := a.localize(bindCfg(2, 9, 9)); !d || !p {
		t.Fatalf("flags dns=%v proxy=%v", d, p)
	}
	// both local: the very same config comes back
	in := bindCfg(2, 1, 2)
	if out, d, p := a.localize(in); d || p || out != in {
		t.Fatal("a config of local addresses was changed")
	}
	// the address in use is never checked again: it may be gone from the interface list,
	// and the node still serves on it
	b, _ := bindAgent(t, bindCfg(1, 1, 1))
	if out, d, p := b.localize(bindCfg(2, 1, 1)); d || p || string(out.DnsBindIp) != string([]byte{10, 0, 0, 1}) {
		t.Fatal("the address in use was judged again")
	}
	// the hub's own config is not modified
	hub := bindCfg(2, 9, 9)
	a.localize(hub)
	if hub.DnsBindIp[3] != 9 || hub.ProxyBindIp[3] != 9 {
		t.Fatal("localize edited the hub's config")
	}
}

func TestSameButBinds(t *testing.T) {
	x, y := bindCfg(2, 1, 1), bindCfg(2, 9, 9)
	if !sameButBinds(x, y) {
		t.Fatal("configs that differ in their binds alone")
	}
	y.Zones = []string{"other.example.net"}
	if sameButBinds(x, y) {
		t.Fatal("configs that differ in more")
	}
}

// 9.1: bind_error says an address that is not local first, then a dns that has not moved
// in time, then a proxy that is not listening in time.
func TestBindErrorOrderAndJudgeTime(t *testing.T) {
	a, now := bindAgent(t, bindCfg(1, 1, 1))
	if got := a.bindError(); got != hubv1.BindError_BIND_ERROR_UNSPECIFIED {
		t.Fatalf("nothing under way: %v", got)
	}
	a.beginDNSMove(netip.MustParseAddr("10.0.0.1"))
	a.beginProxyMove(netip.MustParseAddr("10.0.1.1"))
	if got := a.bindError(); got != hubv1.BindError_BIND_ERROR_UNSPECIFIED {
		t.Fatalf("before the judge time: %v", got)
	}
	*now = now.Add(bindJudgeDefault)
	if got := a.bindError(); got != hubv1.BindError_BIND_ERROR_DNS_FAILED {
		t.Fatalf("dns not moved after the judge time: %v", got)
	}
	a.bindRun.dnsMoving.Store(false)
	if got := a.bindError(); got != hubv1.BindError_BIND_ERROR_PROXY_FAILED {
		t.Fatalf("proxy not listening: %v", got)
	}
	// a fresh proxy_state that says listening ends it at the next look
	a.onProxyState(&sock.Msg{Type: sock.TypeProxyState, ProxyState: &sock.ProxyState{Listening: true}})
	if got := a.bindError(); got != hubv1.BindError_BIND_ERROR_UNSPECIFIED {
		t.Fatalf("proxy listening: %v", got)
	}
	// an address that is not local comes first
	a.noteBindHeld(bindCfg(2, 9, 9), true, true)
	a.beginDNSMove(netip.MustParseAddr("10.0.0.1"))
	if got := a.bindError(); got != hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL {
		t.Fatalf("not local: %v", got)
	}
	a.noteBindHeld(bindCfg(2, 1, 9), false, true)
	a.bindRun.dnsMoving.Store(false)
	if got := a.bindError(); got != hubv1.BindError_BIND_ERROR_PROXY_NOT_LOCAL {
		t.Fatalf("proxy not local: %v", got)
	}
	a.noteBindHeld(nil, false, false)
	if got := a.bindError(); got != hubv1.BindError_BIND_ERROR_UNSPECIFIED {
		t.Fatalf("after the retry applied it: %v", got)
	}
}

// 9.1: until dns says it serves the applied address, a clear of the role hold is dropped
// (it was decided on the old address) and the Heartbeat's version stays behind; once dns
// says it, both move.
func TestADNSMoveHoldsTheClearAndTheVersionUntilDNSSaysItIsDone(t *testing.T) {
	c1, c2 := roleCfg(1, 7), roleCfg(2, 7)
	c2.DnsBindIp = []byte{10, 0, 0, 9}
	cleared := rolehold.Record{Held: false, Digest: wire.RoleAddrsDigest(c1)}
	a := restartAgent(t, c1, &cleared, nil)
	now := time.Unix(1_000_000, 0)
	a.now = func() time.Time { return now }
	a.bindRun.wake = make(chan struct{}, 1)
	a.lastApplied = 1
	a.servedVersion.Store(1)
	a.dnsKey = "10.0.0.1"

	if !a.applyWithRole(c2, func() bool {
		prev := a.dnsIP()
		a.nodeCfg.Store(c2)
		a.mu.Lock()
		a.lastApplied = 2
		a.dnsKey = "10.0.0.9"
		a.beginDNSMove(prev)
		a.syncServedLocked()
		a.mu.Unlock()
		return true
	}) {
		t.Fatal("the apply failed")
	}
	if got := a.servedVersion.Load(); got != 1 {
		t.Fatalf("served %d while dns has not moved", got)
	}
	a.onRoleHold(context.Background(), clearMsg(c2))
	if !a.roleHeldNow() {
		t.Fatal("a clear lifted the hold while dns still served the old address")
	}
	if o, _ := a.bindOld(); o != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("the old address for the table: %v", o)
	}

	// dns still on the old address: nothing moves
	a.onProxyState(&sock.Msg{Type: sock.TypeProxyState, ProxyState: &sock.ProxyState{DNSBind: "10.0.0.1", Listening: true}})
	a.checkMoves()
	if got := a.servedVersion.Load(); got != 1 || !a.bindRun.dnsMoving.Load() {
		t.Fatalf("served %d, moving %v after dns reported the old address", got, a.bindRun.dnsMoving.Load())
	}
	// dns on the new one: the version moves up, a clear is taken
	a.onProxyState(&sock.Msg{Type: sock.TypeProxyState, ProxyState: &sock.ProxyState{DNSBind: "10.0.0.9", Listening: true}})
	a.checkMoves()
	if got := a.servedVersion.Load(); got != 2 || a.bindRun.dnsMoving.Load() {
		t.Fatalf("served %d, moving %v after dns reported the new address", got, a.bindRun.dnsMoving.Load())
	}
	a.onRoleHold(context.Background(), clearMsg(c2))
	if a.roleHeldNow() {
		t.Fatal("a clear after the move did not lift the hold")
	}
	// the old address stays in the table for the grace, then goes
	if o, _ := a.bindOld(); !o.IsValid() {
		t.Fatal("the old address left the table at once")
	}
	now = now.Add(bindGrace)
	a.checkMoves()
	if o, _ := a.bindOld(); o.IsValid() {
		t.Fatalf("the old address %v stayed after the grace", o)
	}
}
