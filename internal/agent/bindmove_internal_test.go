package agent

import (
	"context"
	"net/netip"
	"testing"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/nft"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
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
	c, v := a.localize(bindCfg(2, 9, 2))
	if v.err != hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL || !v.standIn {
		t.Fatalf("verdict %+v", v)
	}
	if string(c.DnsBindIp) != string([]byte{10, 0, 0, 1}) || string(c.ProxyBindIp) != string([]byte{10, 0, 1, 2}) {
		t.Fatalf("dns %v proxy %v", c.DnsBindIp, c.ProxyBindIp)
	}
	// both not local
	if c, v := a.localize(bindCfg(2, 9, 9)); v.err != hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL || c.DnsBindIp[3] != 1 || c.ProxyBindIp[3] != 1 {
		t.Fatalf("verdict %+v dns %v proxy %v", v, c.DnsBindIp, c.ProxyBindIp)
	}
	// both local: the very same config comes back
	in := bindCfg(2, 1, 2)
	if out, v := a.localize(in); v.err != 0 || v.standIn || out != in {
		t.Fatal("a config of local addresses was changed")
	}
	// the address in use is never checked again: it may be gone from the interface list,
	// and the node still serves on it
	b, _ := bindAgent(t, bindCfg(1, 1, 1))
	if out, v := b.localize(bindCfg(2, 1, 1)); v.err != 0 || string(out.DnsBindIp) != string([]byte{10, 0, 0, 1}) {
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
	a.setBindHeld(bindCfg(2, 9, 9), bindVerdict{err: hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL, standIn: true}, 1)
	a.beginDNSMove(netip.MustParseAddr("10.0.0.1"))
	if got := a.bindError(); got != hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL {
		t.Fatalf("not local: %v", got)
	}
	a.setBindHeld(bindCfg(2, 1, 9), bindVerdict{err: hubv1.BindError_BIND_ERROR_PROXY_NOT_LOCAL, standIn: true}, 1)
	a.bindRun.dnsMoving.Store(false)
	if got := a.bindError(); got != hubv1.BindError_BIND_ERROR_PROXY_NOT_LOCAL {
		t.Fatalf("proxy not local: %v", got)
	}
	a.setBindHeld(nil, bindVerdict{}, 0)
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

func addrCfg(version uint64, dns, proxy string) *hubv1.NodeConfig {
	d, p := netip.MustParseAddr(dns), netip.MustParseAddr(proxy)
	// Valid as a whole, so that localize's check of the config it would store can pass.
	return &hubv1.NodeConfig{Version: version, DnsBindIp: d.AsSlice(), ProxyBindIp: p.AsSlice(),
		DnsAdvertisedIp: []byte{8, 8, 8, 8}, ProxyAdvertisedIp: []byte{8, 8, 4, 4},
		Zones: []string{"dns.example.net"}, PanelHostnames: []string{"panel.example.net"}, Mode: commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE}
}

// B10N-r1-4: a first proxy_bind_ip, with no address in use, is judged too. There is nothing
// to stand in for it, so it is kept as it is and bind_error says it is not on the host.
func TestLocalizeJudgesAFirstProxyAddress(t *testing.T) {
	applied := bindCfg(1, 1, 1)
	applied.ProxyBindIp = nil
	a, _ := bindAgent(t, applied, "10.0.0.1", "10.0.1.1")
	out, v := a.localize(bindCfg(2, 1, 9))
	if v.err != hubv1.BindError_BIND_ERROR_PROXY_NOT_LOCAL {
		t.Fatalf("verdict %+v", v)
	}
	if v.standIn || out.ProxyBindIp[3] != 9 {
		t.Fatalf("a stand-in was made for an address with none in use: %+v %v", v, out.ProxyBindIp)
	}
	// An address that is local is applied with no error.
	if _, v := a.localize(bindCfg(2, 1, 1)); v.err != 0 {
		t.Fatalf("a local first address: %+v", v)
	}
}

// B10N-r1-6: a swap of dns and proxy addresses cannot be opened in either order (both
// roles would wait on each other's :443), and a rotation can only be done in one. The
// config that is stored never names one address for both roles.
func TestLocalizeStagesAMoveOntoTheOtherRolesAddress(t *testing.T) {
	const A, B, C = "10.0.0.1", "10.0.0.2", "10.0.0.3"
	a, _ := bindAgent(t, addrCfg(1, A, B), A, B, C)
	// swap: neither moves, and bind_error says the move did not happen
	out, v := a.localize(addrCfg(2, B, A))
	if v.err != hubv1.BindError_BIND_ERROR_DNS_FAILED || !v.standIn || v.whole ||
		effective(out.DnsBindIp).String() != A || effective(out.ProxyBindIp).String() != B {
		t.Fatalf("swap: %+v dns %v proxy %v", v, out.DnsBindIp, out.ProxyBindIp)
	}
	// rotation dns A to B, proxy B to C: the proxy moves, dns waits
	out, v = a.localize(addrCfg(2, B, C))
	if !v.standIn || effective(out.DnsBindIp).String() != A || effective(out.ProxyBindIp).String() != C {
		t.Fatalf("rotation: %+v dns %v proxy %v", v, out.DnsBindIp, out.ProxyBindIp)
	}
	// the proxy's move is applied and not confirmed yet: dns still waits for B to be free
	a.nodeCfg.Store(out)
	a.beginProxyMove(netip.MustParseAddr(B))
	out, v = a.localize(addrCfg(2, B, C))
	if !v.standIn || effective(out.DnsBindIp).String() != A {
		t.Fatalf("before the proxy has left: %+v dns %v", v, out.DnsBindIp)
	}
	// confirmed: dns may move onto B
	a.bind.mu.Lock()
	a.bind.proxySince = time.Time{}
	a.bind.mu.Unlock()
	out, v = a.localize(addrCfg(2, B, C))
	if v.err != 0 || v.standIn || effective(out.DnsBindIp).String() != B {
		t.Fatalf("after the proxy has left: %+v dns %v", v, out.DnsBindIp)
	}
	// A hub config that names one address for both roles is the hub's own: it is applied as sent
	// (the lab and every node of that shape did before B10; nftables says what it cannot
	// render), not held whole, which stopped every config of such a node.
	b, _ := bindAgent(t, addrCfg(1, A, B), A, B, C)
	if _, v := b.localize(addrCfg(3, C, C)); v.whole || v.standIn || v.err != 0 {
		t.Fatalf("one address for two roles as the hub sent it: %+v", v)
	}
	// A collision that the stand-in makes is the node's to refuse: no proxy address in use,
	// dns held on A for want of X, and the hub's proxy address is A.
	first := addrCfg(1, A, B)
	first.ProxyBindIp = nil
	f, _ := bindAgent(t, first, A)
	if _, v := f.localize(addrCfg(2, "10.0.0.9", A)); !v.whole {
		t.Fatalf("a stand-in that makes one address for two roles: %+v", v)
	}
}

// The table refuses an old PROXY_IP that is DNS_IP; once the rotation has moved dns onto
// it, that old address is left out instead of turning the guard off.
func TestProxyNftLeavesOutAnOldProxyAddressThatIsNowDNS(t *testing.T) {
	a, _ := bindAgent(t, addrCfg(1, "10.0.0.2", "10.0.0.3"))
	a.cfg.NftGuard = &nft.Guard{}
	a.cfg.LookupUIDs = func(...string) ([]uint32, error) { return []uint32{11, 12, 13, 14, 15}, nil }
	a.beginProxyMove(netip.MustParseAddr("10.0.0.2"))
	q := a.proxyNft()
	if q == nil || q.ProxyIPOld.IsValid() {
		t.Fatalf("proxy params %+v", q)
	}
}

// B10N-r1-3: a second move while the first has not finished keeps the address that is
// still served as the old one; the one in between is never served.
func TestASecondMoveKeepsTheAddressStillServed(t *testing.T) {
	a, _ := bindAgent(t, bindCfg(1, 1, 1))
	a.beginDNSMove(netip.MustParseAddr("10.0.0.1")) // 1 to 2
	a.beginDNSMove(netip.MustParseAddr("10.0.0.2")) // 2 to 3 before dns left 1
	if o, _ := a.bindOld(); o != netip.MustParseAddr("10.0.0.1") {
		t.Fatalf("old dns %v", o)
	}
	a.beginProxyMove(netip.MustParseAddr("10.0.1.1"))
	a.beginProxyMove(netip.MustParseAddr("10.0.1.2"))
	if _, o := a.bindOld(); o != netip.MustParseAddr("10.0.1.1") {
		t.Fatalf("old proxy %v", o)
	}
}

// B10N-r1-5: while a stand-in is stored, the Heartbeat's version stays at the one served
// before it; applying the hub's address then moves it up, which is what makes the hub say
// its role verdict again.
func TestAStandInHoldsTheServedVersionBack(t *testing.T) {
	a, _ := bindAgent(t, bindCfg(2, 1, 1))
	a.lastApplied = 2
	a.servedVersion.Store(1)
	a.mu.Lock()
	a.setBindHeld(bindCfg(2, 9, 1), bindVerdict{err: hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL, standIn: true}, 1)
	a.syncServedLocked()
	a.mu.Unlock()
	if got := a.servedVersion.Load(); got != 1 {
		t.Fatalf("served %d while the hub's address is held back", got)
	}
	// the same version, now with the hub's address: the version moves up
	a.mu.Lock()
	a.setBindHeld(nil, bindVerdict{}, 0)
	a.syncServedLocked()
	a.mu.Unlock()
	if got := a.servedVersion.Load(); got != 2 {
		t.Fatalf("served %d after the address was applied", got)
	}
}

// B10N-r1-7: the old addresses survive a restart of the agent: a move that was open is
// open again, with its old address in the table and a role clear held back.
func TestOldBindAddressesSurviveARestart(t *testing.T) {
	a, _ := bindAgent(t, bindCfg(2, 9, 9))
	w := &fsx.Writer{}
	root, err := store.Open(t.TempDir(), w)
	if err != nil {
		t.Fatal(err)
	}
	a.root, a.fsw = root, w
	a.beginDNSMove(netip.MustParseAddr("10.0.0.1"))
	a.beginProxyMove(netip.MustParseAddr("10.0.1.1"))

	b, _ := bindAgent(t, bindCfg(2, 9, 9))
	b.root, b.fsw = root, w
	b.loadBindOld()
	d, p := b.bindOld()
	if d != netip.MustParseAddr("10.0.0.1") || p != netip.MustParseAddr("10.0.1.1") || !b.bindRun.dnsMoving.Load() {
		t.Fatalf("after the restart: dns %v proxy %v moving %v", d, p, b.bindRun.dnsMoving.Load())
	}
	// once both are gone from the table the file goes too
	b.bind.mu.Lock()
	b.bind.dnsOld, b.bind.proxyOld = netip.Addr{}, netip.Addr{}
	b.bind.mu.Unlock()
	b.persistBindOld()
	c, _ := bindAgent(t, bindCfg(2, 9, 9))
	c.root, c.fsw = root, w
	c.loadBindOld()
	if d, p := c.bindOld(); d.IsValid() || p.IsValid() {
		t.Fatalf("the file stayed: dns %v proxy %v", d, p)
	}
}

// B10N-r1-4: the not_local report of a first proxy address that was applied as it is stays
// until the address is local; the retry does not find it "in use" and drop the report.
func TestAFirstProxyAddressThatIsNotLocalStaysReported(t *testing.T) {
	applied := bindCfg(1, 1, 1)
	applied.ProxyBindIp = nil
	local := []string{"10.0.0.1"}
	a, _ := bindAgent(t, applied, local...)
	hub := bindCfg(2, 1, 9)
	out, v := a.localize(hub)
	a.mu.Lock()
	a.setBindHeld(hub, v, 1)
	a.mu.Unlock()
	a.nodeCfg.Store(out) // applied as it is
	_, v2 := a.localize(hub)
	if v2.err != hubv1.BindError_BIND_ERROR_PROXY_NOT_LOCAL {
		t.Fatalf("the report ended with the address still off the host: %+v", v2)
	}
	// B10N-r2-1: the address in use is the hub's own, so nothing stands in for it and the
	// retry does not take the version served back to 0.
	if v2.standIn {
		t.Fatal("the retry took the hub's own address for a stand-in")
	}
	a.lastApplied = 2
	a.servedVersion.Store(2)
	a.noteBindHeldNow(hub, v2, 0)
	if got := a.servedVersion.Load(); got != 2 {
		t.Fatalf("served %d for a config that is served as sent", got)
	}
	a.cfg.LocalAddrs = func() ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("10.0.1.9")}, nil
	}
	if _, v := a.localize(hub); v.err != 0 {
		t.Fatalf("the address is local now: %+v", v)
	}
}

// B10N-r2-2: a config held whole stores nothing, so the version served stays what it was.
func TestAConfigHeldWholeKeepsTheServedVersion(t *testing.T) {
	a, _ := bindAgent(t, bindCfg(2, 1, 1))
	a.lastApplied = 2
	a.servedVersion.Store(2)
	a.noteBindHeldNow(bindCfg(3, 9, 1), bindVerdict{err: hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL, standIn: true, whole: true}, 0)
	if got := a.servedVersion.Load(); got != 2 {
		t.Fatalf("served %d while a config is held whole", got)
	}
	if a.bindError() != hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL {
		t.Fatal("bind_error does not say why")
	}
}

// B10N-r2-3: other content under the applied version is refused, held or not: the bind retry
// must not apply it later.
func TestOtherContentUnderTheAppliedVersionIsNeverHeldOrRetried(t *testing.T) {
	const A, B = "10.0.0.1", "10.0.0.2"
	applied := addrCfg(5, A, B)
	a, _ := bindAgent(t, applied, A, B)
	a.cfgVersion.Store(5)
	other := addrCfg(5, "10.0.0.9", B) // not local
	other.Zones = []string{"other.example.net"}
	a.onNodeConfig(context.Background(), other)
	a.bind.mu.Lock()
	held := a.bind.held
	a.bind.mu.Unlock()
	if held != nil {
		t.Fatal("the refused build was kept as the held config")
	}
	// A held config of the applied version that is other content is not applied by the retry.
	a.bind.mu.Lock()
	a.bind.held = other
	a.bind.mu.Unlock()
	a.retryBind(context.Background())
	if cur := a.nodeCfg.Load(); cur != applied {
		t.Fatal("the retry applied other content under the applied version")
	}
	// The same config whose address was not local is still held (the case the retry is for).
	same := addrCfg(5, "10.0.0.9", B)
	a.onNodeConfig(context.Background(), same)
	a.bind.mu.Lock()
	held = a.bind.held
	a.bind.mu.Unlock()
	if held == nil {
		t.Fatal("the same config with a new address was not held")
	}
}

// B10N-r2-5: a stand-in that would collide with a new free_bind_ip takes the free pair in use
// with it, so the rest of the config is applied and not held whole.
func TestAStandInThatCollidesWithTheNewFreePairTakesTheOldFreePair(t *testing.T) {
	const A, B = "10.0.0.1", "10.0.0.2"
	a, _ := bindAgent(t, addrCfg(1, A, B), A, B)
	hub := addrCfg(2, "10.0.0.9", B) // dns moves to an address that is not on the host
	hub.FreeBindIp, hub.FreeAdvertisedIp = netip.MustParseAddr(A).AsSlice(), []byte{7, 7, 7, 7}
	if wire.ValidateNodeConfig(hub) != nil {
		t.Fatal("the hub's own config must be valid")
	}
	out, v := a.localize(hub)
	if v.whole || !v.standIn || effective(out.DnsBindIp).String() != A || len(out.FreeBindIp) != 0 || len(out.FreeAdvertisedIp) != 0 {
		t.Fatalf("verdict %+v dns %v free %v/%v", v, out.DnsBindIp, out.FreeBindIp, out.FreeAdvertisedIp)
	}
	if len(hub.FreeBindIp) == 0 {
		t.Fatal("localize edited the hub's config")
	}
}

// B10N-r2-6: a second dns move after dns has already left the first old address keeps the
// address dns serves on, not the one the first move began from.
func TestASecondMoveAfterDNSLeftTheFirstOldAddress(t *testing.T) {
	a, _ := bindAgent(t, bindCfg(1, 1, 1))
	a.beginDNSMove(netip.MustParseAddr("10.0.0.1")) // 1 to 2
	a.onProxyState(&sock.Msg{Type: sock.TypeProxyState, ProxyState: &sock.ProxyState{DNSBind: "10.0.0.2", Listening: true}})
	a.beginDNSMove(netip.MustParseAddr("10.0.0.2")) // 2 to 3 before the first was confirmed
	if o, _ := a.bindOld(); o != netip.MustParseAddr("10.0.0.2") {
		t.Fatalf("old dns %v, dns serves on 10.0.0.2", o)
	}
}

// B10N-r3-1, B10N-r3-2: the free pair is exempt from "same but binds" only beside bind
// addresses, and only when the stored config could not take it (it would give one address to
// two roles). A free pair that changes alone is other content under the applied version.
func TestSameButBindsTakesTheFreePairOnlyForAStandIn(t *testing.T) {
	const A, B = "10.0.0.1", "10.0.0.2"
	stored := addrCfg(5, A, B)
	stored.FreeBindIp, stored.FreeAdvertisedIp = []byte{10, 0, 0, 3}, []byte{7, 7, 7, 7}

	alone := addrCfg(5, A, B)
	alone.FreeBindIp, alone.FreeAdvertisedIp = []byte{10, 0, 0, 4}, []byte{7, 7, 7, 8}
	if sameButBinds(stored, alone) {
		t.Fatal("a free pair that changed alone counts as a bind change")
	}
	moved := addrCfg(5, "10.0.0.9", B)
	moved.FreeBindIp, moved.FreeAdvertisedIp = []byte{10, 0, 0, 4}, []byte{7, 7, 7, 8}
	if sameButBinds(stored, moved) {
		t.Fatal("a free pair that the stored config could carry counts as a stand-in's")
	}
	// The stand-in's case: the new free address is the one dns stays on.
	standIn := addrCfg(5, A, B)
	hub := addrCfg(5, "10.0.0.9", B)
	hub.FreeBindIp, hub.FreeAdvertisedIp = netip.MustParseAddr(A).AsSlice(), []byte{7, 7, 7, 7}
	if !sameButBinds(standIn, hub) {
		t.Fatal("the stand-in with the old free pair is not the same config as the hub's")
	}
	// A move of the bind addresses with the free pair unchanged is the plain case.
	if !sameButBinds(stored, func() *hubv1.NodeConfig {
		c := addrCfg(5, "10.0.0.9", B)
		c.FreeBindIp, c.FreeAdvertisedIp = stored.FreeBindIp, stored.FreeAdvertisedIp
		return c
	}()) {
		t.Fatal("a bind move with the same free pair")
	}
}

func TestAFreePairChangeAloneUnderTheAppliedVersionIsRefused(t *testing.T) {
	const A, B = "10.0.0.1", "10.0.0.2"
	applied := addrCfg(5, A, B)
	applied.FreeBindIp, applied.FreeAdvertisedIp = []byte{10, 0, 0, 3}, []byte{7, 7, 7, 7}
	a, _ := bindAgent(t, applied, A, B)
	a.cfgVersion.Store(5)
	al := a.al.(*nopAlerts)

	resend := addrCfg(5, A, B)
	resend.FreeBindIp, resend.FreeAdvertisedIp = []byte{10, 0, 0, 4}, []byte{7, 7, 7, 8}
	a.onNodeConfig(context.Background(), resend)
	if al.n != 1 {
		t.Fatalf("alerts %d, want the refusal", al.n)
	}
	if cur := a.nodeCfg.Load(); cur != applied {
		t.Fatal("a free pair changed under the applied version was applied")
	}
	// Nor is it kept for the retry to apply later.
	a.bind.mu.Lock()
	held := a.bind.held
	a.bind.held = resend
	a.bind.mu.Unlock()
	if held != nil {
		t.Fatal("the refused build was kept as the held config")
	}
	a.retryBind(context.Background())
	if cur := a.nodeCfg.Load(); cur != applied {
		t.Fatal("the retry applied a free pair changed under the applied version")
	}
}

// B10N-r3-3: the address dns says it serves on is taken as the old one only when it is the
// one the applied config before named; an address it makes up is not.
func TestADNSBindThatIsNotAnAppliedAddressIsNeverTakenAsOld(t *testing.T) {
	a, _ := bindAgent(t, bindCfg(1, 1, 1))
	a.beginDNSMove(netip.MustParseAddr("10.0.0.1")) // 1 to 2, open
	for _, bad := range []string{"0.0.0.0", "::", "224.0.0.1", "203.0.113.7"} {
		a.onProxyState(&sock.Msg{Type: sock.TypeProxyState, ProxyState: &sock.ProxyState{DNSBind: bad, Listening: true}})
		a.beginDNSMove(netip.MustParseAddr("10.0.0.2")) // 2 to 3 before the first was confirmed
		if o, _ := a.bindOld(); o != netip.MustParseAddr("10.0.0.1") {
			t.Fatalf("dns_bind %s became the old address: %v", bad, o)
		}
	}
	// The unspecified and multicast ones are not even stored.
	if b := a.bindRun.dnsBound.Load(); b == nil || b.String() != "203.0.113.7" {
		t.Fatalf("stored dns_bind %v", b)
	}
}
