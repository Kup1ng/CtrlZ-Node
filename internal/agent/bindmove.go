package agent

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/nodecfg"
)

// The bind change of p4b-proxy 9.1, on the agent side.
//
// The hub sends a NodeConfig whose dns_bind_ip or proxy_bind_ip is new. The agent checks
// that each new address is on a local interface. An address that is not is left out: the
// rest of the config is applied with the old address in its place, in use and on disk,
// bind_error says which, and every 30 s the agent looks again (retryBind). An address
// that is local is applied: nftables gets both the old and the new address, dns opens a
// second listener on the new one and closes the old (no restart; only a Plain-only dns is
// still restarted, system.go), proxy does the same, and the peer listener moves in the
// same order (peer.reconcileListener). The old addresses stay in the table for a grace
// after the move, so a connection of the old listener does not meet conntrack mid-way.
//
// The agent knows dns has moved from proxy_state.dns_bind, the address dns serves on. Until
// then the node reports the version dns still runs on and drops a role clear (a clear
// decided on the old address says nothing of the new one), as it does during a restart.

const (
	// bindEveryDefault is how often the loop looks at the moves under way.
	bindEveryDefault = 5 * time.Second
	// bindRetryDefault is the retry of an address that was not local (9.1).
	bindRetryDefault = 30 * time.Second
	// bindJudgeDefault is how long a move may take before bind_error says it failed
	// (9.1: dns_failed after 30 s).
	bindJudgeDefault = 30 * time.Second
	// bindGrace is how long the old addresses stay in nftables once a move is done.
	bindGrace = 60 * time.Second
)

// bindState is what the agent keeps of the bind change.
type bindState struct {
	mu sync.Mutex
	// held is the hub's whole config while an address of it waits to become local; nil
	// when every address is applied. It holds the Xray fragments, in memory only, as the
	// config worker's own copy does.
	held *hubv1.NodeConfig
	// heldErr is what bind_error says while held is set: an address that is not local, or a
	// move that has to wait for the other role (stage). None when held is nil.
	heldErr hubv1.BindError
	// trailOn says the stored config carries a stand-in for an address of held, so the
	// version the Heartbeat reports stays at trail, the version served before it. The
	// address, once it is applied under the same version, then moves the version up, and
	// the hub, which sends a role clear only when that version changes or a stream starts,
	// judges the new address afresh (B10N-r1-5).
	trailOn bool
	trail   uint64
	// dnsOld and proxyOld are the addresses a move left; nftables keeps them until the
	// move is done and its grace is over.
	dnsOld, proxyOld     netip.Addr
	dnsSince, proxySince time.Time
	dnsGrace, proxyGrace time.Time
	lastRetry            time.Time
}

// bindRun is the agent's atomics for the moves, kept apart from bindState so the socket
// reader never takes a lock that a disk write holds.
type bindRun struct {
	dnsMoving atomic.Bool
	dnsBound  atomic.Pointer[netip.Addr] // the address dns last said it serves on
	proxyUp   atomic.Bool
	proxyAt   atomic.Int64
	wake      chan struct{}
}

// isLocal says whether ip is an address of this host. Without the seam (a test) every
// address is.
func (a *Agent) isLocal(ip netip.Addr) bool {
	if a.cfg.LocalAddrs == nil {
		return true
	}
	have, err := a.cfg.LocalAddrs()
	if err != nil {
		// A host that cannot list its addresses cannot say an address is missing: the
		// config is applied as before, and dns and proxy report if they cannot bind.
		return true
	}
	ip = ip.Unmap()
	for _, h := range have {
		if h.Unmap() == ip {
			return true
		}
	}
	return false
}

// hostAddrs is the production LocalAddrs: the addresses of the host's interfaces.
func hostAddrs() ([]netip.Addr, error) {
	as, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, x := range as {
		if p, err := netip.ParsePrefix(x.String()); err == nil {
			out = append(out, p.Addr().Unmap())
		}
	}
	return out, nil
}

// proxyIP is the PROXY_IP the proxy is configured to listen on: the NodeConfig's bind
// address, else agent.conf's.
func (a *Agent) proxyIP() netip.Addr {
	if c := a.nodeCfg.Load(); c != nil {
		if ip, ok := addrOf(c.ProxyBindIp); ok {
			return ip
		}
	}
	return a.cfg.Conf.ProxyBindIP
}

// bindVerdict is what localize found in a hub config.
type bindVerdict struct {
	err hubv1.BindError // bind_error while the config is held; none when every address is applied
	// standIn says the config to store carries an address in use in place of one of the
	// hub's, so it is not the hub's config and retryBind has to look again.
	standIn bool
	// whole says not even a stand-in can be stored (it would not validate, or dns and proxy
	// would share an address): nothing of the config is applied until it can be.
	whole bool
}

// localize returns c with each new bind address that cannot be opened now replaced by the
// address in use. It returns c itself when nothing was replaced. Two things hold an
// address back: it is not on a local interface (9.1), or it is the address the other
// role still holds, which would leave both listeners on :443 waiting for each other and
// the nftables table with DNS_IP equal to PROXY_IP, which it refuses (B10N-r1-6).
func (a *Agent) localize(c *hubv1.NodeConfig) (*hubv1.NodeConfig, bindVerdict) {
	out := c
	var v bindVerdict
	note := func(e hubv1.BindError) {
		if v.err == hubv1.BindError_BIND_ERROR_UNSPECIFIED {
			v.err = e
		}
	}
	stand := func() {
		if out == c {
			out = proto.Clone(c).(*hubv1.NodeConfig)
		}
		v.standIn = true
	}
	dcur, pcur := a.dnsIP().Unmap(), a.proxyIP().Unmap()
	nd, _ := addrOf(c.DnsBindIp)
	np, _ := addrOf(c.ProxyBindIp)

	// Not local. With no address in use there is nothing to stand in for the new one, so it
	// is applied as it is and bind_error says it is not on the host.
	// The address that was applied for want of one to stand in for it stays judged until it
	// is local, so the retry keeps saying so instead of finding it "in use" after the first.
	ro := a.reportOnly()
	dnsNL := nd.IsValid() && (nd != dcur || ro == hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL) && !a.isLocal(nd)
	proxyNL := np.IsValid() && (np != pcur || ro == hubv1.BindError_BIND_ERROR_PROXY_NOT_LOCAL) && !a.isLocal(np)
	// Staged: the address is the one the other role is on, or is leaving.
	dnsStaged := nd.IsValid() && dcur.IsValid() && nd != dcur && !dnsNL && a.proxyOccupies(nd, pcur)
	proxyStaged := np.IsValid() && pcur.IsValid() && np != pcur && !proxyNL && a.dnsOccupies(np, dcur)

	if dnsNL {
		note(hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL)
	}
	if proxyNL {
		note(hubv1.BindError_BIND_ERROR_PROXY_NOT_LOCAL)
	}
	// A staged move has no value of its own in the enum: the move has not happened, which
	// is what dns_failed and proxy_failed say.
	if dnsStaged {
		note(hubv1.BindError_BIND_ERROR_DNS_FAILED)
	}
	if proxyStaged {
		note(hubv1.BindError_BIND_ERROR_PROXY_FAILED)
	}
	// An address equal to the one in use needs no stand-in: the config is the hub's as sent,
	// and calling it a stand-in would make the retry hold the Heartbeat's version back for a
	// config that is served in full (B10N-r2-1).
	if (dnsNL || dnsStaged) && dcur.IsValid() && nd != dcur {
		stand()
		out.DnsBindIp = dcur.AsSlice()
	}
	if (proxyNL || proxyStaged) && pcur.IsValid() && np != pcur {
		stand()
		out.ProxyBindIp = pcur.AsSlice()
	}
	if v.standIn {
		// What would be stored must validate and must not give one address to two roles.
		// Only a collision that the stand-in makes is the node's to refuse: a hub config that
		// names one address for both roles, or a node already running so, is applied as it was
		// before B10 (nftables reports what it cannot render, nft_failed). Holding those whole
		// stopped every config of such a node, the lab's among them.
		d, p := effective(out.DnsBindIp), effective(out.ProxyBindIp)
		madeHere := d.IsValid() && d == p && nd != np && !(dcur.IsValid() && dcur == pcur)
		if madeHere {
			v.whole = true
			note(hubv1.BindError_BIND_ERROR_DNS_FAILED)
		} else if wire.ValidateNodeConfig(out) != nil {
			// The usual cause: the stand-in keeps dns on the address a new free_bind_ip now
			// takes. The free pair of the config in use goes in with it, so the rest of the
			// config is applied and not held with it (B10N-r2-5).
			if cur := a.nodeCfg.Load(); cur != nil {
				out.FreeBindIp, out.FreeAdvertisedIp = cur.FreeBindIp, cur.FreeAdvertisedIp
			}
			if wire.ValidateNodeConfig(out) != nil {
				v.whole = true
			}
		}
	}
	return out, v
}

func effective(b []byte) netip.Addr {
	ip, _ := addrOf(b)
	return ip
}

// reportOnly is the not_local error of a config that was applied as the hub sent it,
// because there was no address in use to stand in for the new one.
func (a *Agent) reportOnly() hubv1.BindError {
	a.bind.mu.Lock()
	defer a.bind.mu.Unlock()
	if a.bind.held != nil && !a.bind.trailOn {
		switch a.bind.heldErr {
		case hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL, hubv1.BindError_BIND_ERROR_PROXY_NOT_LOCAL:
			return a.bind.heldErr
		}
	}
	return hubv1.BindError_BIND_ERROR_UNSPECIFIED
}

// proxyOccupies says whether the proxy holds x: it is the address in use, or the one a
// move that is not confirmed yet is leaving.
func (a *Agent) proxyOccupies(x, pcur netip.Addr) bool {
	if x == pcur {
		return true
	}
	a.bind.mu.Lock()
	defer a.bind.mu.Unlock()
	return a.bind.proxyOld.IsValid() && a.bind.proxyOld.Unmap() == x && !a.bind.proxySince.IsZero()
}

func (a *Agent) dnsOccupies(x, dcur netip.Addr) bool {
	if x == dcur {
		return true
	}
	a.bind.mu.Lock()
	defer a.bind.mu.Unlock()
	return a.bind.dnsOld.IsValid() && a.bind.dnsOld.Unmap() == x && a.bindRun.dnsMoving.Load()
}

// setBindHeld records what localize found. held is the hub's config. prior is the version
// served before a config that is held for the first time. Called with a.mu held when
// the config is applied (so the version in syncServedLocked follows at once), and by the
// callers that apply nothing under a.mu below.
func (a *Agent) setBindHeld(held *hubv1.NodeConfig, v bindVerdict, prior uint64) {
	a.bind.mu.Lock()
	defer a.bind.mu.Unlock()
	if v.err == hubv1.BindError_BIND_ERROR_UNSPECIFIED {
		a.bind.held, a.bind.heldErr, a.bind.trailOn = nil, v.err, false
		return
	}
	a.bind.held, a.bind.heldErr = held, v.err
	switch {
	case v.whole:
		// Nothing of this config is stored, so what is stored (and whether it is a stand-in)
		// stays as it was, and so does the version served (B10N-r2-2).
	case !v.standIn:
		a.bind.trailOn = false
	case !a.bind.trailOn:
		a.bind.trailOn, a.bind.trail = true, prior
	}
}

// noteBindHeldNow is setBindHeld for a config that is not applied now (the stored one, or
// one still waiting): the version served follows the change under a.mu.
func (a *Agent) noteBindHeldNow(held *hubv1.NodeConfig, v bindVerdict, prior uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.setBindHeld(held, v, prior)
	a.syncServedLocked()
}

// servedTrail is the version the Heartbeat reports at most while a stand-in is stored.
func (a *Agent) servedTrail() (uint64, bool) {
	a.bind.mu.Lock()
	defer a.bind.mu.Unlock()
	return a.bind.trail, a.bind.trailOn
}

// sameButBinds says whether two configs differ in their bind addresses alone: stored is the
// config in use, kept the one that would replace it under the same version.
//
// The free pair may differ as well, but only with the bind addresses and only for the reason
// localize freezes it: the stored stand-in could not take the hub's new free pair (it would
// give one address to two roles), so the old pair was stored with it. A free pair that
// differs alone, or beside bind addresses that the stored config could carry, is other
// content under the applied version, and that is refused (N4-r2-3, B10N-r3-1, B10N-r3-2).
// The reason is judged from the two configs, not from what the agent remembers, so it holds
// after a restart too.
func sameButBinds(stored, kept *hubv1.NodeConfig) bool {
	cx, cy := proto.Clone(stored).(*hubv1.NodeConfig), proto.Clone(kept).(*hubv1.NodeConfig)
	cx.DnsBindIp, cy.DnsBindIp, cx.ProxyBindIp, cy.ProxyBindIp = nil, nil, nil, nil
	cx.FreeBindIp, cy.FreeBindIp, cx.FreeAdvertisedIp, cy.FreeAdvertisedIp = nil, nil, nil, nil
	if !proto.Equal(cx, cy) {
		return false
	}
	if bytes.Equal(stored.FreeBindIp, kept.FreeBindIp) && bytes.Equal(stored.FreeAdvertisedIp, kept.FreeAdvertisedIp) {
		return true
	}
	if effective(stored.DnsBindIp) == effective(kept.DnsBindIp) && effective(stored.ProxyBindIp) == effective(kept.ProxyBindIp) {
		return false
	}
	probe := proto.Clone(stored).(*hubv1.NodeConfig)
	probe.FreeBindIp, probe.FreeAdvertisedIp = kept.FreeBindIp, kept.FreeAdvertisedIp
	return wire.ValidateNodeConfig(probe) != nil
}

// retryBind looks again at a config that was held back: an address that was not local, or
// a move that waited for the other role. When it can go now, the config is applied with it.
// It is the only place besides onNodeConfig that applies one, and takes the same lock.
func (a *Agent) retryBind(ctx context.Context) {
	a.cfgApplyMu.Lock()
	defer a.cfgApplyMu.Unlock()
	a.bind.mu.Lock()
	held := a.bind.held
	a.bind.mu.Unlock()
	// A config older than the applied one was replaced by it; a newer one that was held
	// whole (nothing of it stored) is applied here as well.
	if held == nil || held.Version < a.cfgVersion.Load() {
		return
	}
	// Under the applied version only the same config with its bind addresses may go in; other
	// content under it was refused (N4-r2-3) and a retry must not undo the refusal (B10N-r2-3).
	if held.Version == a.cfgVersion.Load() {
		if cur := a.nodeCfg.Load(); cur == nil || !sameButBinds(cur, nodecfg.Strip(held)) {
			return
		}
	}
	c, v := a.localize(held)
	if v.whole {
		a.noteBindHeldNow(held, v, 0)
		return
	}
	kept := nodecfg.Strip(c)
	if cur := a.nodeCfg.Load(); cur != nil && proto.Equal(cur, kept) {
		// Still nothing to move, but what bind_error says may have changed.
		a.noteBindHeldNow(held, v, 0)
		return
	}
	a.applyBound(ctx, held, c, kept, v)
}

// beginDNSMove is called with a.mu held when a NodeConfig that moves DNS_IP is applied
// to a dns that runs the full path. A dns that is restarted anyway needs none.
//
// prev is the address of the config applied before, which is not always the one dns
// serves on: a move that has not finished leaves dns on the address it began from. While
// one is open that address stays the old one, so a third address does not make the table
// forget the listener that is still serving (B10N-r1-3, B10N-r1-7).
func (a *Agent) beginDNSMove(prev netip.Addr) {
	if a.dnsRestart.Load() || a.dnsRestarting.Load() {
		return
	}
	a.bind.mu.Lock()
	if !a.bindRun.dnsMoving.Load() || !a.bind.dnsOld.IsValid() {
		a.bind.dnsOld, a.bind.dnsSince = prev, a.now()
	} else if b := a.bindRun.dnsBound.Load(); b != nil && *b == prev.Unmap() {
		// dns has said it serves on the address the config applied before names: that is the
		// address the table must keep, though the first move began from another one (B10N-r2-6).
		// Only that address is taken: dns_bind is what the dns process says, and an address it
		// makes up must not reach nftables, the Xray deny list or bind-old (B10N-r3-3).
		a.bind.dnsOld = prev
	}
	a.bind.dnsGrace = time.Time{}
	a.bind.mu.Unlock()
	a.bindRun.dnsMoving.Store(true)
	a.persistBindOld()
}

// beginProxyMove is beginDNSMove for the proxy. A move is open while it has not been
// confirmed (proxySince set).
func (a *Agent) beginProxyMove(prev netip.Addr) {
	a.bind.mu.Lock()
	if a.bind.proxySince.IsZero() || !a.bind.proxyOld.IsValid() {
		a.bind.proxyOld, a.bind.proxySince = prev, a.now()
	}
	a.bind.proxyGrace = time.Time{}
	a.bind.mu.Unlock()
	a.persistBindOld()
}

// The old addresses are kept on disk while a move is open or in its grace. They were in
// memory only, so an agent that restarted mid-move forgot the address a listener still
// served on, and its table lost the notrack rules there (B10N-r1-7).
func (a *Agent) bindOldPath() string {
	if a.root == nil || a.fsw == nil {
		return ""
	}
	return filepath.Join(a.root.Path(store.DirConfig), "bind-old")
}

func (a *Agent) persistBindOld() {
	path := a.bindOldPath()
	if path == "" {
		return
	}
	d, p := a.bindOld()
	if !d.IsValid() && !p.IsValid() {
		_ = os.Remove(path)
		return
	}
	line := func(k string, ip netip.Addr) string {
		if !ip.IsValid() {
			return ""
		}
		return k + "=" + ip.Unmap().String() + "\n"
	}
	// A write that fails costs only the restart case; the move itself goes on.
	_ = a.fsw.WriteFile(path, []byte(line("dns", d)+line("proxy", p)), 0o640)
}

// loadBindOld reads what persistBindOld wrote, at start: a move that was open is open
// again, judged from now, so the old address stays in the table and a role clear waits
// for dns to say where it serves.
func (a *Agent) loadBindOld() {
	path := a.bindOldPath()
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	for _, ln := range strings.Split(string(b), "\n") {
		k, v, ok := strings.Cut(ln, "=")
		ip, err := netip.ParseAddr(v)
		if !ok || err != nil {
			continue
		}
		ip = ip.Unmap()
		a.bind.mu.Lock()
		switch k {
		case "dns":
			if !a.cfg.NoSystem {
				a.bind.dnsOld, a.bind.dnsSince = ip, a.now()
				a.bindRun.dnsMoving.Store(true)
			}
		case "proxy":
			if !a.cfg.NoSystem {
				a.bind.proxyOld, a.bind.proxySince = ip, a.now()
			}
		}
		a.bind.mu.Unlock()
	}
}

// onProxyState takes dns's `proxy_state`: the address it serves on, and whether the proxy
// listens. It runs on the socket's reader and only stores and pokes.
func (a *Agent) onProxyState(m *sock.Msg) {
	if m.Type != sock.TypeProxyState || m.ProxyState == nil {
		return
	}
	s := m.ProxyState
	a.bindRun.proxyUp.Store(s.Listening)
	a.bindRun.proxyAt.Store(a.now().UnixNano())
	if ip, err := netip.ParseAddr(s.DNSBind); err == nil && !ip.IsUnspecified() && !ip.IsMulticast() {
		ip = ip.Unmap()
		a.bindRun.dnsBound.Store(&ip)
	}
	select {
	case a.bindRun.wake <- struct{}{}:
	default:
	}
}

func (a *Agent) proxyListens(now time.Time) bool {
	at := a.bindRun.proxyAt.Load()
	return at != 0 && now.Sub(time.Unix(0, at)) < proxyStateFresh && a.bindRun.proxyUp.Load()
}

// finishDNSMove is the tail of a move that dns reported done, as finishDNSRestart is of a
// restart: the version the Heartbeat reports moves up to the applied one, and the clear
// of the role hold is taken again. owedMu orders it against a NodeConfig being applied.
func (a *Agent) finishDNSMove(now time.Time) {
	a.owedMu.Lock()
	defer a.owedMu.Unlock()
	a.mu.Lock()
	defer a.mu.Unlock()
	// Judged again under the locks: a newer config may have moved the address again.
	b := a.bindRun.dnsBound.Load()
	if b == nil || *b != a.dnsIP() || !a.bindRun.dnsMoving.Swap(false) {
		return
	}
	a.bind.mu.Lock()
	a.bind.dnsSince, a.bind.dnsGrace = time.Time{}, now.Add(bindGrace)
	a.bind.mu.Unlock()
	a.syncServedLocked()
}

// bindError is what the Heartbeat says of the bind change: none, or the first of an
// address that is not local, a dns that has not moved in time, a proxy that is not
// listening in time.
func (a *Agent) bindError() hubv1.BindError {
	now := a.now()
	judge := a.cfg.BindJudge
	if judge == 0 {
		judge = bindJudgeDefault
	}
	a.bind.mu.Lock()
	defer a.bind.mu.Unlock()
	if a.bind.heldErr != hubv1.BindError_BIND_ERROR_UNSPECIFIED {
		return a.bind.heldErr
	}
	if a.bindRun.dnsMoving.Load() && !a.bind.dnsSince.IsZero() && now.Sub(a.bind.dnsSince) >= judge {
		return hubv1.BindError_BIND_ERROR_DNS_FAILED
	}
	if !a.bind.proxySince.IsZero() && now.Sub(a.bind.proxySince) >= judge && !a.proxyListens(now) {
		return hubv1.BindError_BIND_ERROR_PROXY_FAILED
	}
	return hubv1.BindError_BIND_ERROR_UNSPECIFIED
}

// bindOld is the pair of addresses nftables still holds beside the new ones.
func (a *Agent) bindOld() (dnsOld, proxyOld netip.Addr) {
	a.bind.mu.Lock()
	defer a.bind.mu.Unlock()
	return a.bind.dnsOld, a.bind.proxyOld
}

// checkMoves ends what is done: a dns that serves on the address of the config, a proxy
// that has listened since the judge time, and the grace of the old addresses.
func (a *Agent) checkMoves() {
	now := a.now()
	judge := a.cfg.BindJudge
	if judge == 0 {
		judge = bindJudgeDefault
	}
	if a.bindRun.dnsMoving.Load() {
		if b := a.bindRun.dnsBound.Load(); b != nil && *b == a.dnsIP() {
			a.finishDNSMove(now)
		}
	}
	poke := false
	a.bind.mu.Lock()
	if !a.bind.proxySince.IsZero() && now.Sub(a.bind.proxySince) >= judge && a.proxyListens(now) {
		a.bind.proxySince, a.bind.proxyGrace = time.Time{}, now.Add(bindGrace)
	}
	if a.bind.dnsOld.IsValid() && !a.bindRun.dnsMoving.Load() && !a.bind.dnsGrace.IsZero() && !now.Before(a.bind.dnsGrace) {
		a.bind.dnsOld, a.bind.dnsGrace, poke = netip.Addr{}, time.Time{}, true
	}
	if a.bind.proxyOld.IsValid() && a.bind.proxySince.IsZero() && !a.bind.proxyGrace.IsZero() && !now.Before(a.bind.proxyGrace) {
		a.bind.proxyOld, a.bind.proxyGrace, poke = netip.Addr{}, time.Time{}, true
	}
	a.bind.mu.Unlock()
	if poke {
		a.persistBindOld()
		a.pokeSystem() // the table without the old addresses
	}
}

// bindLoop looks at the moves under way, and every BindRetry at an address that was
// not local.
func (a *Agent) bindLoop(ctx context.Context) {
	every, retry := a.cfg.BindEvery, a.cfg.BindRetry
	if every == 0 {
		every = bindEveryDefault
	}
	if retry == 0 {
		retry = bindRetryDefault
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.bindRun.wake:
		}
		a.checkMoves()
		a.bind.mu.Lock()
		due := a.bind.held != nil && a.now().Sub(a.bind.lastRetry) >= retry
		if due {
			a.bind.lastRetry = a.now()
		}
		a.bind.mu.Unlock()
		if due {
			a.retryBind(ctx)
		}
	}
}
