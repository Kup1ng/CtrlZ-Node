package agent

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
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
	held     *hubv1.NodeConfig
	notLocal hubv1.BindError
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

// localize returns c with each new bind address that is not on this host replaced by the
// address in use. It returns c itself when nothing was replaced.
func (a *Agent) localize(c *hubv1.NodeConfig) (out *hubv1.NodeConfig, dnsNL, proxyNL bool) {
	out = c
	swap := func(field *[]byte, cur netip.Addr) bool {
		next, ok := addrOf(*field)
		if !ok || !cur.IsValid() || next == cur.Unmap() || a.isLocal(next) {
			return false
		}
		if out == c {
			out = proto.Clone(c).(*hubv1.NodeConfig)
		}
		return true
	}
	cur := a.dnsIP()
	if swap(&c.DnsBindIp, cur) {
		out.DnsBindIp, dnsNL = cur.Unmap().AsSlice(), true
	}
	pcur := a.proxyIP()
	if swap(&c.ProxyBindIp, pcur) {
		out.ProxyBindIp, proxyNL = pcur.Unmap().AsSlice(), true
	}
	return out, dnsNL, proxyNL
}

// noteBindHeld remembers the hub's config while an address of it is not local, and
// forgets it when none is.
func (a *Agent) noteBindHeld(held *hubv1.NodeConfig, dnsNL, proxyNL bool) {
	a.bind.mu.Lock()
	defer a.bind.mu.Unlock()
	switch {
	case dnsNL:
		a.bind.held, a.bind.notLocal = held, hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL
	case proxyNL:
		a.bind.held, a.bind.notLocal = held, hubv1.BindError_BIND_ERROR_PROXY_NOT_LOCAL
	default:
		a.bind.held, a.bind.notLocal = nil, hubv1.BindError_BIND_ERROR_UNSPECIFIED
	}
}

// sameButBinds says whether two configs differ in their bind addresses alone.
func sameButBinds(x, y *hubv1.NodeConfig) bool {
	cx, cy := proto.Clone(x).(*hubv1.NodeConfig), proto.Clone(y).(*hubv1.NodeConfig)
	cx.DnsBindIp, cy.DnsBindIp, cx.ProxyBindIp, cy.ProxyBindIp = nil, nil, nil, nil
	return proto.Equal(cx, cy)
}

// retryBind looks again at an address that was not local. When it is now, the config is
// applied with it. It is the only place besides onNodeConfig that applies one, and takes
// the same lock.
func (a *Agent) retryBind(ctx context.Context) {
	a.cfgApplyMu.Lock()
	defer a.cfgApplyMu.Unlock()
	a.bind.mu.Lock()
	held := a.bind.held
	a.bind.mu.Unlock()
	if held == nil || held.Version != a.cfgVersion.Load() {
		return
	}
	c, dnsNL, proxyNL := a.localize(held)
	a.noteBindHeld(held, dnsNL, proxyNL)
	kept := nodecfg.Strip(c)
	if cur := a.nodeCfg.Load(); cur != nil && proto.Equal(cur, kept) {
		return // still nothing to move
	}
	a.applyBound(ctx, c, kept)
}

// beginDNSMove is called with a.mu held when a NodeConfig that moves DNS_IP is applied
// to a dns that runs the full path. A dns that is restarted anyway needs none.
func (a *Agent) beginDNSMove(prev netip.Addr) {
	if a.dnsRestart.Load() || a.dnsRestarting.Load() {
		return
	}
	a.bind.mu.Lock()
	a.bind.dnsOld, a.bind.dnsSince, a.bind.dnsGrace = prev, a.now(), time.Time{}
	a.bind.mu.Unlock()
	a.bindRun.dnsMoving.Store(true)
}

func (a *Agent) beginProxyMove(prev netip.Addr) {
	a.bind.mu.Lock()
	a.bind.proxyOld, a.bind.proxySince, a.bind.proxyGrace = prev, a.now(), time.Time{}
	a.bind.mu.Unlock()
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
	if ip, err := netip.ParseAddr(s.DNSBind); err == nil {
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
	if a.bind.notLocal != hubv1.BindError_BIND_ERROR_UNSPECIFIED {
		return a.bind.notLocal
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
