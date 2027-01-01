package agent

import (
	"context"
	"net/netip"
	"sync/atomic"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/nft"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

// The nftables guard of p4b-proxy 5.5 as a Part (B4). The table itself is applied
// by the agent's system loop through nft.Guard; this part is the timer that reads
// it back every 5 s, applies it again when it is missing or different, and raises
// the fault nft_failed while that fails. The Xray manager (B5) reads the same guard
// through Config.NftGuard: Check before it starts a slot, Changed to stop them.

// guardEvery is the read-back period (5.5).
const guardEvery = 5 * time.Second

type nftPart struct {
	g     *nft.Guard
	every time.Duration
	al    alert.Alerter
	// owed is that the fault has cleared and the journal does not say so yet: the clear
	// line is held to one a minute, and a heal that the bound swallowed would leave
	// nft_failed as the last word of a healthy node.
	owed atomic.Bool
}

// sayHealed writes the owed alert_clear, and keeps owing it while the journal refuses.
func (p *nftPart) sayHealed() {
	if p.owed.Load() && alert.TryClear(p.al, alert.NftFailed) {
		p.owed.Store(false)
	}
}

// wireNftGuard is the one block B4 adds to the boot code: the guard, the fault set
// it raises its fault in, and the part that runs it.
func wireNftGuard(cfg *Config) {
	if cfg.Faults == nil {
		cfg.Faults = NewFaults()
	}
	if cfg.NftGuard == nil {
		cfg.NftGuard = nft.NewGuard(cfg.Runner)
	}
	f := cfg.Faults
	p := &nftPart{g: cfg.NftGuard, every: guardEvery, al: cfg.Alert}
	cfg.NftGuard.OnFailure(func(failed bool) {
		f.Set(hubv1.NodeFault_NODE_FAULT_NFT_FAILED, failed)
		// The timer's own apply can fail with no pass of the system loop to say so, and a
		// clear with no line before it would be all the journal holds of it. It has a
		// subject of its own: a pass of the system loop says the cause right after this call,
		// and the one line a minute of the code would drop that for this.
		if failed && p.al != nil {
			p.al.Alert(alert.Alert{Code: alert.NftFailed, Subject: "guard", Detail: "the table of the agent is not in the kernel as wanted"})
		}
		p.owed.Store(!failed)
		p.sayHealed()
	})
	cfg.Parts = append(cfg.Parts, p)
}

func (p *nftPart) Run(ctx context.Context) {
	t := time.NewTicker(p.every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			p.g.Heal(ctx)
			p.sayHealed()
		}
	}
}

// Config and Heartbeat have nothing to do: the table follows the agent's own state,
// and the fault reaches the Heartbeat through Faults.
func (p *nftPart) Config(*hubv1.NodeConfig)   {}
func (p *nftPart) Heartbeat(*hubv1.Heartbeat) {}

// proxyNft is what the proxy chains of the table need, or nil when the node cannot
// have them yet: no proxy address, or an account that does not exist. A node with
// nil here still gets the table of P4, and the guard says off for it (nft.Guard).
func (a *Agent) proxyNft() *nft.ProxyParams {
	if a.cfg.NftGuard == nil {
		return nil // no guard: this agent is not running the proxy role's table
	}
	ip := a.cfg.Conf.ProxyBindIP
	nc := a.nodeCfg.Load()
	if nc != nil {
		if v, ok := addrOf(nc.ProxyBindIp); ok {
			ip = v
		}
	}
	if !ip.IsValid() {
		return nil
	}
	lookup := a.cfg.LookupUIDs
	if lookup == nil {
		lookup = func(names ...string) ([]uint32, error) { return sock.LookupUIDs(nil, names...) }
	}
	u, err := lookup(sock.UserXray, sock.UserProxy, sock.UserBlock, sock.UserDNS, sock.UserAgent)
	if err != nil || len(u) != 5 {
		a.al.Alert(alert.Alert{Code: alert.NftFailed, Detail: "an account of the proxy chains is unknown"})
		return nil
	}
	deny := a.nodeAddrs()
	// A change of the Xray base waits for a drain (internal/xray, cutsDrain) on the word
	// that these chains refuse whatever it adds, so the panel's addresses come from the
	// base's own source too.
	if a.cfg.PanelDeny != nil {
		deny = append(deny, a.cfg.PanelDeny()...)
	}
	add := func(b []byte) {
		if v, ok := addrOf(b); ok {
			deny = append(deny, v)
		}
	}
	if nc != nil {
		add(nc.ProxyAdvertisedIp)
	}
	for _, v := range []netip.Addr{a.cfg.Conf.ProxyBindIP, a.cfg.Conf.ProxyAdvertisedIP} {
		if v.IsValid() {
			deny = append(deny, v.Unmap())
		}
	}
	if m := a.member(); m != nil {
		for _, n := range m.Nodes {
			add(n.ProxyIp)
		}
	}
	_, proxyOld := a.bindOld()
	// A move of the proxy off the address that dns now serves on (a rotation, staged by
	// localize) leaves it in proxyOld for the grace; the table refuses PROXY_IP's old
	// address being DNS_IP, and one bad line must not turn the whole guard off.
	if proxyOld.IsValid() && proxyOld.Unmap() == a.dnsIP().Unmap() {
		proxyOld = netip.Addr{}
	}
	return &nft.ProxyParams{
		ProxyIP:    ip,
		ProxyIPOld: proxyOld,
		Uids:       nft.Uids{Xray: u[0], Proxy: u[1], Block: u[2], DNS: u[3], Agent: u[4]},
		Unbound:    unbound.DefaultParams(unbound.Identified).Listen,
		DenyAddrs:  deny,
	}
}
