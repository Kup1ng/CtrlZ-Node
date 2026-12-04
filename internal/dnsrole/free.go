package dnsrole

import (
	"context"
	"net/netip"
	"sync"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// freeRetry is how often a free bind that failed is tried again, besides the try that
// each NodeConfig brings (SC 5.2b, p4-nodes 7.9a Listeners).
const freeRetry = time.Minute

// freeListeners owns the one Server of FREE_IP: Plain UDP and TCP 53 on free_bind_ip and
// nothing else. It is opened, moved and closed from the NodeConfig without a restart,
// and it never touches the DNS_IP server, so a free bind that fails (the address is not
// on the host, or taken) costs the free path alone.
//
// Why a Server of its own and not a second address on the DNS_IP one: the node tells a
// free query from an identified one by the socket the packet arrived on, so each role
// has its own sockets (bound to one address each, no SO_REUSEPORT, never a wildcard) and
// its own step-1 limits, which is what keeps a flood to FREE_IP out of the limits of
// DNS_IP (SC 5.2b test 5).
type freeListeners struct {
	ctx  context.Context
	base listen.Config // the DNS_IP server's config: ports, handler, cookies, observer
	cb   func(*listen.Server)
	sink *Sink

	mu   sync.Mutex
	want netip.Addr // what the NodeConfig asks for; invalid for none
	have netip.Addr // what is bound now; invalid for none
	srv  *listen.Server
	fail bool
}

func newFreeListeners(ctx context.Context, base listen.Config, sink *Sink, onReady func(*listen.Server)) *freeListeners {
	f := &freeListeners{ctx: ctx, base: base, sink: sink, cb: onReady}
	go f.retry()
	return f
}

// freeBindOf is the free_bind_ip of a NodeConfig, invalid when it has none.
func freeBindOf(c *hubv1.NodeConfig) netip.Addr {
	if c == nil {
		return netip.Addr{}
	}
	ip, ok := addrOf(c.FreeBindIp)
	if !ok || ip.IsUnspecified() || ip.IsMulticast() {
		return netip.Addr{}
	}
	return ip
}

// Set is called with the free_bind_ip of every NodeConfig, and once at start.
func (f *freeListeners) Set(ip netip.Addr) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.want = ip
	f.reconcile()
}

func (f *freeListeners) retry() {
	t := time.NewTicker(freeRetry)
	defer t.Stop()
	for {
		select {
		case <-f.ctx.Done():
			return
		case <-t.C:
			f.mu.Lock()
			if f.fail {
				f.reconcile()
			}
			f.mu.Unlock()
		}
	}
}

// reconcile makes what is bound match what is wanted. The caller holds mu.
func (f *freeListeners) reconcile() {
	if f.srv != nil && f.have == f.want {
		return
	}
	if f.srv != nil {
		// A moved or removed address closes the old sockets first: the new bind may be
		// the old one's neighbour, and nothing must answer on the address that was given up.
		f.srv.Close()
		f.srv, f.have = nil, netip.Addr{}
	}
	f.fail = false
	if !f.want.IsValid() {
		f.report()
		return
	}
	cfg := f.base
	cfg.Bind = f.want
	cfg.Transports = []listen.Transport{listen.UDP, listen.TCP}
	cfg.Free = true
	// The name-form exemption of L13 runs on DNS_IP only: the zone and the failover
	// probes depend on DNS_IP alone, and an exemption here would give a flood to FREE_IP a
	// way past its own limits. Limits are a fresh set, so FREE_IP fills only its own.
	cfg.Exempt = nil
	set, err := limits.NewSet(limits.Default())
	if err != nil {
		f.fail = true
		f.report()
		return
	}
	cfg.Limits = set
	srv, err := listen.Start(f.ctx, cfg)
	if err != nil {
		f.fail = true
		f.report()
		return
	}
	f.srv, f.have = srv, f.want
	f.report()
	if f.cb != nil {
		f.cb(srv)
	}
}

// report tells the agent whether the free bind is failing; it raises or ends the alert.
func (f *freeListeners) report() {
	if f.sink != nil {
		f.sink.SetFreeBindFailed(f.fail)
	}
}

// Close stops the free listeners.
func (f *freeListeners) Close() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.want = netip.Addr{}
	if f.srv != nil {
		f.srv.Close()
		f.srv, f.have = nil, netip.Addr{}
	}
}
