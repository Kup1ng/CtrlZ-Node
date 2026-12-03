package dnsrole

import (
	"context"
	"net/netip"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// The bind change of p4b-proxy 9.1, on the dns side.
//
// A NodeConfig that moves dns_bind_ip no longer restarts dns. The old restart dropped
// every Grant and every proxied connection, and a node whose new address would not
// bind was left with nothing. Here dns starts a second listen.Server on the new
// address with the same handler, limits and cookies, gives it to the drain rule, and
// only then closes the old one. While the new one cannot start the old one serves
// and dns tries again every bindRetry; the agent sees that in `proxy_state.dns_bind`,
// which names the address dns serves on, and reports dns_failed after 30 s.
//
// Encrypted DNS connections close with the old server (their listener is gone); Grants
// live in the query path and are not touched. Only a Plain-only dns (P4 7.2) is still
// restarted by the agent: it runs a server of two transports and no handler of the
// full path, and the first NodeConfig has to give it all of them.

// bindRetry is how often a bind that failed is tried again, besides the try that each
// NodeConfig brings.
const bindRetry = 5 * time.Second

// mainListeners owns the Server of DNS_IP and follows the address of the NodeConfig.
type mainListeners struct {
	ctx   context.Context
	base  listen.Config // everything but the address: ports, handler, limits, cookies
	drain *drainCtl
	env   *Env
	ready func(*listen.Server)
	retry time.Duration

	mu   sync.Mutex
	srv  *listen.Server
	have netip.Addr // what is bound now
	want netip.Addr // what the NodeConfig asks for
}

// newMainListeners adopts the server dns started with. A Plain-only dns never gets one:
// its restart, not a move, takes it to the first NodeConfig.
func newMainListeners(ctx context.Context, base listen.Config, srv *listen.Server, have netip.Addr, d *drainCtl, env *Env, ready func(*listen.Server), retry time.Duration) *mainListeners {
	m := &mainListeners{ctx: ctx, base: base, srv: srv, have: have, want: have, drain: d, env: env, ready: ready, retry: retry}
	env.setBound(have)
	go m.retryLoop()
	return m
}

// Set is called with the dns_bind_ip of every NodeConfig.
func (m *mainListeners) Set(ip netip.Addr) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !ip.IsValid() || ip.IsUnspecified() || ip.IsMulticast() {
		return // the validator refuses such a config; one that gets here changes nothing
	}
	m.want = ip
	m.reconcile()
}

func (m *mainListeners) retryLoop() {
	t := time.NewTicker(m.retry)
	defer t.Stop()
	for {
		select {
		case <-m.ctx.Done():
			return
		case <-t.C:
			m.mu.Lock()
			if m.want != m.have {
				m.reconcile()
			}
			m.mu.Unlock()
		}
	}
}

// reconcile moves the server to the wanted address. The caller holds mu.
func (m *mainListeners) reconcile() {
	if m.srv == nil || m.have == m.want || m.ctx.Err() != nil {
		return
	}
	cfg := m.base
	cfg.Bind = m.want
	next, err := listen.Start(m.ctx, cfg)
	if err != nil {
		return // the old one serves, and the next try is in bindRetry
	}
	old := m.srv
	m.srv, m.have = next, m.want
	// The drain rule follows the server in use: a plan that was running on the old one
	// starts again on the new one from what is left of the rule's time.
	m.drain.reattach(next)
	m.env.setBound(m.have)
	old.Close()
	if m.ready != nil {
		m.ready(next)
	}
}

// Server is the Server in use.
func (m *mainListeners) Server() *listen.Server {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.srv
}

// Close stops the server in use.
func (m *mainListeners) Close() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.want = m.have // nothing is tried after a close
	if m.srv != nil {
		m.srv.Close()
	}
}

// followConfigBind hands the dns_bind_ip of the NodeConfig held now to ml. It runs for
// every NodeConfig and once more right after ml is published: a config that arrived
// while the first listeners were still opening found no ml to tell, and ml's retry loop
// only chases what Set told it (B10N-r1-2).
func followConfigBind(ml *mainListeners, env *Env) {
	if ip, ok := addrOf(env.Config().GetDnsBindIp()); ok {
		ml.Set(ip)
	}
}
