package main

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/conf"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
)

// xrayNodeAddrs returns the list of addresses that the Xray manager adds to the
// finalRules of `direct` and of every freedom outbound (p4b-proxy 7.4): the panel, and
// the DNS and proxy address of every node of the applied table, the node's own
// addresses from agent.conf included. The manager adds the six addresses of the
// applied NodeConfig itself (Manager.Config: the dns, proxy and free bind and advertised
// addresses), so an address that the hub moved is
// covered there. The manager reads this list at every reconcile, so it never waits for
// a lookup and reads one small file; a change of the list is a change of the base and
// rebuilds the idle slot (7.5 step 5). It gives the agent the panel's part of the list as well
// (cfg.PanelDeny), so that nftables refuses what finalRules does while a slot drains.
func xrayNodeAddrs(cfg *agent.Config) func() []netip.Addr {
	hub := &hubAddrs{ac: cfg.Conf, lookup: lookupHub(identifiedUnbound), alert: cfg.Alert, file: filepath.Join(cfg.Root, hubAddrsFile)}
	hub.prime()
	cfg.PanelDeny = hub.get
	return func() []netip.Addr {
		var out []netip.Addr
		add := func(a netip.Addr) {
			if a.IsValid() {
				out = append(out, a.Unmap())
			}
		}
		// The free addresses (D82) are in nftables' list through nodeAddrList; they are here
		// too, so finalRules holds the same set as the firewall (5.5).
		for _, a := range []netip.Addr{cfg.Conf.DNSBindIP, cfg.Conf.DNSAdvertisedIP, cfg.Conf.ProxyBindIP, cfg.Conf.ProxyAdvertisedIP,
			cfg.Conf.FreeBindIP, cfg.Conf.FreeAdvertisedIP} {
			add(a)
		}
		for _, a := range hub.get() {
			add(a)
		}
		for _, a := range memberAddrs(store.PeekMemberAt(cfg.Root)) {
			add(a)
		}
		return out
	}
}

// memberAddrs is the dns_ip, proxy_ip and free_ip of every node of a table, as far as
// the contract carries them. IPv6 ones are returned too: finalRules drops them as part
// of the whole IPv6 family (blockedRanges), so only the IPv4 ones change the list.
func memberAddrs(t *policyv1.PairTable) []netip.Addr {
	var out []netip.Addr
	for _, n := range t.GetNodes() {
		for _, b := range [][]byte{n.GetDnsIp(), n.GetProxyIp(), n.GetFreeIp()} {
			if a, ok := netip.AddrFromSlice(b); ok {
				out = append(out, a)
			}
		}
	}
	return out
}

// hubAddrs is the panel's addresses: the ones agent.conf lists, or the hub's own
// when it is an address, or what its name resolves to. A name is looked up in a
// goroutine every few minutes and the last answer kept: the list is read on the
// manager's loop, which a slow resolver must not hold.
type hubAddrs struct {
	ac     conf.Agent
	lookup func(ctx context.Context, host string) []netip.Addr
	alert  alert.Alerter

	mu       sync.Mutex
	got      []netip.Addr
	seen     map[netip.Addr]time.Time
	capped   bool
	at       time.Time
	fetching bool
	// file keeps the list across restarts of the agent (B5 r3-6); empty in tests that need none.
	file string
}

const (
	hubRefresh = 5 * time.Minute
	hubMax     = 32
	// hubRetry is the wait between two lookups while the list is still empty: at a node boot
	// Unbound may not answer for a while, and until it does the panel is not blocked (B5 r3-6).
	hubRetry     = 10 * time.Second
	hubAddrsFile = "xray-hub-addrs.json"
	// hubStale is how long an address may go unanswered before it makes room: a list that
	// only grew would freeze at the bound and miss the panel's next address (B5 r2-10).
	hubStale = 24 * time.Hour
)

// merge adds what the name answers. A name that answers with another subset each time
// must not change the list, because a change of it rebuilds the idle slot, so an
// address stays until it has not been answered for hubStale. The list is bounded, and a
// full list says so with an alert instead of dropping addresses without a word. The
// answers come from the identified Unbound together with the hosts file
// (lookupHub joins the two), never from the host's plain resolver, which a network attacker could
// fill with addresses of its choice.
func (h *hubAddrs) merge(as []netip.Addr) {
	if len(as) == 0 {
		return
	}
	now := time.Now()
	if h.seen == nil {
		h.seen = map[netip.Addr]time.Time{}
	}
	for _, a := range as {
		h.seen[a] = now
	}
	h.got = slices.DeleteFunc(h.got, func(a netip.Addr) bool { return now.Sub(h.seen[a]) > hubStale })
	for _, a := range as {
		if slices.Contains(h.got, a) {
			continue
		}
		if len(h.got) >= hubMax {
			if !h.capped && h.alert != nil {
				h.capped = true
				h.alert.Alert(alert.Alert{Code: "xray_hub_addrs_capped", Detail: "the hub name answers more addresses than the block list holds"})
			}
			return
		}
		h.got = append(h.got, a)
	}
}

// prime seeds the list from the file of the last run, then asks once, so that the first
// list is the one the running slots were rendered with and a restart of the agent
// rebuilds nothing. An empty answer (Unbound not up yet at a boot) leaves the seed.
func (h *hubAddrs) prime() {
	if len(h.ac.Panel()) > 0 {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.load()
	h.merge(h.lookup(ctx, h.ac.HubHost()))
	h.save()
	h.at = time.Now()
}

// hubEntry is one stored address with the time it was last answered. The time is kept
// so that a restart does not make an address young again: a forged address that a
// restart reloaded as fresh would never reach the hubStale eviction (B5 r1-7).
type hubEntry struct {
	Addr netip.Addr `json:"addr"`
	Seen int64      `json:"seen"` // unix seconds
}

// load reads the list of the last run with each address's own last-answer time. An
// address that went unanswered for hubStale is not taken back.
func (h *hubAddrs) load() {
	if h.file == "" {
		return
	}
	b, err := os.ReadFile(h.file)
	if err != nil {
		return
	}
	var es []hubEntry
	if json.Unmarshal(b, &es) != nil {
		return
	}
	if h.seen == nil {
		h.seen = map[netip.Addr]time.Time{}
	}
	// Staleness is measured against the newest answer in the file, not against now: a
	// node that was off for a day or more must come back with its list, or it would boot
	// with no panel address blocked while Unbound is still warming up (B5 r2-6). The times
	// are moved forward by the downtime so the merge that follows ages them the same way.
	// A time after now was written while the clock was wrong (an RTC far ahead before NTP
	// synced). It is taken as now: left alone it would be the newest answer, every real entry
	// would then look a day old and be dropped, and it would never age out itself (B5 r1-7).
	now := time.Now()
	seenAt := func(e hubEntry) time.Time {
		if t := time.Unix(e.Seen, 0); t.Before(now) {
			return t
		}
		return now
	}
	var newest time.Time
	for _, e := range es {
		if t := seenAt(e); e.Addr.IsValid() && t.After(newest) {
			newest = t
		}
	}
	shift := time.Duration(0)
	if d := time.Since(newest); d > 0 {
		shift = d
	}
	for _, e := range es {
		t := seenAt(e)
		if !e.Addr.IsValid() || newest.Sub(t) > hubStale || len(h.got) >= hubMax || slices.Contains(h.got, e.Addr) {
			continue
		}
		t = t.Add(shift)
		h.seen[e.Addr] = t
		h.got = append(h.got, e.Addr)
	}
}

// save writes the list with its times. It holds panel addresses only, no secret. It is
// written after every answer, because the times move even when the list does not.
func (h *hubAddrs) save() {
	if h.file == "" {
		return
	}
	es := make([]hubEntry, 0, len(h.got))
	for _, a := range h.got {
		es = append(es, hubEntry{Addr: a, Seen: h.seen[a].Unix()})
	}
	b, err := json.Marshal(es)
	if err != nil {
		return
	}
	tmp := h.file + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, h.file)
	}
}

func (h *hubAddrs) get() []netip.Addr {
	if p := h.ac.Panel(); len(p) > 0 {
		return p
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	every := hubRefresh
	if len(h.got) == 0 {
		every = hubRetry
	}
	if !h.fetching && (h.at.IsZero() || time.Since(h.at) > every) {
		h.fetching = true
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			as := h.lookup(ctx, h.ac.HubHost())
			h.mu.Lock()
			h.merge(as)
			h.save()
			h.at, h.fetching = time.Now(), false
			h.mu.Unlock()
		}()
	}
	return append([]netip.Addr(nil), h.got...)
}

// hostsOnlyResolver answers from the hosts file alone: its Dial never opens a socket, so
// a name that the file does not hold fails at once instead of asking the plain resolver
// of /etc/resolv.conf, whose answers a network attacker could forge (B5 r1-7).
func hostsOnlyResolver() *net.Resolver {
	return &net.Resolver{
		PreferGo: true,
		Dial: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("no dns: hosts file only")
		},
	}
}

// lookupHub asks the identified Unbound for the hub name, IPv4 and IPv6, and always adds
// what the hosts file holds for it. The agent dials the hub through the host resolver,
// which reads /etc/hosts first, so an address pinned there is the one the panel is
// reached at and the one nft allows: leaving it out when Unbound also answers would
// leave it unblocked for a proxy exit (B5 r2-5). A file the host's own admin writes is as
// trusted as agent.conf, which a DNS answer is not, and both sources only add addresses
// to block. The host's plain resolver is never asked.
func lookupHub(unbound string) func(ctx context.Context, host string) []netip.Addr {
	v4, v6 := xray.UnboundResolver(unbound), xray.UnboundResolver6(unbound)
	hosts := hostsOnlyResolver()
	return combineHub(
		func(ctx context.Context, host string) []netip.Addr {
			var out []netip.Addr
			for _, f := range []func(context.Context, string) ([]netip.Addr, error){v4, v6} {
				if as, err := f(ctx, host); err == nil {
					out = append(out, as...)
				}
			}
			return out
		},
		func(ctx context.Context, host string) []netip.Addr {
			var out []netip.Addr
			if ips, err := hosts.LookupNetIP(ctx, "ip", host); err == nil {
				for _, ip := range ips {
					out = append(out, ip.Unmap())
				}
			}
			return out
		})
}

// combineHub is the union of the two sources, Unbound's answers first, with no repeats.
func combineHub(unbound, hosts func(ctx context.Context, host string) []netip.Addr) func(ctx context.Context, host string) []netip.Addr {
	return func(ctx context.Context, host string) []netip.Addr {
		out := unbound(ctx, host)
		for _, a := range hosts(ctx, host) {
			if !slices.Contains(out, a) {
				out = append(out, a)
			}
		}
		return out
	}
}
