package agent

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hostcheck"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

// The rounds of the host filter check are counted here without a clock: one call is one round.
// Mutations caught: the fault raised at the first failed read (a busy nft), never raised (the
// check silently not running), a count that a good read does not reset, a fault that a good read
// does not lift, and a stopping agent counting its cut read.
func TestHostFilterUnreadForSeveralRoundsIsAFault(t *testing.T) {
	clean := []byte(`{"nftables":[{"metainfo":{"json_schema_version":1}}]}`)
	busy := true
	al := &alert.Memory{}
	a := &Agent{al: al, cfg: Config{Faults: NewFaults(), Runner: &fake.Runner{Reply: func(fake.Call) ([]byte, error) {
		if busy {
			return nil, errors.New("exit status 1")
		}
		return clean, nil
	}}}}
	ctx := context.Background()
	fault := func() bool { return a.cfg.Faults.Has(hubv1.NodeFault_NODE_FAULT_HOST_FILTER) }
	rounds := func(n int) {
		for range n {
			a.hostFilter(ctx)
		}
	}

	rounds(hostcheck.UnknownRounds - 1)
	if fault() || al.Count(alert.HostFilterUnread) != 0 {
		t.Fatal("a fault before the last round")
	}
	rounds(1)
	if !fault() || al.Count(alert.HostFilterUnread) != 1 {
		t.Fatalf("no fault after %d failed reads", hostcheck.UnknownRounds)
	}

	busy = false
	rounds(1)
	if fault() || al.Cleared(alert.HostFilterUnread) != 1 {
		t.Fatal("a good read did not lift the fault")
	}
	// The count starts over: the earlier failures do not add to later ones.
	busy = true
	rounds(hostcheck.UnknownRounds - 1)
	if fault() {
		t.Fatal("the count was not reset by the good read")
	}

	stopped, cancel := context.WithCancel(ctx)
	cancel()
	for range hostcheck.UnknownRounds {
		a.hostFilter(stopped)
	}
	if fault() {
		t.Fatal("reads cut by the agent's own stop were counted")
	}
}

// A fault that a good read raised stands while nft cannot be asked for a moment (7.5).
// Mutation caught: one failed read, or any number below UnknownRounds, lifting it.
func TestAFailedReadDoesNotLiftAStandingHostFilterFault(t *testing.T) {
	filtering := []byte(`{"nftables":[{"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","prio":0,"policy":"drop"}}]}`)
	busy := false
	a := &Agent{al: &alert.Memory{}, cfg: Config{Faults: NewFaults(), Runner: &fake.Runner{Reply: func(fake.Call) ([]byte, error) {
		if busy {
			return nil, errors.New("exit status 1")
		}
		return filtering, nil
	}}}}
	fault := func() bool { return a.cfg.Faults.Has(hubv1.NodeFault_NODE_FAULT_HOST_FILTER) }
	a.hostFilter(context.Background())
	if !fault() {
		t.Fatal("a filtering ruleset raised no fault")
	}
	busy = true
	for i := 1; i < hostcheck.UnknownRounds; i++ {
		a.hostFilter(context.Background())
		if !fault() {
			t.Fatalf("failed read %d lifted the fault", i)
		}
	}
}

// hostAddrsOf is a LocalAddrs for a host with these addresses.
func hostAddrsOf(addrs ...string) func() ([]netip.Addr, error) {
	return func() ([]netip.Addr, error) {
		var out []netip.Addr
		for _, a := range addrs {
			out = append(out, netip.MustParseAddr(a))
		}
		return out, nil
	}
}

// The journal names what was found, at each round while it stands, and ends it once. Mutations
// caught: a fault with no line, the node's own address judged as another's (the destination
// scope fed the wrong list), and no clear when the rule is gone.
func TestHostFilterFindingIsNamedInTheJournal(t *testing.T) {
	rule := func(daddr string) []byte {
		return []byte(`{"nftables":[{"chain":{"family":"ip","table":"raw","name":"pre","hook":"prerouting","policy":"accept"}},` +
			`{"rule":{"family":"ip","table":"raw","chain":"pre","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"` + daddr + `"}},{"drop":null}]}}]}`)
	}
	out := rule("198.51.100.5")
	al := &alert.Memory{}
	a := &Agent{al: al, cfg: Config{Faults: NewFaults(), Runner: &fake.Runner{Reply: func(fake.Call) ([]byte, error) { return out, nil }}}}
	a.cfg.Conf.DNSBindIP = netip.MustParseAddr("198.51.100.5")
	a.cfg.LocalAddrs = hostAddrsOf("198.51.100.5", "172.17.0.1")
	a.hostFilter(context.Background())
	if al.Count(alert.HostFilterFound) != 1 || !strings.Contains(al.Last(alert.HostFilterFound), "table ip raw chain pre at hook prerouting: drop") {
		t.Fatalf("count %d, line %q", al.Count(alert.HostFilterFound), al.Last(alert.HostFilterFound))
	}
	out = rule("172.17.0.2")
	a.hostFilter(context.Background())
	if a.cfg.Faults.Has(hubv1.NodeFault_NODE_FAULT_HOST_FILTER) || al.Cleared(alert.HostFilterFound) != 1 {
		t.Fatal("a rule about another address still stands")
	}
}

// A packet reaches the node at more addresses than it serves on: replies to recursion and the
// hub link at the host's default one, those of the free Unbound at its outgoing one, and dns
// reaches the Unbounds over loopback. Mutations caught: the destination scope fed the served
// addresses alone, without the host's, the outgoing one of agent.conf or the loopback net; a
// container's address taken for the host's; and an unread interface list excusing a rule.
func TestHostFilterHoldsDestinationsAgainstEveryAddressOfTheHost(t *testing.T) {
	var daddr string
	a := &Agent{al: &alert.Memory{}, cfg: Config{Faults: NewFaults(), Runner: &fake.Runner{Reply: func(fake.Call) ([]byte, error) {
		return []byte(`{"nftables":[{"chain":{"family":"ip","table":"filter","name":"INPUT","hook":"input","policy":"accept"}},` +
			`{"rule":{"family":"ip","table":"filter","chain":"INPUT","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":` + daddr + `}},{"drop":null}]}}]}`), nil
	}}}}
	a.cfg.Conf.DNSBindIP = netip.MustParseAddr("198.51.100.5")
	a.cfg.Conf.FreeOutgoingInterface = netip.MustParseAddr("203.0.112.40")
	a.cfg.LocalAddrs = hostAddrsOf("203.0.113.77", "198.51.100.5", "172.17.0.1")
	judged := func(right string) bool {
		daddr = right
		a.hostFilter(context.Background())
		return a.cfg.Faults.Has(hubv1.NodeFault_NODE_FAULT_HOST_FILTER)
	}
	for right, bad := range map[string]bool{
		`"203.0.113.77"`: true, // the host's default address, which no listener is on
		`"203.0.112.40"`: true, // the free Unbound's outgoing address
		`{"prefix":{"addr":"127.0.0.0","len":8}}`: true,
		`"198.51.100.5"`: true,
		`"172.17.0.2"`:   false, // a container, as in Docker's raw rules
	} {
		if got := judged(right); got != bad {
			t.Errorf("a drop of %s: fault %v, want %v", right, got, bad)
		}
	}
	a.cfg.LocalAddrs = func() ([]netip.Addr, error) { return nil, errors.New("no interfaces") }
	if !judged(`"172.17.0.2"`) {
		t.Error("a destination was proven another's with the host's addresses unread")
	}
}

// The ports of replies are read from the host and agent.conf: the ephemeral range it runs with,
// and the hub's port at output. Mutations caught: either left out of what the agent gives the
// judgement.
func TestHostFilterReadsTheReplyPortsOfTheHost(t *testing.T) {
	var hook, port string
	a := &Agent{al: &alert.Memory{}, cfg: Config{Faults: NewFaults(),
		Files: fake.NewFiles(map[string]string{unbound.EphemeralPath: "32768 60999\n"}),
		Runner: &fake.Runner{Reply: func(fake.Call) ([]byte, error) {
			return []byte(`{"nftables":[{"chain":{"family":"ip","table":"filter","name":"c","hook":"` + hook + `","policy":"accept"}},` +
				`{"rule":{"family":"ip","table":"filter","chain":"c","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":` + port + `}},{"drop":null}]}}]}`), nil
		}}}}
	a.cfg.Conf.Hub = "192.0.2.10:8443"
	for _, c := range []struct {
		hook, port string
		bad        bool
	}{
		{"input", "50000", true}, // inside the range this host runs with, not the installed one
		{"input", "61000", false},
		{"output", "8443", true},
		{"output", "8444", false},
	} {
		hook, port = c.hook, c.port
		a.hostFilter(context.Background())
		if got := a.cfg.Faults.Has(hubv1.NodeFault_NODE_FAULT_HOST_FILTER); got != c.bad {
			t.Errorf("a drop of port %s at %s: fault %v, want %v", c.port, c.hook, got, c.bad)
		}
	}
}

// The chains of nftables refuse to Xray what finalRules does, the panel's addresses of the
// base's own source included: a drain waits on it (internal/xray, cutsDrain). Mutation caught:
// Config.PanelDeny left out of the deny list.
func TestProxyNftDeniesThePanelAddressesOfFinalRules(t *testing.T) {
	a, _, _ := nftAgent(t, goodUIDs)
	panel := netip.MustParseAddr("192.0.2.200")
	if q := a.proxyNft(); q == nil || slices.Contains(q.DenyAddrs, panel) {
		t.Fatalf("proxy params %+v", q)
	}
	a.cfg.PanelDeny = func() []netip.Addr { return []netip.Addr{panel} }
	if q := a.proxyNft(); q == nil || !slices.Contains(q.DenyAddrs, panel) {
		t.Fatalf("the panel address of the base is not denied: %+v", q)
	}
}

// calledPart is a part that dials one port, as the Xray manager does for an exit.
type calledPart struct{ port uint32 }

func (calledPart) Run(context.Context)        {}
func (calledPart) Config(*hubv1.NodeConfig)   {}
func (calledPart) Heartbeat(*hubv1.Heartbeat) {}
func (p calledPart) CalledPorts() []hostcheck.PortRange {
	return []hostcheck.PortRange{{Lo: p.port, Hi: p.port}}
}

// Mutations caught: the upstreams' ports (with or without a DoH path) or those of a part left out
// of what the agent gives the judgement.
func TestHostFilterReadsTheCalledPorts(t *testing.T) {
	a := &Agent{al: &alert.Memory{}, cfg: Config{Faults: NewFaults(), Parts: []Part{calledPart{port: 2408}}}}
	a.nodeCfg.Store(&hubv1.NodeConfig{Upstreams: []*hubv1.Upstream{
		{Address: "192.0.2.1:9953"}, {Address: "dns.example.test:8443/dns-query"}, {Address: "dns.example.test"},
	}})
	want := []hostcheck.PortRange{{Lo: 9953, Hi: 9953}, {Lo: 8443, Hi: 8443}, {Lo: 2408, Hi: 2408}}
	if got := a.filterNode().Called; !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// A neighbour asks for the node's address on a multicast group. Mutations caught: the IPv6 groups
// left out of the destinations, or counted on a host with no IPv6 of its own.
func TestHostFilterCountsTheIPv6Groups(t *testing.T) {
	var daddr string
	a := &Agent{al: &alert.Memory{}, cfg: Config{Faults: NewFaults(), Runner: &fake.Runner{Reply: func(fake.Call) ([]byte, error) {
		return []byte(`{"nftables":[{"chain":{"family":"ip6","table":"filter","name":"INPUT","hook":"input","policy":"accept"}},` +
			`{"rule":{"family":"ip6","table":"filter","chain":"INPUT","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"daddr"}},"right":` + daddr + `}},{"drop":null}]}}]}`), nil
	}}}}
	for _, c := range []struct {
		host, right string
		bad         bool
	}{
		{"2001:db8::5", `{"prefix":{"addr":"ff02::","len":16}}`, true},
		{"2001:db8::5", `{"prefix":{"addr":"ff00::","len":8}}`, true},
		{"2001:db8::5", `"ff02::1:ff00:5"`, true},
		{"2001:db8::5", `"ff02::fb"`, false},
		{"203.0.113.77", `{"prefix":{"addr":"ff00::","len":8}}`, false},
	} {
		a.cfg.LocalAddrs, daddr = hostAddrsOf(c.host), c.right
		a.hostFilter(context.Background())
		if got := a.cfg.Faults.Has(hubv1.NodeFault_NODE_FAULT_HOST_FILTER); got != c.bad {
			t.Errorf("host %s, a drop of %s: fault %v, want %v", c.host, c.right, got, c.bad)
		}
	}
}
