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
type calledPart struct {
	port, udp uint32
	addr      string
}

func (calledPart) Run(context.Context)        {}
func (calledPart) Config(*hubv1.NodeConfig)   {}
func (calledPart) Heartbeat(*hubv1.Heartbeat) {}
func (p calledPart) CalledPorts() (both, udp []hostcheck.PortRange) {
	return []hostcheck.PortRange{{Lo: p.port, Hi: p.port}}, []hostcheck.PortRange{{Lo: p.udp, Hi: p.udp}}
}

func (p calledPart) CalledAddrs() []netip.Addr {
	if p.addr == "" {
		return nil
	}
	return []netip.Addr{netip.MustParseAddr(p.addr)}
}

// The rule of an Azure image on the host's own cloud address, which the node does not call, is
// clean; the same rule cuts a node that calls it. Mutations caught: the addresses of an
// upstream (named by address, with or without a port, or by its bootstrap address), of the
// panel (agent.conf or the looked-up one) or of an exit left out of what the agent gives the
// judgement.
func TestHostFilterReadsTheDialledAddresses(t *testing.T) {
	const azure = "168.63.129.16"
	runner := &fake.Runner{Reply: func(fake.Call) ([]byte, error) {
		return []byte(`{"nftables":[{"chain":{"family":"ip","table":"security","name":"OUTPUT","hook":"output","policy":"accept"}},` +
			`{"rule":{"family":"ip","table":"security","chain":"OUTPUT","expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"` + azure + `"}},{"drop":null}]}}]}`), nil
	}}
	upstream := func(u *hubv1.Upstream) func(*Agent) {
		return func(a *Agent) { a.nodeCfg.Store(&hubv1.NodeConfig{Upstreams: []*hubv1.Upstream{u}}) }
	}
	for name, c := range map[string]struct {
		use func(*Agent)
		bad bool
	}{
		"nothing calls it":      {func(*Agent) {}, false},
		"an upstream elsewhere": {upstream(&hubv1.Upstream{Address: "192.0.2.1:53"}), false},
		"an upstream":           {upstream(&hubv1.Upstream{Address: azure + ":53"}), true},
		"an upstream, no port":  {upstream(&hubv1.Upstream{Address: azure}), true},
		"a DoH upstream":        {upstream(&hubv1.Upstream{Address: azure + ":443/dns-query"}), true},
		"a bootstrap address":   {upstream(&hubv1.Upstream{Address: "dns.example.test", BootstrapIp: []byte{168, 63, 129, 16}}), true},
		"the hub":               {func(a *Agent) { a.cfg.Conf.Hub = azure + ":9443" }, true},
		"the hub's name":        {func(a *Agent) { a.nftTable.panel = []netip.Addr{netip.MustParseAddr(azure)} }, true},
		"an exit":               {func(a *Agent) { a.cfg.Parts = []Part{calledPart{addr: azure}} }, true},
	} {
		a := &Agent{al: &alert.Memory{}, cfg: Config{Faults: NewFaults(), Runner: runner, LocalAddrs: hostAddrsOf("198.51.100.5")}}
		a.cfg.Conf.Hub = "panel.example.test"
		c.use(a)
		a.hostFilter(context.Background())
		if got := a.cfg.Faults.Has(hubv1.NodeFault_NODE_FAULT_HOST_FILTER); got != c.bad {
			t.Errorf("%s: fault %v, want %v", name, got, c.bad)
		}
	}
}

// A hub configured by name is looked up through the host's resolver, which a cloud puts at an
// address its image guards. Mutations caught: the resolvers not read (either file) or read for a
// hub given as an address; a drop that takes UDP 53 to one excused; a rule limited to TCP or to
// other ports reported; and the accept that Oracle's image puts before its reject not heeded.
func TestHostFilterKeepsTheHostsResolver(t *testing.T) {
	var rules []string
	runner := &fake.Runner{Reply: func(fake.Call) ([]byte, error) { return chainsJSON("ip", "output", rules), nil }}
	match := func(protocol, field, right string) string {
		return `{"match":{"op":"==","left":{"payload":{"protocol":"` + protocol + `","field":"` + field + `"}},"right":` + right + `}}`
	}
	unequal := func(protocol, field, right string) string {
		return strings.Replace(match(protocol, field, right), `"op":"=="`, `"op":"!="`, 1)
	}
	const (
		metadata  = `"169.254.169.254"`
		azure     = `"168.63.129.16"`
		linkLocal = `{"prefix":{"addr":"169.254.0.0","len":16}}`
		drop      = `,{"drop":null}`
		reject    = `,{"reject":null}`
	)
	stub := "nameserver 127.0.0.53\n"
	google := map[string]string{hostcheck.ResolvConf: "nameserver " + strings.Trim(metadata, `"`) + "\n"}
	// With systemd-resolved the real server is in the second file alone.
	onAzure := map[string]string{hostcheck.ResolvConf: stub, hostcheck.ResolvedConf: "# resolved\nnameserver 168.63.129.16\n"}
	oracle := []string{
		match("ip", "daddr", linkLocal) + `,{"jump":{"target":"sub"}}`,
		"sub " + match("ip", "daddr", metadata) + "," + match("udp", "dport", "53") + `,{"xt":{"type":"match","name":"comment"}},{"accept":null}`,
		"sub " + match("ip", "daddr", linkLocal) + "," + match("tcp", "dport", `{"range":[1,65535]}`) + reject,
		"sub " + match("ip", "daddr", linkLocal) + "," + `{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"udp"}}` + reject,
	}
	for name, c := range map[string]struct {
		files map[string]string
		rules []string
		named bool // the verdict for a hub configured by name; by address every one is clean
	}{
		"Google's metadata resolver": {google, []string{match("ip", "daddr", metadata) + drop}, true},
		"Azure's resolver, UDP 53":   {onAzure, []string{match("ip", "daddr", azure) + "," + match("udp", "dport", "53") + drop}, true},
		"the Azure agent's rule":     {onAzure, []string{match("ip", "daddr", azure) + "," + match("tcp", "dport", "53") + drop}, false},
		// As native nft writes it: a tcp field alone, with no protocol match beside it.
		"the Azure agent's nft rule":   {onAzure, []string{match("ip", "daddr", azure) + "," + unequal("tcp", "dport", "53") + drop}, false},
		"all UDP but port 80":          {onAzure, []string{match("ip", "daddr", azure) + "," + unequal("udp", "dport", "80") + drop}, true},
		"Oracle's image":               {google, oracle, false},
		"Oracle's reject alone":        {google, []string{oracle[0], oracle[2], oracle[3]}, true},
		"a resolver elsewhere dropped": {onAzure, []string{match("ip", "daddr", metadata) + drop}, false},
	} {
		for hub, bad := range map[string]bool{"panel.example.test": c.named, "panel.example.test:9443": c.named, "192.0.2.10:9443": false, "192.0.2.10": false} {
			a := &Agent{al: &alert.Memory{}, cfg: Config{Faults: NewFaults(), Runner: runner, Files: fake.NewFiles(c.files), LocalAddrs: hostAddrsOf("198.51.100.5")}}
			a.cfg.Conf.Hub, rules = hub, c.rules
			a.hostFilter(context.Background())
			if got := a.cfg.Faults.Has(hubv1.NodeFault_NODE_FAULT_HOST_FILTER); got != bad {
				t.Errorf("%s, hub %s: fault %v, want %v", name, hub, got, bad)
			}
		}
	}
}

// Mutations caught: the upstreams' ports (with or without a DoH path) or those of a part, of
// either kind, left out or mixed up in what the agent gives the judgement.
func TestHostFilterReadsTheCalledPorts(t *testing.T) {
	a := &Agent{al: &alert.Memory{}, cfg: Config{Faults: NewFaults(), Parts: []Part{calledPart{port: 2408, udp: 3000}}}}
	a.nodeCfg.Store(&hubv1.NodeConfig{Upstreams: []*hubv1.Upstream{
		{Address: "192.0.2.1:9953"}, {Address: "dns.example.test:8443/dns-query"}, {Address: "dns.example.test"},
	}})
	want := []hostcheck.PortRange{{Lo: 9953, Hi: 9953}, {Lo: 8443, Hi: 8443}, {Lo: 2408, Hi: 2408}}
	n := a.filterNode()
	if !slices.Equal(n.Called, want) || !slices.Equal(n.CalledUDP, []hostcheck.PortRange{{Lo: 3000, Hi: 3000}}) {
		t.Errorf("got %v and udp %v, want %v", n.Called, n.CalledUDP, want)
	}
}

// chainsJSON is a ruleset of one table: a base chain "first" at the hook, a second one "later"
// after it, and the regular chain "sub". A rule is the statements of one, put in "first" unless
// it starts with "later " or "sub ".
func chainsJSON(family, hook string, rules []string) []byte {
	js := `{"nftables":[`
	for _, chain := range []string{"first", "later"} {
		js += `{"chain":{"family":"` + family + `","table":"filter","name":"` + chain + `","hook":"` + hook + `","policy":"accept"}},`
	}
	js += `{"chain":{"family":"` + family + `","table":"filter","name":"sub"}}`
	for _, r := range rules {
		chain := "first"
		for _, other := range []string{"later", "sub"} {
			if rest, ok := strings.CutPrefix(r, other+" "); ok {
				chain, r = other, rest
			}
		}
		js += `,{"rule":{"family":"` + family + `","table":"filter","chain":"` + chain + `","expr":[` + r + `]}}`
	}
	return []byte(js + `]}`)
}

// A neighbour asks for the node's address on a multicast group. Mutations caught: the IPv6 groups
// left out of the destinations (either one); counted for a host whose only IPv6 address is
// link-local; an earlier accept of neighbour discovery not heeded; heeded from a later rule, from
// an accept that is narrowed or limited, or that selects no neighbour solicitation; heeded across
// a jump; and a rule that also drops an address of the node's excused with the multicast it drops.
func TestHostFilterCountsTheIPv6Groups(t *testing.T) {
	var rules []string
	a := &Agent{al: &alert.Memory{}, cfg: Config{Faults: NewFaults(), Runner: &fake.Runner{Reply: func(fake.Call) ([]byte, error) {
		return chainsJSON("ip6", "input", rules), nil
	}}}}
	match := func(left, right string) string {
		return `{"match":{"op":"==","left":` + left + `,"right":` + right + `}}`
	}
	field := func(protocol, name string) string {
		return `{"payload":{"protocol":"` + protocol + `","field":"` + name + `"}}`
	}
	to := func(right string) string { return match(field("ip6", "daddr"), right) }
	drop := func(right string) string { return to(right) + `,{"drop":null}` }
	accept := func(matches ...string) string {
		return strings.Join(matches, ",") + `,{"counter":{"packets":1,"bytes":72}},{"accept":null}`
	}
	const (
		linkGroups = `{"prefix":{"addr":"ff02::","len":16}}`
		multicast  = `{"prefix":{"addr":"ff00::","len":8}}`
		linkLocal  = `{"prefix":{"addr":"fe80::","len":10}}`
	)
	l4 := match(`{"meta":{"key":"l4proto"}}`, `"ipv6-icmp"`)
	types := func(set string) string { return match(field("icmpv6", "type"), `{"set":[`+set+`]}`) }
	nd := types(`"echo-request","nd-neighbor-solicit","nd-neighbor-advert","nd-router-advert"`)
	ns := types(`"echo-request","nd-neighbor-solicit","nd-neighbor-advert"`)
	solicited := drop(`{"prefix":{"addr":"ff02::1:ff00:0","len":104}}`)
	from := func(right string) string { return match(field("ip6", "saddr"), right) }
	dual := []string{"203.0.113.77", "2001:db8::5", "fe80::1"}
	v4 := []string{"203.0.113.77", "fe80::1"}
	for name, c := range map[string]struct {
		host  []string
		rules []string
		bad   bool
	}{
		"link-local groups":          {dual, []string{drop(linkGroups)}, true},
		"all multicast":              {dual, []string{drop(multicast)}, true},
		"a unique local address":     {[]string{"fd00::5"}, []string{drop(multicast)}, true},
		"a solicited-node group":     {dual, []string{drop(`"ff02::1:ff00:5"`)}, true},
		"all nodes alone":            {dual, []string{drop(`"ff02::1"`)}, true},
		"mDNS":                       {dual, []string{drop(`"ff02::fb"`)}, false},
		"IPv4 only":                  {[]string{"203.0.113.77"}, []string{drop(multicast)}, false},
		"IPv4 with a link-local one": {v4, []string{drop(multicast)}, false},
		"IPv4 with link-local, ff02": {v4, []string{drop(linkGroups)}, false},
		"all ICMPv6 first":           {dual, []string{accept(l4), drop(multicast)}, false},
		"ICMPv6 in a protocol set":   {dual, []string{accept(match(`{"meta":{"key":"l4proto"}}`, `{"set":["icmp","ipv6-icmp"]}`)), drop(multicast)}, false},
		"the next header first":      {dual, []string{accept(match(field("ip6", "nexthdr"), `"ipv6-icmp"`)), drop(linkGroups)}, false},
		"the ND types first":         {dual, []string{accept(nd), drop(multicast)}, false},
		"one type a rule": {dual, []string{accept(match(field("icmpv6", "type"), `"nd-neighbor-solicit"`)),
			accept(match(field("icmpv6", "type"), `"nd-router-advert"`)), drop(multicast)}, false},
		"solicitations alone, their groups":  {dual, []string{accept(ns), solicited}, false},
		"solicitations alone, all multicast": {dual, []string{accept(ns), drop(multicast)}, true},
		"solicitations alone, all nodes":     {dual, []string{accept(ns), drop(`"ff02::1"`)}, true},
		"advertisements alone":               {dual, []string{accept(types(`"nd-router-advert"`)), solicited}, true},
		"the protocol narrowed to solicits":  {dual, []string{accept(l4, ns), drop(multicast)}, true},
		"from any link-local source":         {dual, []string{accept(from(`{"prefix":{"addr":"fe80::","len":64}}`), l4), drop(multicast)}, false},
		"from one link-local source":         {dual, []string{accept(from(`"fe80::1"`), l4), drop(multicast)}, true},
		"an accept in another chain":         {dual, []string{accept(l4), "later " + drop(multicast)}, true},
		"a jump after the accept": {dual, []string{accept(l4), `{"jump":{"target":"sub"}}`,
			"sub " + match(field("udp", "dport"), "53") + `,{"drop":null}`}, true},
		// What a chain let through does not follow a jump, in either direction.
		"an accept before the jump": {dual, []string{accept(l4), `{"jump":{"target":"sub"}}`, "sub " + drop(multicast)}, true},
		"an accept behind a jump":   {dual, []string{`{"jump":{"target":"sub"}}`, drop(multicast), "sub " + accept(l4)}, true},
		"a limited accept": {dual, []string{accept(to(multicast), nd, `{"limit":{"rate":10,"burst":5,"per":"second"}}`),
			drop(multicast)}, true},
		"harmless narrowing": {dual, []string{accept(match(`{"meta":{"key":"nfproto"}}`, `"ipv6"`), match(field("ip6", "hoplimit"), "255"),
			match(field("ip6", "saddr"), linkLocal), to(multicast), nd), drop(multicast)}, false},
		"drop before the accept":      {dual, []string{drop(multicast), accept(l4)}, true},
		"echo alone first":            {dual, []string{accept(types(`"echo-request","nd-router-advert"`)), drop(multicast)}, true},
		"another protocol first":      {dual, []string{accept(match(`{"meta":{"key":"l4proto"}}`, `"udp"`)), drop(multicast)}, true},
		"ICMPv6 from one source":      {dual, []string{accept(match(field("ip6", "saddr"), `"2001:db8::9"`), l4), drop(multicast)}, true},
		"ICMPv6 to unicast only":      {dual, []string{accept(to(linkLocal), nd), drop(multicast)}, true},
		"ICMPv6 on one interface":     {dual, []string{accept(match(`{"meta":{"key":"iifname"}}`, `"eth1"`), l4), drop(multicast)}, true},
		"harmless matches, no ICMPv6": {dual, []string{accept(match(field("ip6", "hoplimit"), "255")), drop(multicast)}, true},
		"not an accept":               {dual, []string{l4 + `,{"counter":{"packets":1,"bytes":72}}`, drop(multicast)}, true},
		"the node's address too":      {dual, []string{accept(l4), drop(`{"set":[` + multicast + `,"2001:db8::5"]}`)}, true},
	} {
		a.cfg.LocalAddrs, rules = hostAddrsOf(c.host...), c.rules
		a.hostFilter(context.Background())
		if got := a.cfg.Faults.Has(hubv1.NodeFault_NODE_FAULT_HOST_FILTER); got != c.bad {
			t.Errorf("%s: fault %v, want %v", name, got, c.bad)
		}
	}
}
