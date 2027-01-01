package hostcheck

import "testing"

// Verdict maps, the xt statements of iptables-nft as nft 1.0.9 prints them, and the scopes
// that keep the tables of Docker, ufw and fail2ban quiet. The same shapes are asked of a real
// nft and iptables-nft in filter_lab_test.go: these hold the judgement, that one the shapes.

func payload(proto, field, right string) string {
	return `{"match":{"op":"==","left":{"payload":{"protocol":"` + proto + `","field":"` + field + `"}},"right":` + right + `}}`
}

func vmap(key, entries string) string {
	return `{"vmap":{"key":` + key + `,"data":{"set":[` + entries + `]}}}`
}

func xt(kind, name string) string { return `{"xt":{"type":"` + kind + `","name":"` + name + `"}}` }

const (
	udpDportKey = `{"payload":{"protocol":"udp","field":"dport"}}`
	tcpDportKey = `{"payload":{"protocol":"tcp","field":"dport"}}`
	ctStateKey  = `{"ct":{"key":"state"}}`
	daddrDport  = `{"concat":[{"payload":{"protocol":"ip","field":"daddr"}},` + udpDportKey + `]}`
	ctInvalid   = `{"match":{"op":"in","left":{"ct":{"key":"state"}},"right":"invalid"}}`
)

// Mutations caught: a vmap ignored, judged as a whole instead of entry by entry, or its jumps
// not followed; a named map read as harmless; an xt target ignored, or every xt statement
// taken as filtering (Docker's nat chains would raise the fault); a target that only rewrites a
// header taken as filtering; a limit that only bounds a log line raising it; a scope that does
// not look at the node's addresses, or that applies the destination scope at output; a port
// proof that looks at the listeners alone (the reply ports of the Unbounds and of the node's
// connections, the loopback port), that holds at output a range which answers to clients use,
// or that leaves out what the node itself calls.
func TestHostFilterMapsTargetsAndScopes(t *testing.T) {
	in := func(exprs ...string) *nftJSON {
		return (&nftJSON{}).chain("ip", "filter", "INPUT", "input", "accept").rule("ip", "filter", "INPUT", exprs...)
	}
	out := func(exprs ...string) *nftJSON {
		return (&nftJSON{}).chain("ip", "filter", "OUTPUT", "output", "accept").rule("ip", "filter", "OUTPUT", exprs...)
	}
	udpDport := func(right string) string { return payload("udp", "dport", right) }
	withChain := func(jump string) *nftJSON {
		return in(jump).chain("ip", "filter", "x", "", "").rule("ip", "filter", "x", saddr, drop)
	}
	cases := []struct {
		name string
		n    *nftJSON
		bad  bool
	}{
		{"a vmap that drops UDP 53", in(vmap(udpDportKey, `[53,{"drop":null}]`)), true},
		{"a vmap that drops only an unused port", in(vmap(udpDportKey, `[5353,{"drop":null}]`)), false},
		{"a vmap that accepts 53 and drops another", in(vmap(udpDportKey, `[53,{"accept":null}],[23,{"drop":null}]`)), false},
		{"a vmap over a range with a product port", in(vmap(tcpDportKey, `[{"range":[800,900]},{"drop":null}]`)), true},
		{"a vmap element with a counter", in(vmap(udpDportKey, `[{"elem":{"val":53,"counter":{"packets":0,"bytes":0}}},{"drop":null}]`)), true},
		{"the usual ct state vmap", in(vmap(ctStateKey, `["established",{"accept":null}],["related",{"accept":null}],["invalid",{"drop":null}]`)), false},
		{"a vmap that drops new connections", in(vmap(ctStateKey, `["new",{"drop":null}]`)), true},
		{"a vmap jump for a used port is followed", withChain(vmap(tcpDportKey, `[853,{"jump":{"target":"x"}}]`)), true},
		{"a vmap jump for an unused port is not", withChain(vmap(tcpDportKey, `[22,{"jump":{"target":"x"}}]`)), false},
		{"a vmap goto for a used port is followed", withChain(vmap(tcpDportKey, `[53,{"goto":{"target":"x"}}]`)), true},
		{"a named verdict map", in(`{"vmap":{"key":` + udpDportKey + `,"data":"@m"}}`), true},
		{"a named verdict map behind an unused port", in(tcpDport("==", "22"), `{"vmap":{"key":`+udpDportKey+`,"data":"@m"}}`), false},
		{"a concatenated key with another address", in(vmap(daddrDport, `[{"concat":["192.0.2.1",53]},{"drop":null}]`)), false},
		{"a concatenated key with the node's address", in(vmap(daddrDport, `[{"concat":["198.51.100.5",53]},{"drop":null}]`)), true},

		{"iptables REJECT of everything", in(counter, xt("target", "REJECT")), true},
		{"iptables REJECT of UDP 53", in(payload("udp", "dport", "53"), counter, xt("target", "REJECT")), true},
		{"iptables REJECT of an unused port", in(tcpDport("==", "22"), counter, xt("target", "REJECT")), false},
		{"iptables REJECT of a source on an unused port", in(tcpDport("==", "22"), saddr, xt("target", "REJECT")), false},
		{"an unnamed xt statement", in(`{"xt":null}`), true},
		{"an xt statement printed as text", in(`"xt target \"REJECT\""`), true},
		{"an xt statement behind an unused port", in(tcpDport("==", "22"), `{"xt":null}`), false},
		{"an unknown xt target", in(xt("target", "SOMETHING")), true},
		{"a LOG target", in(xt("target", "LOG")), false},
		{"an xt match alone", in(xt("match", "addrtype"), counter, accept), false},
		{"a multiport match hides its ports", in(xt("match", "multiport"), counter, xt("target", "REJECT")), true},
		{"an xt rate match with a verdict", in(udp53, xt("match", "hashlimit"), accept), true},
		{"a limit that only bounds a LOG target", in(limit, counter, xt("target", "LOG")), false},
		{"a native limit that only bounds a log line", in(limit, `{"log":{"prefix":"x"}}`), false},

		{"a drop of another destination", in(payload("ip", "daddr", `"172.17.0.2"`), drop), false},
		{"a drop of another network", in(payload("ip", "daddr", `{"prefix":{"addr":"172.16.0.0","len":12}}`), drop), false},
		{"a drop of the node's network", in(payload("ip", "daddr", `{"prefix":{"addr":"198.51.100.0","len":24}}`), drop), true},
		{"a drop of a range over the node", in(payload("ip", "daddr", `{"range":["198.51.100.1","198.51.100.9"]}`), drop), true},
		{"a drop of a set with the node's other address", in(payload("ip", "daddr", `{"set":["192.0.2.1","198.51.100.6"]}`), drop), true},
		{"a drop of a named address set", in(payload("ip", "daddr", `"@s"`), drop), true},
		{"a destination at output is a client", (&nftJSON{}).
			chain("ip", "filter", "OUTPUT", "output", "accept").
			rule("ip", "filter", "OUTPUT", payload("ip", "daddr", `"203.0.113.9"`), drop), true},
		{"ct state invalid drop", in(ctInvalid, drop), false},
		{"a ping limit", in(payload("icmp", "type", `"echo-request"`), limit, accept), false},
		{"a drop of more ICMP than echo", in(payload("icmpv6", "type", `{"set":["echo-request","nd-neighbor-solicit"]}`), drop), true},
		{"header rewrites of iptables", in(payload("udp", "sport", "53"), xt("target", "TOS"), xt("target", "TTL"), xt("target", "HL"), xt("target", "ECN")), false},
		{"a drop of the loopback net", in(payload("ip", "daddr", `{"prefix":{"addr":"127.0.0.0","len":8}}`), drop), true},
		{"a drop of one loopback listener", in(payload("ip", "daddr", `"127.0.0.11"`), drop), true},

		// Ports no process listens on, that packets of the node are addressed to all the same.
		{"a drop of the free Unbound's replies", in(udpDport(`{"range":[40000,40999]}`), drop), true},
		{"a drop of the identified Unbound's replies", in(udpDport(`{"range":[41000,41999]}`), drop), true},
		{"a limit on the high UDP ports", in(udpDport(`{"range":[32768,65535]}`), limit, drop), true},
		{"a drop of the traceroute ports, which replies use", in(udpDport(`{"range":[33434,33534]}`), drop), true},
		{"a drop of replies to the node's TCP connections", in(tcpDport("==", `{"range":[20256,30000]}`), drop), true},
		{"a drop of one reply port", in(udpDport("12345"), drop), true},
		{"a drop of the Unbounds' loopback port", in(udpDport("5300"), drop), true},
		{"a drop of single low ports", in(udpDport(`{"set":[22,23,5353]}`), drop), false},
		{"a drop above every port of the node", in(udpDport(`{"range":[42000,65535]}`), drop), false},
		{"a vmap over the reply ports", in(vmap(udpDportKey, `[{"range":[40000,41999]},{"drop":null}]`)), true},
		{"answers to clients dropped at output", out(udpDport(`{"range":[32768,65535]}`), drop), true},
		{"answers to clients metered at output", out(tcpDport("==", `{"range":[42000,65535]}`), limit, accept), true},
		{"the node's NTP dropped at output", out(udpDport("123"), drop), true},
		{"the node's NTS-KE dropped at output", out(tcpDport("==", "4460"), drop), true},
		{"the hub link dropped at output", out(tcpDport("==", "9443"), drop), true},
		{"mail dropped at output", out(tcpDport("==", `{"set":[25,465,587]}`), drop), false},
		{"mDNS dropped at output", out(udpDport("5353"), drop), false},

		{"fail2ban's own chain for sshd", (&nftJSON{}).
			chain("inet", "f2b-table", "f2b-chain", "input", "accept").
			rule("inet", "f2b-table", "f2b-chain", tcpDport("==", `{"set":[22]}`), payload("ip", "saddr", `"@addr-set-sshd"`), `{"reject":{"type":"icmp","expr":"port-unreachable"}}`), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := found(t, c.n); (got != "") != c.bad {
				t.Errorf("found %q, want bad = %v\n%s", got, c.bad, c.n)
			}
		})
	}
}

// A chain of type nat sees the first packet of a tracked connection alone, so only the ports such
// a packet can carry count there. A published container port in the ephemeral range is the usual
// case (27017, 15672). Mutations caught: the chain's type not read; a nat chain held against the
// reply ports or the client ports; at output, the node's own calls or its clock and hub left out;
// at the inbound hooks, a product port left out.
func TestHostFilterNatChains(t *testing.T) {
	node := testNode()
	node.Called = []PortRange{{2408, 2408}}
	node.CalledUDP = []PortRange{{30000, 30010}}
	dnat := xt("target", "DNAT")
	tcp := func(port string) string { return payload("tcp", "dport", port) }
	udp := func(port string) string { return payload("udp", "dport", port) }
	for _, c := range []struct {
		hook, rule string
		bad        bool
	}{
		{"prerouting", tcp("27017") + "," + dnat, false},
		{"prerouting", tcp("15672") + "," + dnat, false},
		{"prerouting", udp("45000") + "," + dnat, false},
		{"prerouting", tcp("2408") + "," + dnat, false},
		{"prerouting", tcp("53") + "," + dnat, true},
		{"prerouting", udp("53") + "," + dnat, true},
		{"prerouting", tcp("80") + "," + dnat, true},
		{"prerouting", tcp("443") + "," + dnat, true},
		{"prerouting", tcp("853") + "," + xt("target", "REDIRECT"), true},
		{"prerouting", dnat, true},
		{"input", tcp("27017") + "," + dnat, false},
		{"input", tcp("443") + "," + dnat, true},
		{"output", tcp("27017") + "," + dnat, false},
		{"output", udp("45000") + "," + dnat, false},
		{"output", tcp("30005") + "," + dnat, false},
		{"output", udp("30005") + "," + dnat, true},
		{"output", tcp("2408") + "," + dnat, true},
		{"output", tcp("9443") + "," + dnat, true},
		{"output", udp("123") + "," + dnat, true},
		{"output", tcp("4460") + "," + dnat, true},
		{"output", udp("53") + "," + dnat, true},
		{"output", dnat, true},
	} {
		// The shape of Docker's table: a base chain that jumps to the one with the rule.
		n := (&nftJSON{}).natChain("ip", "nat", "BASE", c.hook).chain("ip", "nat", "DOCKER", "", "").
			rule("ip", "nat", "BASE", xt("match", "addrtype"), `{"jump":{"target":"DOCKER"}}`).
			rule("ip", "nat", "DOCKER", c.rule)
		f, err := JudgeRuleset([]byte(n.String()), "inet", "ctrlz_agent", node)
		if err != nil || (f != "") != c.bad {
			t.Errorf("%s %s: found=%q err=%v, want bad = %v", c.hook, c.rule, f, err, c.bad)
		}
	}
	// The same rule in a chain that sees every packet takes the replies to that port.
	n := (&nftJSON{}).chain("ip", "filter", "INPUT", "input", "accept").rule("ip", "filter", "INPUT", tcp("27017"), dnat)
	if !judge(t, n) {
		t.Error("a filter chain is judged as a nat chain")
	}
}

// With no address of its own the agent cannot say that a destination is another's. Mutation
// caught: an empty list of addresses holding every destination harmless.
func TestHostFilterWithoutAddressesKeepsDestinationDrops(t *testing.T) {
	n := (&nftJSON{}).chain("ip", "filter", "INPUT", "input", "accept").
		rule("ip", "filter", "INPUT", payload("ip", "daddr", `"172.17.0.2"`), drop)
	f, err := JudgeRuleset([]byte(n.String()), "inet", "ctrlz_agent", Node{})
	if f == "" || err != nil {
		t.Errorf("found=%q err=%v", f, err)
	}
}
