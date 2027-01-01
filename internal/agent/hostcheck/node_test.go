package hostcheck

import (
	"net/netip"
	"os"
	"regexp"
	"strconv"
	"testing"
)

// The range that counts without a read of the host is the one the install sets. Mutation
// caught: the sysctl file and the check moved apart.
func TestTheEphemeralRangeIsTheInstalledOne(t *testing.T) {
	raw, err := os.ReadFile("../../../packaging/sysctl/60-ctrlz.conf")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^net\.ipv4\.ip_local_port_range\s*=\s*(\d+)\s+(\d+)\s*$`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("the sysctl file sets no ip_local_port_range")
	}
	if string(m[1]) != strconv.Itoa(ephemeralLo) || string(m[2]) != strconv.Itoa(ephemeralHi) {
		t.Errorf("the check counts %d-%d, the install sets %s-%s", ephemeralLo, ephemeralHi, m[1], m[2])
	}
}

// A host that runs with another range than the install's (the sysctl file not applied) gets its
// replies there. Mutation caught: the range read from the host left out of the judgement.
func TestTheLiveEphemeralRangeCounts(t *testing.T) {
	n := (&nftJSON{}).chain("ip", "filter", "INPUT", "input", "accept").
		rule("ip", "filter", "INPUT", payload("udp", "dport", "50000"), drop)
	for live, bad := range map[PortRange]bool{{}: false, {32768, 60999}: true} {
		node := testNode()
		node.Ephemeral = live
		f, err := JudgeRuleset([]byte(n.String()), "inet", "ctrlz_agent", node)
		if err != nil || (f != "") != bad {
			t.Errorf("live range %v: found=%q err=%v, want bad = %v", live, f, err, bad)
		}
	}
}

// An exit or an upstream may listen on any port. Mutation caught: Node.Called left out of the
// ports of the output hook.
func TestTheCalledPortsCountAtOutput(t *testing.T) {
	n := (&nftJSON{}).chain("ip", "filter", "OUTPUT", "output", "accept").
		rule("ip", "filter", "OUTPUT", payload("udp", "dport", `{"set":[1900,2408]}`), drop)
	for called, bad := range map[PortRange]bool{{}: false, {2408, 2408}: true, {2000, 3000}: true} {
		node := testNode()
		node.Called = []PortRange{called}
		f, err := JudgeRuleset([]byte(n.String()), "inet", "ctrlz_agent", node)
		if err != nil || (f != "") != bad {
			t.Errorf("called %v: found=%q err=%v, want bad = %v", called, f, err, bad)
		}
	}
}

// A hop range or a UDP server takes nothing from TCP. Mutations caught: CalledUDP held against a
// rule about TCP, or left out for udp, for th, or for the key of a verdict map.
func TestTheUDPCalledPortsCountForUDPAlone(t *testing.T) {
	node := testNode()
	node.CalledUDP = []PortRange{{5000, 50000}}
	for rule, bad := range map[string]bool{
		payload("tcp", "dport", `{"range":[6881,6889]}`) + "," + drop:                                           false,
		payload("udp", "dport", `{"range":[6881,6889]}`) + "," + drop:                                           true,
		payload("th", "dport", `{"range":[6881,6889]}`) + "," + drop:                                            true,
		`{"vmap":{"key":{"payload":{"protocol":"tcp","field":"dport"}},"data":{"set":[[6881,{"drop":null}]]}}}`: false,
		`{"vmap":{"key":{"payload":{"protocol":"udp","field":"dport"}},"data":{"set":[[6881,{"drop":null}]]}}}`: true,
	} {
		n := (&nftJSON{}).chain("ip", "filter", "OUTPUT", "output", "accept").rule("ip", "filter", "OUTPUT", rule)
		f, err := JudgeRuleset([]byte(n.String()), "inet", "ctrlz_agent", node)
		if err != nil || (f != "") != bad {
			t.Errorf("%s: found=%q err=%v, want bad = %v", rule, f, err, bad)
		}
	}
}

// A cloud image guards its own services with drops at output (Azure's platform address, Oracle's
// link-local ones). Mutations caught: such a rule reported; one excused that names an address
// the node has or dials, a neighbour's (fe80::/10), any other foreign one, or a set that holds
// one beside a cloud's; and one excused with the host's addresses unread.
func TestTheCloudsOwnDestinationsAtOutput(t *testing.T) {
	daddr := func(protocol, right string) string { return payload(protocol, "daddr", right) }
	const (
		azure = `"168.63.129.16"`
		link  = `{"prefix":{"addr":"169.254.0.0","len":16}}`
	)
	for _, c := range []struct {
		match   string
		own     string
		dialled string
		bad     bool
	}{
		{daddr("ip", azure), "", "", false},
		{daddr("ip", link), "", "", false},
		{daddr("ip", `"169.254.0.2"`), "", "", false},
		{daddr("ip", `{"set":["169.254.0.2",{"prefix":{"addr":"169.254.169.0","len":24}},`+azure+`]}`), "", "", false},
		{daddr("ip", azure), "", "168.63.129.16", true},
		{daddr("ip", link), "", "169.254.0.2", true},
		{daddr("ip", link), "169.254.7.7/32", "", true},
		{daddr("ip", `"93.184.216.34"`), "", "", true},
		{daddr("ip", `"168.63.129.17"`), "", "", true},
		{daddr("ip", `{"prefix":{"addr":"168.63.129.0","len":24}}`), "", "", true},
		{daddr("ip", `{"prefix":{"addr":"169.0.0.0","len":8}}`), "", "", true},
		{daddr("ip", `{"set":["169.254.0.2","93.184.216.34"]}`), "", "", true},
		{daddr("ip6", `{"prefix":{"addr":"fe80::","len":10}}`), "", "", true},
	} {
		n := (&nftJSON{}).chain("ip", "security", "OUTPUT", "output", "accept").rule("ip", "security", "OUTPUT", c.match, drop)
		node := testNode()
		if c.own != "" {
			node.Addrs = append(node.Addrs, netip.MustParsePrefix(c.own))
		}
		if c.dialled != "" {
			node.Dialled = []netip.Addr{netip.MustParseAddr(c.dialled)}
		}
		f, err := JudgeRuleset([]byte(n.String()), "inet", "ctrlz_agent", node)
		if err != nil || (f != "") != c.bad {
			t.Errorf("%s own %s dialled %s: found=%q err=%v, want bad = %v", c.match, c.own, c.dialled, f, err, c.bad)
		}
		node.Addrs = nil
		if f, _ := JudgeRuleset([]byte(n.String()), "inet", "ctrlz_agent", node); f == "" {
			t.Errorf("%s: excused with the addresses unread", c.match)
		}
	}
}
