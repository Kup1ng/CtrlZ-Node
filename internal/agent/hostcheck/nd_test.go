package hostcheck

import (
	"encoding/json"
	"net/netip"
	"testing"
)

// What may stand in an accept of neighbour discovery, statement by statement. Mutations caught: a
// limit, or any statement but a counter and a log, left in an accept that is heeded.
func TestWhatAnAcceptOfNeighbourDiscoveryMayHold(t *testing.T) {
	const l4 = `{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"ipv6-icmp"}}`
	for statement, heeded := range map[string]bool{
		counter:            true,
		`{"log":null}`:     true,
		limit:              false,
		`{"quota":null}`:   false,
		`{"mangle":null}`:  false,
		`{"notrack":null}`: false,
	} {
		exprs := []json.RawMessage{json.RawMessage(l4), json.RawMessage(statement), json.RawMessage(accept)}
		if solicit, advert := acceptsND(exprs); solicit != heeded || advert != heeded {
			t.Errorf("with %s: solicit %v advert %v, want %v", statement, solicit, advert, heeded)
		}
	}
}

// What a rule of output to a resolver takes from the node's questions, and what an earlier accept
// gives back. Mutations caught: a match that does not limit a rule to other packets taken to do
// so, and an accept heeded that is narrowed, is for another address or comes too late.
func TestTheResolverOfTheHost(t *testing.T) {
	const resolver = `"169.254.169.254"`
	to := func(right string) string { return payload("ip", "daddr", right) }
	udp := func(port string) string { return payload("udp", "dport", port) }
	proto := func(right string) string {
		return `{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":` + right + `}}`
	}
	dropped := to(resolver) + "," + drop
	allow := func(matches string) string { return matches + "," + counter + "," + accept }
	for _, c := range []struct {
		rules []string
		bad   bool
	}{
		{[]string{dropped}, true},
		{[]string{proto(`"tcp"`) + "," + dropped}, false},
		{[]string{payload("ip", "protocol", `"tcp"`) + "," + dropped}, false},
		{[]string{payload("tcp", "dport", "53") + "," + dropped}, false},
		{[]string{udp("67") + "," + dropped}, false},
		{[]string{udp("53") + "," + dropped}, true},
		{[]string{udp(`{"set":[53,80]}`) + "," + dropped}, true},
		{[]string{payload("th", "dport", "53") + "," + dropped}, true},
		{[]string{proto(`"udp"`) + "," + dropped}, true},
		{[]string{proto(`{"set":["tcp","udp"]}`) + "," + dropped}, true},
		{[]string{allow(to(resolver) + "," + udp("53")), dropped}, false},
		// An accept of neighbour discovery before it changes nothing of that.
		{[]string{allow(proto(`"ipv6-icmp"`)), allow(to(resolver) + "," + udp("53")), dropped}, false},
		{[]string{allow(to(resolver) + "," + proto(`"udp"`) + "," + payload("th", "dport", "53")), dropped}, false},
		{[]string{allow(to(`{"prefix":{"addr":"169.254.169.0","len":24}}`)), dropped}, false},
		{[]string{allow(udp("53")), dropped}, false},
		{[]string{allow(to(resolver) + "," + payload("tcp", "dport", "53")), dropped}, true},
		{[]string{allow(to(resolver) + "," + udp("67")), dropped}, true},
		{[]string{allow(to(resolver) + "," + proto(`"tcp"`)), dropped}, true},
		{[]string{allow(to(resolver) + "," + saddr), dropped}, true},
		{[]string{allow(to(resolver) + `,{"xt":{"type":"match","name":"owner"}}`), dropped}, true},
		{[]string{allow(to(`"169.254.169.253"`) + "," + udp("53")), dropped}, true},
		{[]string{to(resolver) + "," + udp("53") + "," + counter, dropped}, true},
		{[]string{dropped, allow(to(resolver) + "," + udp("53"))}, true},
	} {
		n := (&nftJSON{}).chain("ip", "filter", "OUTPUT", "output", "accept")
		for _, r := range c.rules {
			n.rule("ip", "filter", "OUTPUT", r)
		}
		node := testNode()
		node.Resolvers = []netip.Addr{netip.MustParseAddr("169.254.169.254")}
		f, err := JudgeRuleset([]byte(n.String()), "inet", "ctrlz_agent", node)
		if err != nil || (f != "") != c.bad {
			t.Errorf("%v: found=%q err=%v, want bad = %v", c.rules, f, err, c.bad)
		}
	}
}
