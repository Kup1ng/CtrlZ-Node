package hostcheck

import (
	"encoding/json"
	"net/netip"
	"slices"
)

// Neighbour discovery and the multicast groups. The usual hardened ruleset lets ICMPv6 through
// and then drops the rest of multicast, which leaves the node's IPv6 as it was. This is no
// judgement of rule order: it knows one kind of accept, earlier in the same chain (p6-ops 7.5).

var (
	// A neighbour or a router asks from its link-local address: a source match of an accept
	// has to take all of these.
	linkLo = netip.MustParseAddr("fe80::")
	linkHi = netip.MustParseAddr("fe80::ffff:ffff:ffff:ffff")
	// The two groups a destination of an accept must hold to let neighbour discovery through.
	allNodes      = netip.MustParseAddr("ff02::1")
	solicitedLo   = netip.MustParseAddr("ff02::1:ff00:0")
	solicitedHigh = netip.MustParseAddr("ff02::1:ffff:ffff")
)

// onlyGroups says that a rule reaches nothing of the node's but what is sent to its multicast
// groups, and with advert false not even all nodes (ff02::1), where router advertisements
// arrive. It is true as well for a rule that reaches nothing at all, which is left out either
// way.
func (s scope) onlyGroups(exprs []json.RawMessage, advert bool) bool {
	without := slices.Clip(s.addrs)
	if !advert {
		for _, g := range s.node[len(s.addrs):] {
			if g.Contains(allNodes) {
				without = append(without, g)
			}
		}
	}
	s.node = without
	what, targets := s.rule(exprs)
	return what == "" && len(targets) == 0
}

// acceptsND says whether a rule accepts neighbour solicitations, and router advertisements,
// whatever else holds: its verdict is accept, one of its matches selects ICMPv6, and every
// other statement only counts, logs or narrows in a way that such a message does not fail.
// Anything else is not such a rule.
func acceptsND(exprs []json.RawMessage) (solicit, advert bool) {
	solicit, advert = true, true
	selected, accepted := false, false
	for _, e := range exprs {
		var m map[string]json.RawMessage
		if json.Unmarshal(e, &m) != nil || len(m) != 1 {
			return false, false
		}
		for name, v := range m {
			switch name {
			case "accept":
				accepted = true
			case "counter", "log":
			case "match":
				selects, ns, ra := ndMatch(v)
				selected = selected || selects
				solicit, advert = solicit && ns, advert && ra
			default:
				return false, false
			}
		}
	}
	return solicit && selected && accepted, advert && selected && accepted
}

// ndMatch reads one match of an accept: solicit and advert say that such a message can pass it,
// and selects that it is what picks ICMPv6.
func ndMatch(v json.RawMessage) (selects, solicit, advert bool) {
	var m matchStmt
	if json.Unmarshal(v, &m) != nil || (m.Op != "==" && m.Op != "in") {
		return false, false, false
	}
	p := m.Left.Payload
	both := func(ok bool) (bool, bool, bool) { return false, ok, ok }
	switch {
	case m.Left.Meta.Key == "l4proto" || p.Protocol == "ip6" && p.Field == "nexthdr":
		ok := holds(m.Right, "ipv6-icmp", "icmpv6", float64(58))
		return ok, ok, ok
	case p.Protocol == "icmpv6" && p.Field == "type":
		solicit = holds(m.Right, "nd-neighbor-solicit", float64(135))
		advert = holds(m.Right, "nd-router-advert", float64(134))
		return solicit || advert, solicit, advert
	case m.Left.Meta.Key == "nfproto":
		return both(holds(m.Right, "ipv6", float64(10)))
	case p.Protocol == "ip6" && p.Field == "hoplimit":
		return both(holds(m.Right, float64(255)))
	case p.Protocol == "ip6" && p.Field == "saddr":
		return both(covers(m.Right, linkLo, linkHi))
	case p.Protocol == "ip6" && p.Field == "daddr":
		// Only a destination that takes the groups in: fe80::/10 alone lets no multicast by.
		return both(covers(m.Right, allNodes, allNodes) && covers(m.Right, solicitedLo, solicitedHigh))
	}
	return false, false, false
}

// holds says whether one of the values is one of want (nft prints a name or a number).
func holds(raw json.RawMessage, want ...any) bool {
	for _, v := range values(raw) {
		var got any
		if json.Unmarshal(unwrapElem(v), &got) != nil {
			continue
		}
		for _, w := range want {
			switch got.(type) {
			case string, float64:
				if got == w {
					return true
				}
			}
		}
	}
	return false
}

// spansWithin says that every value is an address, a prefix or a range inside p.
func spansWithin(raw json.RawMessage, p netip.Prefix) bool {
	for _, v := range values(raw) {
		lo, hi, ok := addrSpan(unwrapElem(v))
		if !ok || !p.Contains(lo) || !p.Contains(hi) {
			return false
		}
	}
	return true
}

// covers says that one of the values holds all of lo to hi, which are IPv6 addresses.
func covers(raw json.RawMessage, lo, hi netip.Addr) bool {
	for _, v := range values(raw) {
		first, last, ok := addrSpan(unwrapElem(v))
		if ok && first.Is6() && first.Compare(lo) <= 0 && last.Compare(hi) >= 0 {
			return true
		}
	}
	return false
}
