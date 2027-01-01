package hostcheck

import (
	"encoding/json"
	"net/netip"
	"slices"
)

// The host's own resolver. A node whose hub is configured by name asks it for that name: the
// hub link, the lookup for the node's nftables table and chrony all do. It may sit at an address
// a cloud image guards (scope.go), so a rule about UDP 53 to it is not excused with the others.

const dnsPort = 53

// sparesDNS says that a match limits a rule to TCP, or to ports other than 53, so the node's
// questions over UDP are not among its packets.
func sparesDNS(exprs []json.RawMessage) bool {
	for _, e := range exprs {
		m, ok := anyMatchOf(e)
		p := m.Left.Payload
		switch {
		case !ok:
		// A field of TCP is in TCP packets alone, whatever is asked of it: "dport != 53" too.
		case p.Protocol == "tcp":
			return true
		case !m.equality():
		case m.Left.Meta.Key == "l4proto" || p.Protocol == "ip" && p.Field == "protocol":
			if onlyProtocol(m.Right, "tcp", 6) {
				return true
			}
		case (p.Protocol == "udp" || p.Protocol == "th") && p.Field == "dport":
			if ranges, ok := portRanges(m.Right); ok && len(ranges) > 0 && !overlaps(ranges, []PortRange{{dnsPort, dnsPort}}) {
				return true
			}
		}
	}
	return false
}

// unanswered is s.resolvers without those this rule accepts the node's questions to, whatever
// else holds: its verdict is accept, every destination match holds the resolver, and nothing
// beside narrows it but to UDP and to port 53. An image that keeps its link-local services to some
// ports accepts this one and rejects the rest after it. An accept that cannot be judged is none.
func (s scope) unanswered(exprs []json.RawMessage) []netip.Addr {
	var to []json.RawMessage // the destination matches
	accepted := false
	for _, e := range exprs {
		var st map[string]json.RawMessage
		if json.Unmarshal(e, &st) != nil || len(st) != 1 {
			return s.resolvers
		}
		for name, v := range st {
			switch name {
			case "accept":
				accepted = true
			case "counter", "log":
			case "xt":
				// A comment matches every packet; older iptables-nft keeps it as a match.
				var x struct{ Type, Name string }
				if json.Unmarshal(v, &x) != nil || x.Type != "match" || x.Name != "comment" {
					return s.resolvers
				}
			case "match":
				m, ok := matchOf(e)
				if !ok {
					return s.resolvers
				}
				p := m.Left.Payload
				switch {
				case p.Protocol == "ip" && p.Field == "daddr":
					to = append(to, m.Right)
				case m.Left.Meta.Key == "l4proto" || p.Protocol == "ip" && p.Field == "protocol":
					if !holds(m.Right, "udp", float64(17)) {
						return s.resolvers
					}
				case (p.Protocol == "udp" || p.Protocol == "th") && p.Field == "dport":
					ranges, ok := portRanges(m.Right)
					if !ok || !overlaps(ranges, []PortRange{{dnsPort, dnsPort}}) {
						return s.resolvers
					}
				default:
					return s.resolvers
				}
			default:
				return s.resolvers
			}
		}
	}
	if !accepted {
		return s.resolvers
	}
	// Every destination match has to hold it, since they all apply; with none it goes anywhere.
	return slices.DeleteFunc(slices.Clone(s.resolvers), func(ip netip.Addr) bool {
		return !slices.ContainsFunc(to, func(right json.RawMessage) bool { return !holdsAddr(right, ip) })
	})
}

// holdsAddr says that one of the values is an address, a prefix or a range with ip in it.
func holdsAddr(raw json.RawMessage, ip netip.Addr) bool {
	for _, v := range values(raw) {
		lo, hi, ok := addrSpan(unwrapElem(v))
		if ok && lo.BitLen() == ip.BitLen() && lo.Compare(ip) <= 0 && hi.Compare(ip) >= 0 {
			return true
		}
	}
	return false
}

// matchStmt is the part of a match statement the two readings above look at.
type matchStmt struct {
	Op   string `json:"op"`
	Left struct {
		Payload struct {
			Protocol string `json:"protocol"`
			Field    string `json:"field"`
		} `json:"payload"`
		Meta struct {
			Key string `json:"key"`
		} `json:"meta"`
	} `json:"left"`
	Right json.RawMessage `json:"right"`
}

// equality says that the match asks for equality or membership.
func (m matchStmt) equality() bool { return m.Op == "==" || m.Op == "in" }

// matchOf reads a statement that is a match for equality or membership.
func matchOf(e json.RawMessage) (matchStmt, bool) {
	m, ok := anyMatchOf(e)
	return m, ok && m.equality()
}

// anyMatchOf reads a statement that is a match, whatever its operator.
func anyMatchOf(e json.RawMessage) (matchStmt, bool) {
	var st struct {
		Match *matchStmt `json:"match"`
	}
	if json.Unmarshal(e, &st) != nil || st.Match == nil {
		return matchStmt{}, false
	}
	return *st.Match, true
}

// onlyProtocol says that every value is the protocol, by its name or its number.
func onlyProtocol(raw json.RawMessage, name string, number float64) bool {
	for _, v := range values(raw) {
		if !holds(v, name, number) {
			return false
		}
	}
	return true
}
