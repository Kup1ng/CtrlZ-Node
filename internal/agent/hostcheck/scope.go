package hostcheck

import (
	"encoding/json"
	"net/netip"
)

// The proofs that a match keeps the node's traffic out. Only what is read and understood
// proves anything; the answer for everything else is no.

// scope is what a match is judged against.
type scope struct {
	// ports are those a packet of the node's traffic can be addressed to at this hook.
	ports []PortRange
	// udp are ports of the node's that only a UDP packet carries, beside ports.
	udp []PortRange
	// node are the destinations, the multicast groups included; addrs are those without them.
	node, addrs []netip.Prefix
	// used are the addresses of the host and those the node is known to dial.
	used []netip.Prefix
	// resolvers are those of Node.Resolvers that no earlier rule of the chain has accepted
	// the node's questions to.
	resolvers []netip.Addr
	// inbound: the chain hangs on a hook where the node's address is the destination. At
	// output the destination is a client, and a rule about one client is a filter.
	inbound bool
}

// matchAway says whether no packet of the node passes this match.
func (s scope) matchAway(v json.RawMessage) bool {
	var m struct {
		Op    string          `json:"op"`
		Left  json.RawMessage `json:"left"`
		Right json.RawMessage `json:"right"`
	}
	// != and the ordered operators let through nearly everything: they prove nothing.
	if json.Unmarshal(v, &m) != nil || (m.Op != "==" && m.Op != "in") {
		return false
	}
	return s.away(m.Left, m.Right)
}

// away says whether no packet of the node has left equal to (or within) right. It serves a
// match and a key of a verdict map alike.
func (s scope) away(left, right json.RawMessage) bool {
	var l struct {
		Payload *struct {
			Protocol string `json:"protocol"`
			Field    string `json:"field"`
		} `json:"payload"`
		CT *struct {
			Key string `json:"key"`
		} `json:"ct"`
		Concat []json.RawMessage `json:"concat"`
	}
	if json.Unmarshal(left, &l) != nil {
		return false
	}
	right = unwrapElem(right)
	switch {
	case l.Concat != nil:
		// A concatenated key matches when every part does: one part that cannot is enough.
		var r struct {
			Concat []json.RawMessage `json:"concat"`
		}
		if json.Unmarshal(right, &r) != nil || len(r.Concat) != len(l.Concat) {
			return false
		}
		for i := range l.Concat {
			if s.away(l.Concat[i], r.Concat[i]) {
				return true
			}
		}
		return false
	case l.CT != nil:
		// The node's DNS is not tracked (SC 5.2a) and a sound TCP stream is never invalid,
		// so the usual `ct state invalid drop` takes nothing from it.
		return l.CT.Key == "state" && onlyWord(right, "invalid")
	case l.Payload == nil:
		return false
	}
	switch p := l.Payload; {
	case p.Field == "dport" && (p.Protocol == "tcp" || p.Protocol == "udp" || p.Protocol == "th"):
		ranges, ok := portRanges(right)
		// th is the header of either protocol, so it may be the UDP one.
		return ok && len(ranges) > 0 && !overlaps(ranges, s.ports) && (p.Protocol == "tcp" || !overlaps(ranges, s.udp))
	case p.Field == "daddr" && (p.Protocol == "ip" || p.Protocol == "ip6"):
		if s.inbound {
			return len(s.node) > 0 && noneOf(right, s.node)
		}
		// At output a client may have any address, so only those a cloud keeps to itself
		// prove that a packet is none of the node's.
		return len(s.addrs) > 0 && cloudOnly(right) && noneOf(right, s.used)
	case p.Field == "type" && (p.Protocol == "icmp" || p.Protocol == "icmpv6"):
		// A ping limit is ordinary; the other ICMP types carry path MTU and neighbours.
		return onlyWord(right, "echo-request")
	}
	return false
}

// The destinations a cloud's image guards with rules of its own: IPv4 link-local, where the
// metadata and storage services of Oracle and others are, and the address Azure's platform
// answers on. No client, upstream or exit of the internet is at one of them. fe80::/10 is not
// among them: neighbour discovery and router advertisements live there.
var cloudOwn = []netip.Prefix{netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("168.63.129.16/32")}

// cloudOnly says that every value of raw lies wholly inside one of cloudOwn.
func cloudOnly(raw json.RawMessage) bool {
	for _, v := range values(raw) {
		if !spansWithin(v, cloudOwn[0]) && !spansWithin(v, cloudOwn[1]) {
			return false
		}
	}
	return true
}

func overlaps(a, b []PortRange) bool {
	for _, x := range a {
		for _, y := range b {
			if x.Lo <= y.Hi && y.Lo <= x.Hi {
				return true
			}
		}
	}
	return false
}

// unwrapElem takes the value out of an element that carries a counter or a comment.
func unwrapElem(raw json.RawMessage) json.RawMessage {
	var e struct {
		Elem *struct {
			Val json.RawMessage `json:"val"`
		} `json:"elem"`
	}
	if json.Unmarshal(raw, &e) == nil && e.Elem != nil {
		return e.Elem.Val
	}
	return raw
}

// values is the members of a set literal or a list, else the value alone.
func values(raw json.RawMessage) []json.RawMessage {
	var set struct {
		Set []json.RawMessage `json:"set"`
	}
	if json.Unmarshal(raw, &set) == nil && len(set.Set) > 0 {
		return set.Set
	}
	var list []json.RawMessage
	if json.Unmarshal(raw, &list) == nil && len(list) > 0 {
		return list
	}
	return []json.RawMessage{raw}
}

func onlyWord(raw json.RawMessage, word string) bool {
	for _, v := range values(raw) {
		var s string
		if json.Unmarshal(unwrapElem(v), &s) != nil || s != word {
			return false
		}
	}
	return true
}

// noneOf says that every value of raw is an address, a prefix or a range, and that none of
// them holds an address of the node's. A named set ("@x") is not one of those.
func noneOf(raw json.RawMessage, node []netip.Prefix) bool {
	for _, v := range values(raw) {
		lo, hi, ok := addrSpan(unwrapElem(v))
		if !ok {
			return false
		}
		for _, p := range node {
			first := p.Masked().Addr()
			if first.BitLen() == lo.BitLen() && lo.Compare(lastAddr(p)) <= 0 && first.Compare(hi) <= 0 {
				return false
			}
		}
	}
	return true
}

// lastAddr is the highest address of a prefix.
func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for bit := p.Bits(); bit < len(b)*8; bit++ {
		b[bit/8] |= 0x80 >> (bit % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// addrSpan is the first and last address of {"prefix":...}, {"range":[a,b]} or an address.
func addrSpan(raw json.RawMessage) (lo, hi netip.Addr, ok bool) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		a, err := netip.ParseAddr(s)
		return a, a, err == nil
	}
	var v struct {
		Prefix *struct {
			Addr string `json:"addr"`
			Len  int    `json:"len"`
		} `json:"prefix"`
		Range []string `json:"range"`
	}
	if json.Unmarshal(raw, &v) != nil {
		return lo, hi, false
	}
	if v.Prefix != nil {
		a, err := netip.ParseAddr(v.Prefix.Addr)
		if err != nil {
			return lo, hi, false
		}
		p, err := a.Prefix(v.Prefix.Len)
		if err != nil {
			return lo, hi, false
		}
		return p.Addr(), lastAddr(p), true
	}
	if len(v.Range) != 2 {
		return lo, hi, false
	}
	lo, errLo := netip.ParseAddr(v.Range[0])
	hi, errHi := netip.ParseAddr(v.Range[1])
	return lo, hi, errLo == nil && errHi == nil
}

// portRanges reads the right side of a port match: a number, {"range":[a,b]} or {"set":[...]} of
// those. A name (a reference to a named set, "@x") is unknown and so not accepted.
func portRanges(raw json.RawMessage) ([]PortRange, bool) {
	raw = unwrapElem(raw)
	var n uint32
	if json.Unmarshal(raw, &n) == nil {
		return []PortRange{{n, n}}, true
	}
	var rg struct {
		Range []uint32 `json:"range"`
	}
	if json.Unmarshal(raw, &rg) != nil {
		return nil, false
	}
	if len(rg.Range) == 2 {
		return []PortRange{{rg.Range[0], rg.Range[1]}}, true
	}
	var set struct {
		Set []json.RawMessage `json:"set"`
	}
	if json.Unmarshal(raw, &set) != nil || len(set.Set) == 0 {
		return nil, false
	}
	var out []PortRange
	for _, e := range set.Set {
		sub, ok := portRanges(e)
		if !ok {
			return nil, false
		}
		out = append(out, sub...)
	}
	return out, true
}
