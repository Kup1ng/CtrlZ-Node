package proxylab

// The judge of the case bind (p4b-proxy 15.6, the bind change of 9.1). It makes no Linux call, so
// its self-tests run in the ordinary job and not only on the lab's host.

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

// reach is what of the node answered on one address in one round of probes.
type reach uint8

const (
	reachUDP reach = 1 << iota
	reachTCP
	reachDoT
	reachDoH
	reachDoH3
	reachDoQ
	// reachProxy is the one thing a PROXY_IP is asked for: a proxied connection that opens.
	reachProxy
)

// reachDNS is the node's five DNS protocols, Plain DNS over both of its transports.
const reachDNS = reachUDP | reachTCP | reachDoT | reachDoH | reachDoH3 | reachDoQ

func (r reach) String() string {
	var out []string
	for i, n := range []string{"udp", "tcp", "dot", "doh", "doh3", "doq", "proxy"} {
		if r&(1<<i) != 0 {
			out = append(out, n)
		}
	}
	if len(out) == 0 {
		return "nothing"
	}
	return strings.Join(out, "+")
}

// bindRound is one round of probes of an address that moves. The old address is probed first and
// the new one after it, so that whatever the old one no longer answers, the new one must already.
type bindRound struct{ old, new reach }

// judgeMove holds the rounds of a move to the order of 9.1: the new address answers everything
// before the old one stops answering anything, and at the end only the new one answers.
func judgeMove(rounds []bindRound, all reach) (broken []string) {
	if len(rounds) == 0 {
		return []string{"no round was probed"}
	}
	for i, r := range rounds {
		if r.old != all && r.new != all {
			broken = append(broken, fmt.Sprintf("round %d: the old address did not answer %v while the new one did not yet answer %v",
				i, all&^r.old, all&^r.new))
		}
	}
	end := rounds[len(rounds)-1]
	if end.old != 0 {
		broken = append(broken, fmt.Sprintf("at the end the old address still answers %v", end.old))
	}
	if end.new != all {
		broken = append(broken, fmt.Sprintf("at the end the new address does not answer %v", all&^end.new))
	}
	return broken
}

// takenRounds is how few rounds say nothing about an address that goes on serving.
const takenRounds = 3

// judgeTaken holds the rounds while another process holds a port of the new address: the old
// address goes on serving all of it, and the new one never serves all of it.
func judgeTaken(rounds []bindRound, all reach) (broken []string) {
	if len(rounds) < takenRounds {
		return []string{fmt.Sprintf("only %d rounds were probed while the port was taken", len(rounds))}
	}
	for i, r := range rounds {
		if r.old != all {
			broken = append(broken, fmt.Sprintf("round %d: the old address did not answer %v", i, all&^r.old))
		}
		if r.new == all {
			broken = append(broken, fmt.Sprintf("round %d: the new address answered everything with one of its ports taken", i))
		}
	}
	return broken
}

// ---- the table of the agent

// span is the addresses lo to hi that one operand names: an address, a prefix or a range of nft,
// which merges neighbours in a set, so that an address of its own is not looked for as text.
type span struct{ lo, hi netip.Addr }

func covers(spans []span, a netip.Addr) bool {
	for _, s := range spans {
		if a.BitLen() == s.lo.BitLen() && s.lo.Compare(a) <= 0 && a.Compare(s.hi) <= 0 {
			return true
		}
	}
	return false
}

func prefixSpan(p netip.Prefix) span {
	p = p.Masked()
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	hi, _ := netip.AddrFromSlice(b)
	return span{p.Addr(), hi}
}

// nftAddrs is what the agent's table says of addresses: those its notrack rules take on the way in
// (raw_in, by destination) and out (raw_out, by source), those xray_out drops, and every one that
// any rule names.
type nftAddrs struct{ in, out, deny, any []span }

// readNFT reads `nft -j list table`. A listing that lacks one of the three lists is refused: an
// address that is missing from a table nobody read is not an address the node took out.
func readNFT(listing []byte) (nftAddrs, error) {
	var doc struct {
		Nftables []struct {
			Rule *struct {
				Chain string                       `json:"chain"`
				Expr  []map[string]json.RawMessage `json:"expr"`
			} `json:"rule"`
		} `json:"nftables"`
	}
	var n nftAddrs
	if err := json.Unmarshal(listing, &doc); err != nil {
		return n, fmt.Errorf("the listing of nft: %w", err)
	}
	for _, o := range doc.Nftables {
		if o.Rule == nil {
			continue
		}
		var src, dst []span
		notrack, drop := false, false
		for _, e := range o.Rule.Expr {
			if _, ok := e["notrack"]; ok {
				notrack = true
			}
			if _, ok := e["drop"]; ok {
				drop = true
			}
			raw, ok := e["match"]
			if !ok {
				continue
			}
			var m struct {
				Op   string `json:"op"`
				Left struct {
					Payload *struct {
						Protocol string `json:"protocol"`
						Field    string `json:"field"`
					} `json:"payload"`
				} `json:"left"`
				Right json.RawMessage `json:"right"`
			}
			if err := json.Unmarshal(raw, &m); err != nil {
				return n, fmt.Errorf("a match of chain %s: %w", o.Rule.Chain, err)
			}
			p := m.Left.Payload
			if p == nil || p.Protocol != "ip" && p.Protocol != "ip6" || p.Field != "saddr" && p.Field != "daddr" {
				continue
			}
			spans, err := nftSpans(m.Right)
			if err != nil {
				return n, fmt.Errorf("an address of chain %s: %w", o.Rule.Chain, err)
			}
			n.any = append(n.any, spans...)
			// "!=" names the addresses a rule lets through, which neither list is.
			switch {
			case m.Op == "!=":
			case p.Field == "saddr":
				src = append(src, spans...)
			default:
				dst = append(dst, spans...)
			}
		}
		switch {
		case o.Rule.Chain == "raw_in" && notrack:
			n.in = append(n.in, dst...)
		case o.Rule.Chain == "raw_out" && notrack:
			n.out = append(n.out, src...)
		case o.Rule.Chain == "xray_out" && drop:
			n.deny = append(n.deny, dst...)
		}
	}
	if len(n.in) == 0 || len(n.out) == 0 || len(n.deny) == 0 {
		return n, errors.New("the listing has no notrack address in raw_in or raw_out, or no deny list in xray_out")
	}
	return n, nil
}

// nftSpans reads the right side of a match: an address, a prefix, a range, or a set of those.
func nftSpans(raw json.RawMessage) ([]span, error) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, err
		}
		return []span{{a, a}}, nil
	}
	var o struct {
		Prefix *struct {
			Addr netip.Addr `json:"addr"`
			Len  int        `json:"len"`
		} `json:"prefix"`
		Range []netip.Addr      `json:"range"`
		Set   []json.RawMessage `json:"set"`
	}
	if err := json.Unmarshal(raw, &o); err != nil {
		return nil, err
	}
	switch {
	case o.Prefix != nil:
		p, err := o.Prefix.Addr.Prefix(o.Prefix.Len)
		if err != nil {
			return nil, err
		}
		return []span{prefixSpan(p)}, nil
	case len(o.Range) == 2:
		return []span{{o.Range[0], o.Range[1]}}, nil
	case o.Set != nil:
		var out []span
		for _, e := range o.Set {
			spans, err := nftSpans(e)
			if err != nil {
				return nil, err
			}
			out = append(out, spans...)
		}
		return out, nil
	}
	return nil, fmt.Errorf("a right side that is no address: %s", raw)
}

// judgeNamed holds the table to naming a in the notrack rules of both directions and in the deny
// list of Xray.
func (n nftAddrs) judgeNamed(a netip.Addr) (broken []string) {
	if !covers(n.in, a) {
		broken = append(broken, fmt.Sprintf("raw_in does not take %v notrack", a))
	}
	if !covers(n.out, a) {
		broken = append(broken, fmt.Sprintf("raw_out does not take %v notrack", a))
	}
	if !covers(n.deny, a) {
		broken = append(broken, fmt.Sprintf("xray_out does not deny %v", a))
	}
	return broken
}

// judgeBoth holds the table of a move under way: the old address and the new one are both named.
func (n nftAddrs) judgeBoth(old, now netip.Addr) []string {
	return append(n.judgeNamed(old), n.judgeNamed(now)...)
}

// judgeOnly holds the table after the grace of a move: the new address is named and no rule names
// the one that was left.
func (n nftAddrs) judgeOnly(gone, now netip.Addr) []string {
	broken := n.judgeNamed(now)
	if covers(n.any, gone) {
		broken = append(broken, fmt.Sprintf("a rule still names %v", gone))
	}
	return broken
}

// ---- the slot's file and the sockets

// cidrsOf are the prefixes a slot's file names anywhere: the deny lists of its finalRules are the
// only ones that could cover an address of the node. A file with none was not a slot's file.
func cidrsOf(file []byte) ([]span, error) {
	var doc any
	if err := json.Unmarshal(file, &doc); err != nil {
		return nil, fmt.Errorf("a slot's file: %w", err)
	}
	var out []span
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			if p, err := netip.ParsePrefix(x); err == nil {
				out = append(out, prefixSpan(p))
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(doc)
	if len(out) == 0 {
		return nil, errors.New("the slot's file names no prefix")
	}
	return out, nil
}

// boundTo are the sockets of `ss -Hlntu` whose local address is a.
func boundTo(listing string, a netip.Addr) (out []string) {
	for line := range strings.Lines(listing) {
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		i := strings.LastIndexByte(f[4], ':')
		if i < 0 {
			continue
		}
		host, _, _ := strings.Cut(strings.Trim(f[4][:i], "[]"), "%")
		if got, err := netip.ParseAddr(host); err == nil && got.Unmap() == a {
			out = append(out, f[0]+" "+f[4])
		}
	}
	return out
}
