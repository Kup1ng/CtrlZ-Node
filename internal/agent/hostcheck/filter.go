package hostcheck

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx"
)

// The host filter check (p6-ops 7.5, T-005, SC 8a.11 L13 clause 1). A node must not sit behind a
// packet filter of the host that drops, limits or meters what reaches DNS_IP: the owner's own
// rules on a provider image (a ufw, an iptables script, a cloud agent) are the usual cause, and
// they break the node in ways the agent cannot see from inside (a rate limit on UDP 53 looks
// like a slow resolver). The agent never removes a rule; it reports the fault `host_filter` and
// the Nodes page shows the runbook step.
//
// Only rules the agent can read from `nft -j -t list ruleset` are judged, which on Ubuntu 24.04 is
// every iptables rule too (iptables-nft). Nothing of a rule, a name or an address leaves the
// host: the answer is one bool.
//
// -t (terse) leaves out the elements of named sets. The judgement does not read them: it looks
// at chains and rules only, and a match on a named set is "cannot tell", the strict side. The
// set literal written inside a rule (`tcp dport { 22, 80 }`) is part of the rule and stays,
// which the lab test holds against a real nft. It is a help for the usual large ruleset, the
// block list in a set, and not the guarantee: that is the bound of this call (maxRuleset),
// and, past it, the fault for a ruleset that is never read.

// ProductPorts are the TCP ports a node process listens on. A host rule that drops only other
// ports (the owner's rule against an old SSH port, say) does not touch the product. 20000 to 20255
// are the loopback ports of the Xray slots (p4b-proxy 3), 9444 is the pair's link (p4-nodes 4.5).
var ProductPorts = []PortRange{{53, 53}, {80, 80}, {443, 443}, {853, 853}, {9444, 9444}, {20000, 20255}}

// PortRange is an inclusive range of ports.
type PortRange struct{ Lo, Hi uint32 }

// FilterEvery is how often the agent reads the ruleset (7.5: every 10 minutes).
const FilterEvery = 10 * time.Minute

// UnknownRounds is how many reads in a row may fail before the host counts as unchecked. One
// failure is a busy nft; this many, FilterEvery apart, is a check that does not run.
const UnknownRounds = 3

// nftTimeout bounds one `nft list ruleset`; a busy nft is not a fault of the host.
const nftTimeout = 20 * time.Second

// maxRuleset bounds the output read: a host with a very large ruleset is not made to cost the
// agent memory without limit. It is this call's own bound, far above that of other commands,
// because thousands of rules (an iptables block list) pass sysx.MaxOutput even in terse form.
const maxRuleset = 32 << 20

// HostFilter reads the ruleset and says whether a table that is not the agent's (ownFamily and
// ownTable) filters in a way the product cannot live with. known is false when the kernel could
// not be asked or the answer did not parse: the caller leaves the fault as it was, since a busy
// nft is not evidence either way.
func HostFilter(ctx context.Context, run sysx.Runner, ownFamily, ownTable string) (bad, known bool) {
	rctx, cancel := context.WithTimeout(ctx, nftTimeout)
	defer cancel()
	out, err := sysx.RunLimit(rctx, run, maxRuleset, nil, "nft", "-j", "-t", "list", "ruleset")
	if err != nil {
		return false, false
	}
	return JudgeRuleset(out, ownFamily, ownTable, ProductPorts)
}

// JudgeRuleset is HostFilter on the bytes of `nft -j -t list ruleset`. It is pure, so a test feeds it
// the JSON of a real host.
func JudgeRuleset(js []byte, ownFamily, ownTable string, product []PortRange) (bad, known bool) {
	var top struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal(js, &top); err != nil || top.Nftables == nil {
		return false, false
	}
	type chainKey struct{ fam, table, name string }
	type chain struct {
		hook, policy string
		rules        []*rule
	}
	chains := map[chainKey]*chain{}
	var order []chainKey
	for _, item := range top.Nftables {
		if raw, ok := item["chain"]; ok {
			var c struct {
				Family string `json:"family"`
				Table  string `json:"table"`
				Name   string `json:"name"`
				Hook   string `json:"hook"`
				Policy string `json:"policy"`
			}
			if json.Unmarshal(raw, &c) != nil {
				return false, false
			}
			k := chainKey{c.Family, c.Table, c.Name}
			chains[k] = &chain{hook: c.Hook, policy: c.Policy}
			order = append(order, k)
		}
	}
	for _, item := range top.Nftables {
		if raw, ok := item["rule"]; ok {
			var r struct {
				Family string            `json:"family"`
				Table  string            `json:"table"`
				Chain  string            `json:"chain"`
				Expr   []json.RawMessage `json:"expr"`
			}
			if json.Unmarshal(raw, &r) != nil {
				return false, false
			}
			if c := chains[chainKey{r.Family, r.Table, r.Chain}]; c != nil {
				c.rules = append(c.rules, parseRule(r.Expr, product))
			}
		}
	}
	for _, k := range order {
		if k.fam == ownFamily && k.table == ownTable {
			continue
		}
		c := chains[k]
		switch c.hook {
		case "ingress", "prerouting", "input", "output":
		default:
			continue // not a base chain at a hook that reaches the node's traffic
		}
		if c.policy == "drop" {
			return true, true
		}
		// A chain is walked once for each answer to "is everything above only unused TCP
		// ports", so a jump cycle ends.
		seen := map[struct {
			k      chainKey
			scoped bool
		}]bool{}
		var walk func(ck chainKey, scoped bool) bool
		walk = func(ck chainKey, scoped bool) bool {
			key := struct {
				k      chainKey
				scoped bool
			}{ck, scoped}
			if seen[key] {
				return false
			}
			seen[key] = true
			cc := chains[ck]
			if cc == nil {
				return false
			}
			for _, r := range cc.rules {
				inner := scoped || r.portsOnly
				if r.filters && !inner {
					return true
				}
				if r.target != "" && walk(chainKey{ck.fam, ck.table, r.target}, inner) {
					return true
				}
			}
			return false
		}
		if walk(k, false) {
			return true, true
		}
	}
	return false, true
}

// rule is what the judgement needs of one rule.
type rule struct {
	filters   bool   // a drop, reject, queue, limit, meter or quota statement
	portsOnly bool   // every match is TCP destination ports that no product listener uses
	target    string // the chain a jump or goto leads to
}

// parseRule reads the expressions of one rule. A form it does not know is not "only unused ports",
// so an odd rule is judged by the strict side.
func parseRule(exprs []json.RawMessage, product []PortRange) *rule {
	r := &rule{}
	matches, ports, protos := 0, 0, 0
	for _, e := range exprs {
		var m map[string]json.RawMessage
		if json.Unmarshal(e, &m) != nil {
			matches++ // unreadable: counts as a match that is not port-only
			continue
		}
		for name, v := range m {
			switch name {
			case "drop", "reject", "queue", "limit", "meter", "quota":
				r.filters = true
			case "jump", "goto":
				var t struct {
					Target string `json:"target"`
				}
				if json.Unmarshal(v, &t) == nil {
					r.target = t.Target
				}
			case "set":
				// `meter` is a set statement holding a limit or a quota (the JSON has no word "meter").
				if hasStatement(v) {
					r.filters = true
				}
			case "match":
				matches++
				switch judgeMatch(v, product) {
				case matchUnusedTCPPorts:
					ports++
				case matchTCP:
					protos++
				}
			}
		}
	}
	// `meta l4proto tcp` only narrows to TCP: it is fine beside a port match and says nothing
	// alone, so "tcp drop" is not a rule about unused ports.
	r.portsOnly = ports > 0 && matches == ports+protos
	return r
}

const (
	matchOther = iota
	matchUnusedTCPPorts
	matchTCP
)

// hasStatement says whether a set statement carries one of the limiting statements.
func hasStatement(v json.RawMessage) bool {
	var s struct {
		Stmt []map[string]json.RawMessage `json:"stmt"`
	}
	if json.Unmarshal(v, &s) != nil {
		return false
	}
	for _, st := range s.Stmt {
		for name := range st {
			switch name {
			case "limit", "quota", "drop", "reject", "queue":
				return true
			}
		}
	}
	return false
}

// judgeMatch is matchUnusedTCPPorts for `tcp dport <ports>` (and `meta l4proto tcp`, which only
// narrows to TCP) where no port is a product port; anything else is matchOther.
func judgeMatch(v json.RawMessage, product []PortRange) int {
	var m struct {
		Op    string          `json:"op"`
		Left  json.RawMessage `json:"left"`
		Right json.RawMessage `json:"right"`
	}
	if json.Unmarshal(v, &m) != nil || (m.Op != "==" && m.Op != "in") {
		return matchOther
	}
	var l struct {
		Payload *struct {
			Protocol string `json:"protocol"`
			Field    string `json:"field"`
		} `json:"payload"`
		Meta *struct {
			Key string `json:"key"`
		} `json:"meta"`
	}
	if json.Unmarshal(m.Left, &l) != nil {
		return matchOther
	}
	if l.Meta != nil && l.Meta.Key == "l4proto" {
		var s string
		if json.Unmarshal(m.Right, &s) == nil && s == "tcp" {
			return matchTCP
		}
		return matchOther
	}
	if l.Payload == nil || l.Payload.Protocol != "tcp" || l.Payload.Field != "dport" {
		return matchOther
	}
	ranges, ok := portRanges(m.Right)
	if !ok || len(ranges) == 0 {
		return matchOther
	}
	for _, r := range ranges {
		for _, p := range product {
			if r.Lo <= p.Hi && p.Lo <= r.Hi {
				return matchOther
			}
		}
	}
	return matchUnusedTCPPorts
}

// portRanges reads the right side of a port match: a number, {"range":[a,b]} or {"set":[...]} of
// those. A name (a reference to a named set, "@x") is unknown and so not accepted.
func portRanges(raw json.RawMessage) ([]PortRange, bool) {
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
