package hostcheck

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx"
)

// The host filter check (p6-ops 7.5, T-005, SC 8a.11 L13 clause 1). A node must not sit behind a
// packet filter of the host that drops, limits or meters what reaches it: the owner's own
// rules on a provider image (a ufw, an iptables script, a cloud agent) are the usual cause, and
// they break the node in ways the agent cannot see from inside (a rate limit on UDP 53 looks
// like a slow resolver). The agent never removes a rule; it reports the fault `host_filter` and
// writes to the journal where it found the filter.
//
// Only rules the agent can read from `nft -j -t list ruleset` are judged, which on Ubuntu 24.04 is
// every iptables rule too (iptables-nft). The fault is all that leaves the host. The journal line
// names a table, a chain, a hook and a kind of statement, never a rule's ports or addresses.
//
// A rule is left alone when one of its matches proves it cannot touch the node's traffic (see
// scope.go). What cannot be read proves nothing: a named set, an xt match of iptables-nft (a
// multiport list is not printed), a form this code does not know.
//
// -t (terse) leaves out the elements of named sets. The judgement does not read them: it looks
// at chains and rules only, and a match on a named set is "cannot tell", the strict side. The
// set or verdict map written inside a rule (`tcp dport { 22, 80 }`) is part of the rule and
// stays, which the lab test holds against a real nft. It is a help for the usual large ruleset,
// the block list in a set, and not the guarantee: that is the bound of this call (maxRuleset),
// and, past it, the fault for a ruleset that is never read.

// ProductPorts are the ports a node process listens on. A host rule that drops only ports
// that are neither these nor among those Node adds (the owner's rule against an old SSH port,
// say) does not touch the product. 5300 is the two Unbounds on loopback, 20000 to 20255 the
// loopback ports of the Xray slots (p4b-proxy 3), 9444 the pair's link (p4-nodes 4.5). The one
// list serves TCP and UDP: stricter than the UDP listeners need, and simpler.
var ProductPorts = []PortRange{{53, 53}, {80, 80}, {443, 443}, {853, 853}, {5300, 5300}, {9444, 9444}, {20000, 20255}}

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

// HostFilter reads the ruleset and looks for a table that is not the agent's (ownFamily and
// ownTable) filtering in a way the product cannot live with. node is what the rules are held
// against (node.go). found names the first such place and is empty for a clean host. err says why the ruleset is not known (the kernel could
// not be asked, or the answer did not parse): the caller leaves the fault as it was, since a
// busy nft is not evidence either way.
func HostFilter(ctx context.Context, run sysx.Runner, ownFamily, ownTable string, node Node) (found string, err error) {
	rctx, cancel := context.WithTimeout(ctx, nftTimeout)
	defer cancel()
	out, err := sysx.RunLimit(rctx, run, maxRuleset, nil, "nft", "-j", "-t", "list", "ruleset")
	switch {
	case errors.Is(err, sysx.ErrOutputTooLong):
		return "", errors.New("the output of nft is over the bound")
	case err != nil:
		// The runner's error may hold what nft printed, which is rules of the host.
		return "", errors.New("nft failed or did not answer in time")
	}
	return JudgeRuleset(out, ownFamily, ownTable, node)
}

var errNotRuleset = errors.New("the answer of nft did not parse")

// JudgeRuleset is HostFilter on the bytes of `nft -j -t list ruleset`. It is pure, so a test feeds it
// the JSON of a real host.
func JudgeRuleset(js []byte, ownFamily, ownTable string, node Node) (found string, err error) {
	var top struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if json.Unmarshal(js, &top) != nil || top.Nftables == nil {
		return "", errNotRuleset
	}
	type chainKey struct{ fam, table, name string }
	type chain struct {
		kind, hook, policy string
		rules              [][]json.RawMessage
	}
	chains := map[chainKey]*chain{}
	var order []chainKey
	for _, item := range top.Nftables {
		if raw, ok := item["chain"]; ok {
			var c struct {
				Family string `json:"family"`
				Table  string `json:"table"`
				Name   string `json:"name"`
				Type   string `json:"type"`
				Hook   string `json:"hook"`
				Policy string `json:"policy"`
			}
			if json.Unmarshal(raw, &c) != nil {
				return "", errNotRuleset
			}
			k := chainKey{c.Family, c.Table, c.Name}
			chains[k] = &chain{kind: c.Type, hook: c.Hook, policy: c.Policy}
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
				return "", errNotRuleset
			}
			if c := chains[chainKey{r.Family, r.Table, r.Chain}]; c != nil {
				c.rules = append(c.rules, r.Expr)
			}
		}
	}
	for _, k := range order {
		if k.fam == ownFamily && k.table == ownTable {
			continue
		}
		base := chains[k]
		// inbound: the hooks where the destination of a packet of the node's traffic is the node.
		inbound := false
		switch base.hook {
		case "ingress", "prerouting", "input":
			inbound = true
		case "output":
		default:
			continue // not a base chain at a hook that reaches the node's traffic
		}
		where := func(chain, what string) string {
			return fmt.Sprintf("table %s %s chain %s at hook %s: %s", short(k.fam), short(k.table), short(chain), base.hook, what)
		}
		if base.policy == "drop" {
			return where(k.name, "policy drop"), nil
		}
		j := scope{ports: node.outbound(), udp: node.CalledUDP, node: node.Addrs, addrs: node.Addrs, inbound: inbound}
		if inbound {
			j.ports, j.udp = node.inbound(), nil
		}
		// A chain of type nat sees the first packet of a tracked connection alone, never a reply
		// or an answer, so the ports those come to are not the node's here. Docker publishes a
		// container's port with such a rule, often in the ephemeral range. The chains it jumps
		// to are walked in the same scope.
		if base.kind == "nat" {
			if inbound {
				j.ports = ProductPorts
			} else {
				j.ports = node.dials()
			}
		}
		if len(node.Addrs) > 0 {
			j.node = append(slices.Clone(node.Addrs), node.Groups...)
		}
		j.used = slices.Clone(node.Addrs)
		for _, ip := range node.Dialled {
			j.used = append(j.used, netip.PrefixFrom(ip, ip.BitLen()))
		}
		j.resolvers = node.Resolvers
		seen := map[chainKey]bool{} // so that a jump cycle ends
		var walk func(ck chainKey) string
		walk = func(ck chainKey) string {
			cc := chains[ck]
			if cc == nil || seen[ck] {
				return ""
			}
			seen[ck] = true
			// What earlier rules of this chain have let through: neighbour solicitations, router
			// advertisements, and the node's questions to a resolver (here, per chain).
			solicit, advert := false, false
			here := j
			for _, exprs := range cc.rules {
				// An accept is read before the skip below, which takes every rule that filters
				// nothing but the groups, accepts among them.
				s, a := acceptsND(exprs)
				solicit, advert = solicit || s, advert || a
				here.resolvers = here.unanswered(exprs)
				if solicit && here.onlyGroups(exprs, advert) {
					continue
				}
				what, targets := here.rule(exprs)
				if what != "" {
					return where(ck.name, what)
				}
				for _, t := range targets {
					if f := walk(chainKey{ck.fam, ck.table, t}); f != "" {
						return f
					}
				}
			}
			return ""
		}
		if f := walk(k); f != "" {
			return f, nil
		}
	}
	return "", nil
}

// short bounds a name the host chose before it goes into a log line.
func short(s string) string {
	if len(s) > 64 {
		return s[:64]
	}
	return s
}
