package zone

import (
	"net/netip"
	"sort"
)

const MaxNodes = 4

const MaxPairs = MaxNodes * MaxNodes

const HostTTL = 30

const NSTTL = 3600

type NodeID [16]byte

type PairID [16]byte

type Node struct {
	ID        NodeID
	DNSIP     netip.Addr
	Slot      uint8
	Revoked   bool
	Withdrawn bool
}

type Pair struct {
	ID          PairID
	Primary     NodeID
	Fallback    NodeID
	HasFallback bool
}

type Table struct {
	Version uint64
	Nodes   map[NodeID]Node
	Pairs   map[PairID]Pair
	Global  PairID
}

type Local struct {
	Self       NodeID
	PanelStale bool
	PeerDown   map[NodeID]bool
}

func Target(t *Table, pair PairID, l Local) (Node, bool) {
	if t == nil {
		return Node{}, false
	}
	p, ok := t.Pairs[pair]
	if !ok {
		p, ok = t.Pairs[t.Global]
		if !ok {
			return Node{}, false
		}
	}
	primary, ok := t.Nodes[p.Primary]
	if !ok {

		return Node{}, false
	}
	var fallback Node
	hasFallback := false
	if p.HasFallback {
		fallback, hasFallback = t.Nodes[p.Fallback]
	}

	down := func(n Node) bool {
		return n.Revoked || n.Withdrawn || (l.PanelStale && n.ID != l.Self && l.PeerDown[n.ID])
	}
	if !down(primary) {
		return primary, true
	}
	if hasFallback && !down(fallback) {
		return fallback, true
	}

	if hasFallback {
		switch {
		case primary.Revoked != fallback.Revoked:
			if primary.Revoked {
				return fallback, true
			}
			return primary, true
		case primary.Withdrawn != fallback.Withdrawn:
			if primary.Withdrawn {
				return fallback, true
			}
			return primary, true
		}
	}
	return primary, true
}

func NameServers(t *Table) []Node {
	if t == nil {
		return nil
	}
	out := make([]Node, 0, len(t.Nodes))
	for _, n := range t.Nodes {
		if !n.Revoked {
			out = append(out, n)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Slot < out[j].Slot })
	return out
}

func (t *Table) PeerOf(id NodeID) (NodeID, bool) {
	if t == nil {
		return NodeID{}, false
	}
	for _, p := range t.Pairs {
		if !p.HasFallback {
			continue
		}
		switch id {
		case p.Primary:
			return p.Fallback, true
		case p.Fallback:
			return p.Primary, true
		}
	}
	return NodeID{}, false
}
