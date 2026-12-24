package zone

type FlagMap map[NodeID]bool

func (f FlagMap) Take(pushed map[NodeID]bool, member []NodeID) FlagMap {
	in := make(map[NodeID]bool, len(member))
	for _, id := range member {
		in[id] = true
	}
	out := make(FlagMap, len(f)+len(pushed))
	for id, w := range f {
		if in[id] || hasKey(pushed, id) {
			out[id] = w
		}
	}
	for id, w := range pushed {
		out[id] = w
	}
	return out
}

func (f FlagMap) Redelivery(pushed map[NodeID]bool) bool {
	for id, w := range pushed {
		if old, ok := f[id]; ok && old != w {
			return false
		}
	}
	return true
}

func WithFlags(in BuildInput, version uint64, f FlagMap) BuildInput {
	out := in
	out.Version = version
	out.Nodes = make([]BuildNode, len(in.Nodes))
	for i, n := range in.Nodes {
		if id, ok := id16(n.ID); ok {
			n.Withdrawn = f[NodeID(id)]
		}
		out.Nodes[i] = n
	}
	return out
}

func hasKey(m map[NodeID]bool, id NodeID) bool {
	_, ok := m[id]
	return ok
}
