package zone

import "time"

func peers(t *Table) map[NodeID]NodeID {
	m := map[NodeID]NodeID{}
	if t == nil {
		return m
	}
	for _, p := range t.Pairs {
		if p.HasFallback {
			m[p.Primary] = p.Fallback
			m[p.Fallback] = p.Primary
		}
	}
	return m
}

func (e *Evaluator) differing() map[NodeID]bool {
	now, was := peers(e.member), peers(e.last)
	out := map[NodeID]bool{}
	for id := range e.member.Nodes {
		a, aok := now[id]
		b, bok := was[id]
		if aok != bok || a != b {
			out[id] = true
		}
	}
	return out
}

func (e *Evaluator) tickMembership(now time.Time, row Row, out []Output, commit CommitFunc) ([]Output, error) {
	diff := e.differing()
	if len(diff) == 0 {
		return out, nil
	}
	was := peers(e.last)
	cur := peers(e.member)

	var changed []Pair
	touched := map[NodeID]bool{}
	for _, p := range e.member.Pairs {
		if diff[p.Primary] || (p.HasFallback && diff[p.Fallback]) {
			changed = append(changed, p)
			touched[p.Primary] = true
			if p.HasFallback {
				touched[p.Fallback] = true
			}
		}
	}

	var leaving []NodeID
	for id := range diff {
		if _, had := was[id]; had {
			if _, has := cur[id]; !has {
				leaving = append(leaving, id)
				touched[id] = true
			}
		}
	}

	s0 := e.copyCols()
	s1 := copyMap(s0)
	for _, p := range changed {
		if _, had := was[p.Primary]; !had {
			c := s1[p.Primary]
			c.Withdrawn = true
			s1[p.Primary] = c
		}
		for _, id := range pairNodes(p) {
			if e.member.Nodes[id].Revoked {
				c := s1[id]
				c.Withdrawn = true
				s1[id] = c
			}
		}
	}
	s2 := copyMap(s1)
	for _, p := range changed {
		if !p.HasFallback || !s1[p.Primary].Withdrawn || !s1[p.Fallback].Withdrawn {
			continue
		}

		who := p.Fallback
		if e.member.Nodes[p.Fallback].Revoked {
			who = p.Primary
		}
		c := s2[who]
		c.Withdrawn, c.Hold = false, false
		s2[who] = c
	}
	s3 := copyMap(s2)
	inPair := map[NodeID]bool{}
	for _, p := range e.member.Pairs {
		for _, id := range pairNodes(p) {
			inPair[id] = true
		}
	}
	for _, id := range leaving {
		old := was[id]
		if inPair[old] && !s2[old].Withdrawn {
			c := s3[id]
			c.Withdrawn = true
			s3[id] = c
		}
	}

	ev := &Event{Row: row.ID, At: now}

	for _, id := range e.nodeIDs() {
		a, b := s0[id], s3[id]
		switch {
		case !a.Withdrawn && b.Withdrawn:
			ev.Alerts = append(ev.Alerts, Alert{Kind: row.Alert, Node: id, Named: true, Detail: DetailWithdrawn})
		case a.Withdrawn && !b.Withdrawn && a.Hold:
			ev.Alerts = append(ev.Alerts, Alert{Kind: row.Alert, Node: id, Named: true, Detail: DetailClearedHold})
		case a.Withdrawn && !b.Withdrawn:
			ev.Alerts = append(ev.Alerts, Alert{Kind: row.Alert, Node: id, Named: true, Detail: DetailCleared})
		}
	}
	if len(ev.Alerts) == 0 {
		ev.Alerts = append(ev.Alerts, Alert{Kind: row.Alert})
	}
	if err := e.apply(ev, s3, commit); err != nil {
		return out, err
	}

	for k := range e.since {
		if touched[k.node] {
			delete(e.since, k)
		}
	}
	return append(out, Output{Event: ev}), nil
}

func pairNodes(p Pair) []NodeID {
	if p.HasFallback {
		return []NodeID{p.Primary, p.Fallback}
	}
	return []NodeID{p.Primary}
}

func copyMap(m map[NodeID]Columns) map[NodeID]Columns {
	o := make(map[NodeID]Columns, len(m))
	for k, v := range m {
		o[k] = v
	}
	return o
}
