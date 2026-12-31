package policy

import (
	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/schedule"
)

func NewStack(p1, p2 *blob.Profile, pairLocs []uint64) *Stack {
	st := &Stack{Slots: [2]*blob.Profile{p1, p2}, PairLocs: pairLocs}
	var def blob.Options
	o1, o2 := &def, &def
	if p1 != nil {
		o1 = p1.Options()
	}
	if p2 != nil {
		o2 = p2.Options()
	}
	merged := blob.Merge(o1, o2)
	st.Merged = &merged
	st.eff[0] = merged.Effective()
	st.eff[1] = o1.Effective()
	st.eff[2] = o2.Effective()
	for _, p := range st.Slots {
		if p == nil {
			continue
		}
		h := p.Header()
		st.HasDestGeo = st.HasDestGeo || h.HasDestGeo()
		st.Explicit = st.Explicit || h.Explicit()
		if h.MaxLabels > st.MaxDepth {
			st.MaxDepth = h.MaxLabels
		}
	}
	return st
}

func (st *Stack) active(i int, now int64) bool {
	p := st.Slots[i]
	return p != nil && p.Active(now)
}

func (st *Stack) options(now int64) (*blob.Effective, int) {
	a0, a1 := st.active(0, now), st.active(1, now)
	switch {
	case a0 && a1:
		return &st.eff[0], 2
	case a0:
		return &st.eff[1], 1
	case a1:
		return &st.eff[2], 1
	}
	return &defaultEffective, 0
}

var defaultEffective = (&blob.Options{}).Effective()

type EndpointView struct {
	ID    [16]byte
	Base  *Stack
	Sched *schedule.Schedule

	Windows   []*Stack
	WindowIDs [][16]byte

	Clients map[[16]byte]*Stack
}

func SelectStack(ep *EndpointView, clientHash [16]byte, now int64) (st *Stack, windowID [16]byte) {
	if clientHash != ([16]byte{}) {
		if cs, ok := ep.Clients[clientHash]; ok && cs != nil {
			return cs, windowID
		}
	}
	if ep.Sched != nil {
		if cell := int(ep.Sched.Cell(now)); cell > 0 && cell <= len(ep.Windows) && ep.Windows[cell-1] != nil {
			if cell <= len(ep.WindowIDs) {
				windowID = ep.WindowIDs[cell-1]
			}
			return ep.Windows[cell-1], windowID
		}
	}
	return ep.Base, windowID
}
