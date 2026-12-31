package xray

// The health that is kept over a restart of the agent alone (6.4, T404-HARD-2). A new agent has
// no probe results, so its first list would call every location down, and dns would show the page
// and cut the answers, although Xray never stopped. What was last published as healthy is
// therefore on record with the process it was said of, and is taken up again only when that very
// process is the one found.

import "maps"

// healthyRec is the exits that the last list called healthy.
type healthyRec struct {
	// Boot and PID name the process of the active slot: a process id alone comes back after a
	// reboot, and a new process has connected to no exit yet.
	Boot  string                `json:"boot"`
	PID   int                   `json:"pid"`
	Exits map[string]keptHealth `json:"exits"` // by config id
}

type keptHealth struct {
	Gen       int    `json:"gen"`
	LatencyMS uint32 `json:"lat"` // as published
}

func (a *healthyRec) equal(b *healthyRec) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Boot == b.Boot && a.PID == b.PID && maps.Equal(a.Exits, b.Exits)
}

// noteHealthy puts what is being published as healthy on record. It is called for every list and
// writes only when the record changes. Exits that are not healthy are not kept: after a restart
// their first pass makes them healthy, as it does today.
func (m *Manager) noteHealthy() {
	var now *healthyRec
	if m.slotUp && m.watch.known && m.watch.pid != 0 {
		exits := map[string]keptHealth{}
		for _, r := range m.st.Running {
			if h := m.hl[r.ID]; h != nil && m.effectiveHealthy(r.ID) {
				exits[r.ID] = keptHealth{Gen: r.Gen, LatencyMS: h.published}
			}
		}
		if len(exits) > 0 {
			now = &healthyRec{Boot: m.opt.BootID(), PID: m.watch.pid, Exits: exits}
		}
	}
	if now.equal(m.st.Healthy) {
		return
	}
	m.st.Healthy = now
	// A disk that already refuses is not asked again for this: the next write that works
	// carries the record, and an older one costs at most three failed probes.
	if !m.stateBad && !m.st.Stale {
		_ = m.saveState()
	}
}

// takeUpHealth starts the exits of k as healthy, after afterRestart, when the slot that was
// adopted runs the very process k was said of. They are probed at once all the same, and three
// failed probes make one unhealthy, as always. Anything that leaves a doubt (another process or
// boot, a unit that could not be read, a slot that was not adopted, another generation) leaves
// the health unknown.
func (m *Manager) takeUpHealth(k *healthyRec) {
	if k == nil || k.PID == 0 || k.Boot == "" || k.Boot != m.opt.BootID() || !m.slotUp || !m.watch.known || m.watch.pid != k.PID {
		return
	}
	for _, r := range m.st.Running {
		e, ok := k.Exits[r.ID]
		if !ok || e.Gen != r.Gen {
			continue
		}
		m.hl[r.ID] = &health{healthy: true, seenPass: true, answered: true,
			smooth: float64(e.LatencyMS), published: e.LatencyMS, pubSet: true}
	}
}
