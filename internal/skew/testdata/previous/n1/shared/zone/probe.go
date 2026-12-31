package zone

import "time"

type ProbeState uint8

const (
	ProbeUnknown ProbeState = iota
	ProbeUp
	ProbeDown
)

func (s ProbeState) String() string {
	switch s {
	case ProbeUp:
		return "up"
	case ProbeDown:
		return "down"
	}
	return "unknown"
}

type Probe struct {
	state     ProbeState
	streak    int
	lastPass  bool
	lastRound time.Time
	seen      bool
}

func (p *Probe) Round(now time.Time, pass bool) {
	spec := Inputs()
	if p.seen && spec.ProbeUnknown.Passed(now.Sub(p.lastRound)) {

		*p = Probe{}
	}
	if p.streak > 0 && p.lastPass == pass {
		p.streak++
	} else {
		p.streak, p.lastPass = 1, pass
	}
	if p.streak >= spec.ProbeRounds {
		if pass {
			p.state = ProbeUp
		} else {
			p.state = ProbeDown
		}
	}
	p.lastRound, p.seen = now, true
}

func (p *Probe) State(now time.Time) ProbeState {
	if !p.seen || Inputs().ProbeUnknown.Passed(now.Sub(p.lastRound)) {
		return ProbeUnknown
	}
	return p.state
}

type PeerDownTracker struct {
	down      bool
	runPass   bool
	runStart  time.Time
	lastRound time.Time
	hasRun    bool
}

func (t *PeerDownTracker) Round(now time.Time, pass bool) bool {
	spec := Inputs()

	stalled := t.hasRun && spec.ProbeUnknown.Passed(now.Sub(t.lastRound))
	if !t.hasRun || t.runPass != pass || stalled {
		t.runPass, t.runStart, t.hasRun = pass, now, true
	}
	t.lastRound = now
	run := now.Sub(t.runStart)
	switch {
	case !pass && run >= spec.PeerDownAfter:
		t.down = true
	case pass && run >= spec.PeerUpAfter:
		t.down = false
	}
	return t.down
}

func (t *PeerDownTracker) Down() bool { return t.down }

type PeerDownSet struct {
	by map[NodeID]*PeerDownTracker
}

func (s *PeerDownSet) Round(now time.Time, id NodeID, pass bool) {
	if s.by == nil {
		s.by = map[NodeID]*PeerDownTracker{}
	}
	t := s.by[id]
	if t == nil {
		t = &PeerDownTracker{}
		s.by[id] = t
	}
	t.Round(now, pass)
}

func (s *PeerDownSet) Forget(id NodeID) { delete(s.by, id) }

func (s *PeerDownSet) Snapshot() map[NodeID]bool {
	out := map[NodeID]bool{}
	for id, t := range s.by {
		if t.down {
			out[id] = true
		}
	}
	return out
}

type Columns struct {
	Withdrawn      bool
	Hold           bool
	LastFailbackAt time.Time
	FlapUntil      time.Time
}

func StablePeriod(c Columns, now time.Time) time.Duration {
	spec := Inputs()
	if now.Before(c.FlapUntil) {
		return spec.StableFlapping
	}
	return spec.Stable
}

func Flap(c Columns, now time.Time) (Columns, bool) {
	spec := Inputs()
	if c.LastFailbackAt.IsZero() || now.Sub(c.LastFailbackAt) >= spec.FlapWindow {
		return c, false
	}
	c.FlapUntil = now.Add(spec.FlapFor)
	return c, true
}

func NextVersion(last uint64, now time.Time) uint64 {
	v := last + 1
	if ms := now.UnixMilli(); ms > 0 && uint64(ms) > v {
		v = uint64(ms)
	}
	return v
}

func Advertised(t *Table, inUse []PairID, self NodeID) bool {
	if t == nil {
		return false
	}
	pairs := append([]PairID{t.Global}, inUse...)
	for _, p := range pairs {
		if n, ok := Target(t, p, Local{}); ok && n.ID == self {
			return true
		}
	}
	return false
}

type Drain struct {
	known      bool
	advertised bool
	draining   bool
	since      time.Time
}

func (d *Drain) Applied(now time.Time, t *Table, inUse []PairID, self NodeID) {
	adv := Advertised(t, inUse, self)
	switch {
	case adv:
		d.draining = false
	case d.known && d.advertised && !d.draining:
		d.draining, d.since = true, now
	}
	d.known, d.advertised = true, adv
}

func (d *Drain) Draining() bool { return d.draining }

func (d *Drain) MayClose(now time.Time) bool {
	return d.draining && now.Sub(d.since) >= Inputs().DrainFrom
}

func (d *Drain) Done(now time.Time) bool {
	return d.draining && now.Sub(d.since) >= Inputs().DrainDone
}
