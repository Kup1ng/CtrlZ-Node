package zone

import (
	"errors"
	"sort"
	"time"
)

type PeerEntry struct {
	Node  NodeID
	Known bool
	Down  bool
}

type Report struct {
	Paths      []bool
	Isolated   bool
	AppliedSeq uint64
	Peers      []PeerEntry
}

type View uint8

const (
	ViewNone View = iota
	ViewUp
	ViewDown
)

type Request struct {
	ID          string
	Node        NodeID
	Kind        RequestKind
	RequestedAt time.Time
	Age         time.Duration
}

const (
	ResultDone    = "done"
	ResultRefused = "refused"
	ResultExpired = "expired"
)

type RequestResult struct {
	ID     string
	Result string
	Reason string
}

type Alert struct {
	Kind   string
	Node   NodeID
	Named  bool
	Detail string
}

const (
	DetailWithdrawn   = "withdrawn"
	DetailCleared     = "cleared"
	DetailClearedHold = "cleared_hold"
)

type Event struct {
	Row     string
	At      time.Time
	Changed map[NodeID]Columns
	Stable  map[NodeID]time.Duration
	Alerts  []Alert

	Done *RequestResult

	Membership *Table
}

type Output struct {
	Event   *Event
	Request *RequestResult
}

type CommitFunc func(*Event) error

var ErrNoMembership = errors.New("zone: no membership table")

type notice struct {
	seq uint64
	at  time.Time
}

type tracker struct {
	hbAt    time.Time
	hb      *Report
	probe   Probe
	notices []notice
}

type timerKey struct {
	row  string
	node NodeID
}

type Evaluator struct {
	member    *Table
	last      *Table
	cols      map[NodeID]Columns
	trk       map[NodeID]*tracker
	lastEvent time.Time
	since     map[timerKey]time.Time
	rows      []Row
}

func NewEvaluator(now time.Time, member, last *Table, cols map[NodeID]Columns) (*Evaluator, error) {
	if member == nil {
		return nil, ErrNoMembership
	}
	e := &Evaluator{
		cols:      map[NodeID]Columns{},
		trk:       map[NodeID]*tracker{},
		lastEvent: now,
		since:     map[timerKey]time.Time{},
		rows:      Rows(),
		last:      last,
	}
	for id, c := range cols {
		e.cols[id] = c
	}
	if err := e.SetMembership(now, member); err != nil {
		return nil, err
	}
	return e, nil
}

func (e *Evaluator) SetMembership(now time.Time, t *Table) error {
	if t == nil {

		return ErrNoMembership
	}
	e.member = t
	for id := range t.Nodes {
		if e.trk[id] == nil {
			e.trk[id] = &tracker{hbAt: now}
		}
	}
	for id := range e.trk {
		if _, ok := t.Nodes[id]; !ok {
			delete(e.trk, id)
			delete(e.cols, id)
			for k := range e.since {
				if k.node == id {
					delete(e.since, k)
				}
			}
		}
	}
	return nil
}

func (e *Evaluator) Heartbeat(now time.Time, node NodeID, r Report) {
	if t := e.trk[node]; t != nil {
		t.hbAt = now
		rc := r
		t.hb = &rc
	}
}

func (e *Evaluator) ProbeRound(now time.Time, node NodeID, dotOK, dohOK bool) {
	if t := e.trk[node]; t != nil {
		t.probe.Round(now, dotOK && dohOK)
	}
}

func (e *Evaluator) HeadNotice(now time.Time, node NodeID, seq uint64) {
	t := e.trk[node]
	if t == nil {
		return
	}
	grace := Inputs().HeadNoticeGrace
	var old *notice
	kept := make([]notice, 0, len(t.notices)+1)
	for i := range t.notices {
		n := t.notices[i]
		if grace.Passed(now.Sub(n.at)) {
			if old == nil || n.seq > old.seq {
				c := n
				old = &c
			}
			continue
		}
		kept = append(kept, n)
	}
	if old != nil {
		kept = append([]notice{*old}, kept...)
	}
	t.notices = append(kept, notice{seq: seq, at: now})
}

func (e *Evaluator) Columns(node NodeID) Columns { return e.cols[node] }

func (e *Evaluator) LastTable() *Table { return e.last }

func (e *Evaluator) peer(x NodeID) (NodeID, bool) { return e.member.PeerOf(x) }

func (e *Evaluator) revoked(x NodeID) bool { return e.member.Nodes[x].Revoked }

func (e *Evaluator) hb(now time.Time, x NodeID) bool {
	t := e.trk[x]
	return t != nil && !Inputs().HeartbeatStale.Passed(now.Sub(t.hbAt))
}

func (e *Evaluator) fresh(now time.Time, x NodeID) *Report {
	t := e.trk[x]
	if t == nil || t.hb == nil || Inputs().HeartbeatStale.Passed(now.Sub(t.hbAt)) {
		return nil
	}
	return t.hb
}

func (e *Evaluator) probe(now time.Time, x NodeID) ProbeState {
	if t := e.trk[x]; t != nil {
		return t.probe.State(now)
	}
	return ProbeUnknown
}

func (e *Evaluator) view(now time.Time, x NodeID) View {
	y, ok := e.peer(x)
	if !ok {
		return ViewNone
	}
	t := e.trk[y]
	if t == nil || t.hb == nil || Inputs().ViewStale.Passed(now.Sub(t.hbAt)) {
		return ViewNone
	}
	for _, p := range t.hb.Peers {
		if p.Node == x && p.Known {
			if p.Down {
				return ViewDown
			}
			return ViewUp
		}
	}
	return ViewNone
}

func (e *Evaluator) dead(now time.Time, x NodeID) bool {
	if e.revoked(x) {
		return true
	}
	return (!e.hb(now, x) || e.probe(now, x) == ProbeDown) && e.view(now, x) == ViewDown
}

func (e *Evaluator) rd(now time.Time, x NodeID) bool {
	y, ok := e.peer(x)
	if !ok {
		return false
	}
	rx := e.fresh(now, x)
	if rx == nil || len(rx.Paths) == 0 || anyTrue(rx.Paths) {
		return false
	}
	ry := e.fresh(now, y)
	return ry != nil && anyTrue(ry.Paths)
}

func anyTrue(b []bool) bool {
	for _, v := range b {
		if v {
			return true
		}
	}
	return false
}

func (e *Evaluator) ready(now time.Time, x NodeID) bool {
	return !e.revoked(x) && e.hb(now, x) && e.probe(now, x) == ProbeUp && !e.rd(now, x)
}

func (e *Evaluator) fit(now time.Time, x NodeID) bool {
	if !e.ready(now, x) {
		return false
	}
	r := e.fresh(now, x)
	if r == nil || r.Isolated {
		return false
	}
	grace := Inputs().HeadNoticeGrace
	for _, n := range e.trk[x].notices {
		if grace.Passed(now.Sub(n.at)) && r.AppliedSeq < n.seq {
			return false
		}
	}
	return true
}

func (e *Evaluator) holds(now time.Time, c Cond, x NodeID) bool {
	who := x
	if c.Of == Y {
		y, ok := e.peer(x)
		if !ok {

			return false
		}
		who = y
	}
	var v bool
	switch c.Pred {
	case PredHasPeer:
		_, v = e.peer(who)
	case PredWithdrawn:
		v = e.cols[who].Withdrawn
	case PredHeld:
		v = e.cols[who].Hold
	case PredDead:
		v = e.dead(now, who)
	case PredReady:
		v = e.ready(now, who)
	case PredFit:
		v = e.fit(now, who)
	case PredResolveDown:
		v = e.rd(now, who)
	case PredViewUp:
		v = e.view(now, who) == ViewUp
	}
	return v != c.Not
}

func (e *Evaluator) allHold(now time.Time, cs []Cond, x NodeID) bool {
	for _, c := range cs {
		if !e.holds(now, c, x) {
			return false
		}
	}
	return true
}

func (e *Evaluator) nodeIDs() []NodeID {
	ids := make([]NodeID, 0, len(e.member.Nodes))
	for id := range e.member.Nodes {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return string(ids[i][:]) < string(ids[j][:]) })
	return ids
}

func (e *Evaluator) Tick(now time.Time, reqs []Request, commit CommitFunc) ([]Output, error) {
	var out []Output
	for _, row := range e.rows {
		var err error
		switch row.Kind {
		case RowMembership:
			out, err = e.tickMembership(now, row, out, commit)
		case RowNode:
			out, err = e.tickNodes(now, row, out, commit)
		case RowRequest:
			out, err = e.tickRequests(now, row, reqs, out, commit)
		case RowRefresh:
			out, err = e.tickRefresh(now, row, out, commit)
		}
		if err != nil {
			return out, err
		}
	}
	e.settle(now)
	return out, nil
}

func (e *Evaluator) settle(now time.Time) {
	for _, row := range e.rows {
		if row.Kind != RowNode {
			continue
		}
		for _, x := range e.nodeIDs() {
			key := timerKey{row.ID, x}
			if !e.allHold(now, row.State, x) || !e.allHold(now, row.Inputs, x) {
				delete(e.since, key)
			} else if _, ok := e.since[key]; !ok {
				e.since[key] = now
			}
		}
	}
}

func (e *Evaluator) Start(now time.Time, commit CommitFunc) ([]Output, error) {
	var out []Output
	if len(e.differing()) > 0 {
		return e.tickMembership(now, e.row(F0), out, commit)
	}

	return e.signRefresh(now, e.row(F7), out, commit)
}

func (e *Evaluator) row(id string) Row {
	for _, r := range e.rows {
		if r.ID == id {
			return r
		}
	}
	panic("zone: no row " + id)
}

func (e *Evaluator) apply(ev *Event, newCols map[NodeID]Columns, commit CommitFunc) error {
	ev.Changed = map[NodeID]Columns{}
	for id, c := range newCols {
		if e.cols[id] != c {
			ev.Changed[id] = c
		}
	}
	ev.Membership = e.member
	merged := map[NodeID]Columns{}
	for id, c := range e.cols {
		merged[id] = c
	}
	for id, c := range ev.Changed {
		merged[id] = c
	}
	ev.Stable = map[NodeID]time.Duration{}
	for id, c := range merged {
		if c.Withdrawn {
			ev.Stable[id] = StablePeriod(c, ev.At)
		}
	}
	if commit != nil {
		if err := commit(ev); err != nil {
			return err
		}
	}
	for id, c := range ev.Changed {
		e.cols[id] = c
	}
	e.last = e.member
	e.lastEvent = ev.At
	return nil
}

func (e *Evaluator) copyCols() map[NodeID]Columns {
	m := make(map[NodeID]Columns, len(e.cols))
	for id := range e.member.Nodes {
		m[id] = e.cols[id]
	}
	return m
}

func step(s Step, now time.Time, x, y NodeID, hasY bool, wasWithdrawn map[NodeID]bool, cols map[NodeID]Columns) (flapped bool) {
	who := x
	if s.On == Y {
		if !hasY {
			return false
		}
		who = y
	}
	if s.IfWasWithdrawn && !wasWithdrawn[who] {
		return false
	}
	c := cols[who]
	switch s.Op {
	case OpWithdraw:
		c.Withdrawn = true
		if s.Flap {
			c, flapped = Flap(c, now)
		}
	case OpClearWithdrawal:
		c.Withdrawn = false
	case OpSetHold:
		c.Hold = true
	case OpClearHold:
		c.Hold = false
	case OpSetFailbackAt:
		c.LastFailbackAt = now
	}
	cols[who] = c
	return flapped
}

func (e *Evaluator) runSteps(row Row, now time.Time, x NodeID) (map[NodeID]Columns, []Alert, bool) {
	y, hasY := e.peer(x)
	cols := e.copyCols()
	was := map[NodeID]bool{}
	for id, c := range cols {
		was[id] = c.Withdrawn
	}
	flapped := false
	for _, s := range row.Action {
		if step(s, now, x, y, hasY, was, cols) {
			flapped = true
		}
	}
	var alerts []Alert
	if hasY && e.cols[y].Hold && !cols[y].Hold {
		alerts = append(alerts, Alert{Kind: row.Alert, Node: y, Named: true, Detail: DetailClearedHold})
	}
	return cols, alerts, flapped
}

func (e *Evaluator) tickNodes(now time.Time, row Row, out []Output, commit CommitFunc) ([]Output, error) {
	for _, x := range e.nodeIDs() {
		key := timerKey{row.ID, x}
		if !e.allHold(now, row.State, x) || !e.allHold(now, row.Inputs, x) {
			delete(e.since, key)
			continue
		}
		start, ok := e.since[key]
		if !ok {
			start = now
			e.since[key] = now
		}
		need := time.Duration(row.For.Seconds) * time.Second
		if row.For.Stable {
			need = StablePeriod(e.cols[x], now)
		}
		if now.Sub(start) < need {
			continue
		}
		cols, extra, flapped := e.runSteps(row, now, x)
		ev := &Event{Row: row.ID, At: now}
		ev.Alerts = append(ev.Alerts, Alert{Kind: row.Alert, Node: x, Named: true})
		ev.Alerts = append(ev.Alerts, extra...)
		if flapped {
			ev.Alerts = append(ev.Alerts, Alert{Kind: AlertFlapping, Node: x, Named: true})
		}
		if err := e.apply(ev, cols, commit); err != nil {
			return out, err
		}

		delete(e.since, key)
		out = append(out, Output{Event: ev})
	}
	return out, nil
}

func (e *Evaluator) tickRequests(now time.Time, row Row, reqs []Request, out []Output, commit CommitFunc) ([]Output, error) {
	var mine []Request
	for _, r := range reqs {
		if r.Kind == row.Request {
			mine = append(mine, r)
		}
	}
	sort.SliceStable(mine, func(i, j int) bool {
		if !mine[i].RequestedAt.Equal(mine[j].RequestedAt) {
			return mine[i].RequestedAt.Before(mine[j].RequestedAt)
		}
		return mine[i].ID < mine[j].ID
	})
	for _, r := range mine {
		if Inputs().RequestMaxAge.Passed(r.Age) {
			out = append(out, Output{Request: &RequestResult{ID: r.ID, Result: ResultExpired}})
			continue
		}
		refused := ""
		for _, c := range row.Inputs {
			if !e.holds(now, c, r.Node) {
				refused = c.Reason
				break
			}
		}
		if refused != "" {
			out = append(out, Output{Request: &RequestResult{ID: r.ID, Result: ResultRefused, Reason: refused}})
			continue
		}
		cols, extra, _ := e.runSteps(row, now, r.Node)
		ev := &Event{Row: row.ID, At: now, Done: &RequestResult{ID: r.ID, Result: ResultDone}}
		ev.Alerts = append(ev.Alerts, Alert{Kind: row.Alert, Node: r.Node, Named: true})
		ev.Alerts = append(ev.Alerts, extra...)
		if err := e.apply(ev, cols, commit); err != nil {
			return out, err
		}
		out = append(out, Output{Event: ev})
	}
	return out, nil
}

func (e *Evaluator) tickRefresh(now time.Time, row Row, out []Output, commit CommitFunc) ([]Output, error) {
	if now.Sub(e.lastEvent) < Inputs().RefreshEvery {
		return out, nil
	}
	return e.signRefresh(now, row, out, commit)
}

func (e *Evaluator) signRefresh(now time.Time, row Row, out []Output, commit CommitFunc) ([]Output, error) {
	ev := &Event{Row: row.ID, At: now}
	if err := e.apply(ev, e.copyCols(), commit); err != nil {
		return out, err
	}
	return append(out, Output{Event: ev}), nil
}

func (e *Evaluator) Unmet(now time.Time, rowID string, x NodeID) []Cond {
	row, ok := e.nodeRow(rowID)
	if !ok {
		return nil
	}
	if _, ok := e.member.Nodes[x]; !ok {
		return nil
	}
	var out []Cond
	for _, cs := range [][]Cond{row.State, row.Inputs} {
		for _, c := range cs {
			if !e.holds(now, c, x) {
				out = append(out, c)
			}
		}
	}
	return out
}

func (e *Evaluator) TimerDue(now time.Time, rowID string, x NodeID) (time.Time, bool) {
	row, isNode := e.nodeRow(rowID)
	start, ok := e.since[timerKey{rowID, x}]
	if !isNode || !ok {
		return time.Time{}, false
	}
	need := time.Duration(row.For.Seconds) * time.Second
	if row.For.Stable {
		need = StablePeriod(e.cols[x], now)
	}
	return start.Add(need), true
}

func (e *Evaluator) nodeRow(id string) (Row, bool) {
	for _, r := range e.rows {
		if r.ID == id && r.Kind == RowNode {
			return r, true
		}
	}
	return Row{}, false
}
