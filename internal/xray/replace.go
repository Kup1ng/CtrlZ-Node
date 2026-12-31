package xray

import (
	"context"
	"encoding/json"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
)

// The invariant of the running set (p4b-proxy 7.5): whenever the loop waits, every generation in
// st.Running is in the active process and in the active slot's file. Either may hold more, and
// then a Leaving, Retired or Trial record names it. So a process that systemd starts by itself,
// also from an older file, holds the whole running set, and no restart is ever owed.
//
// The set changes in two ways only: a live change through the API (liveAdd, removeConfigs),
// which writes the file before it counts a generation as running, and replaceSet. While no slot
// may run there is nothing to call and only the record and the files change (dropUnwanted).

// The texts of a change that waits for the node (waiting).
const (
	diskText    = "not applied yet: the node cannot write its files; what runs stays in use and the node tries again by itself"
	owedText    = "not applied yet: the last good settings of this exit have to come back first; the node tries again by itself"
	noWordText  = "not applied yet: the Xray binary or its control service gave the node no answer; what runs stays in use and the node tries again by itself"
	unknownText = "not applied yet: the Xray control service of the node does not know this release of Xray yet; what runs stays in use and the node tries again by itself"
	guardText   = "not applied yet: the firewall guard of the node is off, so nothing is put into Xray until it is back"
	systemdText = "not applied yet: the service manager of the node does not answer; what runs stays in use and the node tries again by itself"
)

// hostFault is the one gate: while it says something, nothing goes in, by no path. It is read
// from what the last write and the last look at the unit found, so nothing has to be cleared when
// the node is well again. Removals never wait for it.
func (m *Manager) hostFault() string {
	switch {
	case m.st.Stale || m.stateBad:
		return diskText
	case m.unread:
		return systemdText
	}
	return ""
}

// waiting is the text of a wanted fragment that does not run and has no word of its own, or "".
// It is worked out when a state is shown and never stored (refreshView). The panel shows the text
// of a state about another fragment to nobody, so a change that only an older one's status speaks
// for is dark without a reason.
func (m *Manager) waiting(c *cfgRec) string {
	r := m.running(c.hex)
	if r != nil && r.Hash == c.hash {
		return ""
	}
	// The panel shows the text of refused and last_good only, so a pending stamp speaks to nobody.
	s := m.status[c.hex]
	said, pending := "", false
	if s != nil && s.hash == c.hash {
		said, pending = s.err, s.kind == kPending
	}
	if said != "" && !pending {
		return ""
	}
	if m.inSearch(c.hex) {
		return "crash_suspect" // the search holds the config, whatever is wanted of it by now
	}
	if !m.guardOn {
		return guardText
	}
	if text := m.hostFault(); text != "" {
		return text
	}
	if _, owed := m.st.Restore[c.hex]; owed {
		return owedText
	}
	// The node's own stamp for a dead API names the cause better than the word about no answer.
	if said == apiSilentText {
		return said
	}
	if m.noWord >= stallsToVerdict {
		if m.unknownRelease {
			return unknownText
		}
		return noWordText
	}
	// Where nothing runs for it, a pending stamp with a reason is shown so that it is read.
	if r == nil {
		return said
	}
	return ""
}

// setBack is what replaceSet takes back when it cannot make the change.
type setBack struct {
	st     []byte // persisted, as state.json holds it
	status map[string]cfgStatus
	holds  map[string]holdRec
	search []searchRec
}

func (m *Manager) snapshot() setBack {
	raw, _ := json.Marshal(&m.st) // the types of state.json: they always marshal
	b := setBack{st: raw, status: map[string]cfgStatus{}, holds: map[string]holdRec{}, search: append([]searchRec(nil), m.searchOut...)}
	for k, v := range m.status {
		b.status[k] = *v
	}
	for k, v := range m.holds {
		b.holds[k] = *v
	}
	return b
}

func (m *Manager) rollback(b setBack) {
	stale := m.st.Stale // what the disk says now, not before
	m.st = persisted{}
	_ = json.Unmarshal(b.st, &m.st)
	m.st.Stale = stale
	m.fillMaps()
	m.status, m.holds, m.searchOut = map[string]*cfgStatus{}, map[string]*holdRec{}, b.search
	for k, v := range b.status {
		m.status[k] = &v
	}
	for k, v := range b.holds {
		m.holds[k] = &v
	}
	_ = m.saveState()
}

// replaceSet changes the running set without a call to the API: for a third end, a step of the
// search, a start that failed twice and the return of a good fragment. decide makes the next set
// in memory and reports whether it did; then the process is ended, the file is written, the set
// is recorded and a new process starts from the file. It changes all or nothing: a disk that
// refuses or a stop that is refused leaves the old set running, with its marks and states as they
// were, and the next end asks again. While the set changes no process runs, so an agent that is
// stopped in between finds a unit that is down and starts it from what is on record.
func (m *Manager) replaceSet(ctx context.Context, decide func() bool) bool {
	m.gaveUp = false
	if m.version == "" || !m.guardOn || m.guardLost() || m.socketsMissing() || m.unread {
		return false
	}
	// The disk is proven before anything is decided on it.
	if m.writeActive() != nil || m.saveState() != nil {
		return false
	}
	back := m.snapshot()
	m.staged = true // decide saves nothing: the set is recorded as a whole, or not at all
	changed := decide()
	m.staged = false
	if m.gaveUp {
		m.rollback(back) // a removal waits: it goes first, and what was decided is asked again
		return false
	}
	if !changed {
		_ = m.saveState()
		return false
	}
	if !m.stopActive(ctx) {
		m.rollback(back)
		return false
	}
	m.st.Retired = nil // the older generations ended with the process
	if m.writeActive() != nil {
		m.rollback(back)
		m.startActive(ctx)
		return false
	}
	_ = m.saveState()
	// The new list goes out before any process can listen again. What the change took out frees
	// its port, and the next add of this same pass may take it (between, then applyOne): under
	// the old list dns would send the location that left into the exit of another one. The
	// states go with it, so that the heartbeat does not call applied what the list has dropped.
	m.refreshView()
	m.publish()
	m.startActive(ctx)
	m.queueReconcile() // what the change left out is tried again
	return true
}

// stopActive ends the process of the active slot and reports whether it is gone. It is gone when
// the stop succeeded, or when the unit can be read and is neither active nor about to be started.
// Anything else may be the same process serving on, so nothing is reset for it and no end is
// counted; the operator is told once.
func (m *Manager) stopActive(ctx context.Context) bool {
	gone := m.opt.Units.Stop(ctx, m.st.Slot) == nil
	if !gone {
		if st, err := m.opt.Units.Status(ctx, m.st.Slot); err == nil {
			gone = !st.Active && !st.AutoRestart
		}
	}
	if !gone && !m.restartStopFailed {
		m.opt.Alert.Alert(alert.Alert{Code: "xray_slot_stop_failed", Detail: "the active Xray slot could not be stopped, so it was not started again"})
	}
	m.restartStopFailed = !gone
	return gone
}

// startActive starts the active slot, whose unit is down, from its file.
func (m *Manager) startActive(ctx context.Context) {
	if m.guardLost() || m.socketsMissing() {
		m.slotUp = false
		return
	}
	if m.opt.Units.Start(ctx, m.st.Slot) != nil {
		// A unit that was stopped is not started by Restart=always, and the hub does not resend
		// an unchanged NodeConfig. slotUp goes now, or a reconcile that runs before the next look
		// would take the slot for up (ensureActive).
		m.slotUp = false
		m.retryIn(m.retryDelay())
	} else {
		m.startedFresh() // the unit held no process, so this start made the one it runs
	}
	if m.guardLost() {
		m.stopSlots(ctx)
	}
	m.rewatch(ctx)
	m.afterRestart()
}
