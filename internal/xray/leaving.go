package xray

import (
	"context"
	"slices"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
)

// A generation that was removed or replaced is not gone because the manager forgot it:
// its handlers, and the credential in them, live in the slot's process until API calls
// take them out or the process ends. Until one of the two is known to have happened it
// is kept in state.json as "leaving", so that a rebuild that fails, a ctl.sock that does
// not answer or a restart of the agent cannot lose it (7.5, removed or disabled).

// leavingRec is one such generation. It holds what its removal and its port need and
// nothing of the fragment: the credential is not written down one more time.
type leavingRec struct {
	ID   string `json:"id"`
	Gen  int    `json:"gen"`
	Port int    `json:"port"`
	Outs int    `json:"outs"`
	// Stateful: `rmo` leaves its device or session up, so only the end of the process takes
	// it out, which is why a removal asks for a new one.
	Stateful bool `json:"stateful,omitempty"`
	WG       bool `json:"wg,omitempty"`
	// Cut: the API has done all it can.
	Cut bool `json:"cut,omitempty"`
	// Unused: added and not kept, so it never served. While its config is still wanted it
	// is no removal, and no slot is restarted for it.
	Unused bool   `json:"unused,omitempty"`
	Slot   string `json:"slot"`
	Boot   string `json:"boot"`
	PID    int    `json:"pid"`
	Since  int64  `json:"since"` // unix nanoseconds
}

const (
	removalForcedText = "a removed exit could not be taken out of the running Xray in time; the process of the slot was ended"
	removalStuckText  = "a removed exit is still in the running Xray: the slot could not be stopped; it is tried again after the same limit"
)

// noteLeaving writes a generation down before anything is done about it: an agent that
// stops in the middle still knows what its slot holds. The caller saves the state.
//
// It reads nothing. A read of the unit is a run of systemctl, which a node in trouble may
// hold for half a minute, and removed exits must not stay in the list behind one for each of
// them: the record gets its process from tieLeaving.
func (m *Manager) noteLeaving(slot string, r runRec) {
	l := leavingRec{ID: r.ID, Gen: r.Gen, Port: r.Port, Outs: r.Outs, Stateful: r.Stateful, WG: hasWireguard(r.Frag),
		Slot: slot, Boot: m.opt.BootID(), Since: m.opt.Now().UnixNano()}
	if i := m.findLeaving(slot, r.ID, r.Gen); i >= 0 {
		m.st.Leaving = slices.Delete(m.st.Leaving, i, i+1)
	}
	m.st.Leaving = append(m.st.Leaving, l)
}

// tieLeaving gives each record that has no process yet the one its slot runs now, with one
// read a slot. It comes after the list is out and before the first call: once a record says
// that the API has done all it can (Cut), only its PID tells that the process has ended since,
// and may have come back from an older file with the handler. A unit that cannot be read
// leaves the PID unknown, which proves no end.
func (m *Manager) tieLeaving(ctx context.Context) {
	seen := map[string]int{}
	for i := range m.st.Leaving {
		l := &m.st.Leaving[i]
		if l.PID != 0 {
			continue
		}
		pid, read := seen[l.Slot]
		if !read {
			if st, err := m.opt.Units.Status(ctx, l.Slot); err == nil {
				pid = st.PID
			}
			seen[l.Slot] = pid
		}
		l.PID = pid
	}
}

// noteUnused is noteLeaving for a generation that was added and is not kept.
func (m *Manager) noteUnused(slot string, r runRec) {
	m.noteLeaving(slot, r)
	m.st.Leaving[len(m.st.Leaving)-1].Unused = true
}

func (m *Manager) findLeaving(slot, id string, gen int) int {
	return slices.IndexFunc(m.st.Leaving, func(l leavingRec) bool { return l.Slot == slot && l.ID == id && l.Gen == gen })
}

// serving reports whether a record names the generation that runs. Its tags are those of the
// live handlers, so no call may be made for it; and a generation was only added under them
// because the recorded handlers were not there (Xray refuses a second tag).
func (m *Manager) serving(l leavingRec) bool {
	r := m.running(l.ID)
	return r != nil && l.Slot == m.st.Slot && r.Gen == l.Gen
}

// takeOut makes the API calls for a noted generation: the rule first, so that no new
// connection is routed to it, then the inbound, and the outbounds of a stateless one. A
// stateful one keeps its outbounds, since `rmo` closes nothing, but loses its route and
// its port at once. done says that every call got through; silent that one got no answer, so
// that a caller with more to remove from the same slot does not wait for each of them.
func (m *Manager) takeOut(ctx context.Context, slot, version, id string, gen int) (done, silent bool) {
	i := m.findLeaving(slot, id, gen)
	if i < 0 {
		return true, false
	}
	l := m.st.Leaving[i]
	if m.serving(l) {
		m.st.Leaving = slices.Delete(m.st.Leaving, i, i+1)
		_ = m.saveState()
		return true, false
	}
	r := runRec{ID: l.ID, Gen: l.Gen, Outs: l.Outs}
	if l.Stateful {
		r.Outs = 0
	}
	if notReached, silent := m.removeHandlers(ctx, slot, version, r); notReached {
		m.retryIn(m.retryDelay())
		return false, silent
	}
	// While the active slot's file could not be written, the call is not the end of it: a
	// process that starts from the older file holds the handler again.
	if l.Stateful || m.st.Stale && slot == m.st.Slot {
		m.st.Leaving[i].Cut = true
	} else {
		m.st.Leaving = slices.Delete(m.st.Leaving, i, i+1)
	}
	_ = m.saveState()
	return true, false
}

// takeOutNoted makes the calls for generations that are already on record, and stops at the
// first call that got no answer: each further one would hold the loop as long for nothing, and
// settleLeaving makes them again.
func (m *Manager) takeOutNoted(ctx context.Context, slot, version string, recs []runRec) {
	for _, r := range recs {
		if _, silent := m.takeOut(ctx, slot, version, r.ID, r.Gen); silent {
			return
		}
	}
}

// becomeRemovals turns the record of an add that was not kept into a removal once its config is
// no longer wanted. Its time starts then: the limit of a removal counts from the removal and not
// from the add, or a config that is disabled later would have the slot started again at once,
// with no rebuild tried.
func (m *Manager) becomeRemovals() {
	changed := false
	for i := range m.st.Leaving {
		l := &m.st.Leaving[i]
		if !l.Unused || m.wanted[l.ID] != nil {
			continue
		}
		l.Unused, l.Since = false, m.opt.Now().UnixNano()
		changed = true
		if l.Stateful && l.Slot == m.st.Slot {
			m.queueRebuild(rbRemove, "") // as for any removed stateful exit
		}
	}
	if changed {
		_ = m.saveState()
	}
}

// removal reports whether the record is of an exit that has to go, and not of a failed add
// of a config that is still wanted.
func (m *Manager) removal(l leavingRec) bool { return !l.Unused || m.wanted[l.ID] == nil }

// removalIn reports whether a removed or replaced exit is still to leave the slot's process.
func (m *Manager) removalIn(slot string) bool {
	return slices.ContainsFunc(m.st.Leaving, func(l leavingRec) bool { return l.Slot == slot && m.removal(l) })
}

// leavingStateful reports whether the active process still holds a stateful generation
// of the config that was taken away: a second one beside it could share its key.
func (m *Manager) leavingStateful(id string) bool {
	return slices.ContainsFunc(m.st.Leaving, func(l leavingRec) bool { return l.ID == id && l.Slot == m.st.Slot && l.Stateful })
}

// forgetGen drops the generation counter of a config that is gone for good. It is kept
// while anything of the config may be in a process, so that a config that is enabled
// again does not meet its own old tags ("existing tag found").
func (m *Manager) forgetGen(id string) {
	if m.wanted[id] != nil || m.running(id) != nil || slices.ContainsFunc(m.st.Leaving, func(l leavingRec) bool { return l.ID == id }) {
		return
	}
	delete(m.st.Gens, id)
}

// startedFresh follows a start by the agent that made a new process, which holds what the slot's
// file says. From a written file that is the running set and nothing else, so nothing that was
// leaving the slot is in it. (A record with no process yet would otherwise be tied to the new
// one, which never had it, and a stateful one would then ask for a rebuild or for another
// restart.) From a file that could not be written the records stay. With nothing in the running
// set the new process is bare: no exit of it is on any list, whatever an older file holds.
func (m *Manager) startedFresh() {
	m.st.Bare = len(m.st.Running) == 0
	if !m.st.Stale {
		var gone []string
		m.st.Leaving = slices.DeleteFunc(m.st.Leaving, func(l leavingRec) bool {
			if l.Slot != m.st.Slot {
				return false
			}
			gone = append(gone, l.ID)
			return true
		})
		for _, id := range gone {
			m.forgetGen(id)
		}
	}
	_ = m.saveState()
}

// sweepLeaving drops the records whose process has ended: a switch, a restart, a crash,
// a stop by the guard or a reboot takes out what the API could not.
func (m *Manager) sweepLeaving(ctx context.Context) {
	boot := m.opt.BootID()
	// One read a slot: a read is a run of systemctl.
	seen := map[string]*UnitStatus{}
	var keep []leavingRec
	var gone []string
	dropped := false
	for _, l := range m.st.Leaving {
		if m.serving(l) {
			dropped = true
			continue
		}
		st, read := seen[l.Slot]
		if !read {
			if s, err := m.opt.Units.Status(ctx, l.Slot); err == nil {
				st = &s
			}
			seen[l.Slot] = st
		}
		// An unreadable unit proves nothing, so the record stays.
		if st != nil {
			ended := l.Boot != boot || !st.Active || st.AutoRestart || (l.PID != 0 && st.PID != l.PID)
			switch {
			case m.st.Stale && l.Slot == m.st.Slot:
				// The slot's file may still name it, so the end of a process takes nothing
				// out for good. A new process is asked once more.
				if !ended {
					l.PID = st.PID
				} else if st.Active && !st.AutoRestart && st.PID != 0 {
					l.Cut, l.PID, l.Boot = false, st.PID, boot
				}
			case ended:
				gone = append(gone, l.ID)
				continue
			default:
				l.PID = st.PID
			}
		}
		keep = append(keep, l)
	}
	m.st.Leaving = keep
	for _, id := range gone {
		m.forgetGen(id)
	}
	if len(gone) > 0 || dropped {
		_ = m.saveState()
	}
}

// takeOutAgain follows a slot file that could be written again: the process that runs may
// have started from the older file, so the calls for the active slot are made once more (a
// tag that is not there is done), and each record is tied to whatever process runs now.
func (m *Manager) takeOutAgain() {
	boot := m.opt.BootID()
	for i := range m.st.Leaving {
		if l := &m.st.Leaving[i]; l.Slot == m.st.Slot {
			l.Cut, l.PID, l.Boot = false, 0, boot
		}
	}
	m.leaveNext = time.Time{}
}

// settleLeaving is the tick's look at what has not left yet: calls that did not get
// through are made again, a stateful removal asks for its rebuild again after one that
// failed (an add that was not kept is no removal: its one rebuild comes from the add itself
// or from the next try, and asking for more would start the idle slot for ever), and past
// RemoveBy the active slot is started again from its file, which holds
// none of them. A slot that is not active needs no limit of its own: it is stopped within
// Drain, and superviseIdle stops it again when that stop fails. None of this waits for the panel
// to be heard: a removal that was made before the agent started again has its limit all the same.
func (m *Manager) settleLeaving(ctx context.Context) {
	if len(m.st.Leaving) == 0 {
		return
	}
	m.sweepLeaving(ctx)
	if !m.guardOn || m.guardLost() || m.socketsMissing() {
		return // the slots are stopped or being stopped
	}
	now := m.opt.Now()
	due := !now.Before(m.leaveNext)
	if due {
		m.leaveNext = now.Add(30 * m.t.Tick)
	}
	overdue, rebuild := false, false
	// Slots whose API left a call of this pass unanswered: every further record would hold the
	// loop for the calls' whole timeout, and the limit below would be looked at that much later.
	mute := map[string]bool{}
	for _, l := range slices.Clone(m.st.Leaving) {
		if !l.Cut && due && !mute[l.Slot] {
			version := m.version
			if d := m.st.Drain; d != nil && d.Slot == l.Slot {
				version = d.Version
			}
			_, silent := m.takeOut(ctx, l.Slot, version, l.ID, l.Gen)
			mute[l.Slot] = silent
		}
		if l.Slot != m.st.Slot || m.findLeaving(l.Slot, l.ID, l.Gen) < 0 {
			continue
		}
		overdue = overdue || m.removal(l) && now.UnixNano()-l.Since >= int64(m.removeBy())
		rebuild = rebuild || l.Stateful && m.removal(l)
	}
	switch {
	case overdue:
		m.restartForRemoval(ctx)
	case rebuild && due && m.rb == nil:
		m.queueRebuild(rbRemove, "")
	}
}

// restartForRemoval is the last resort of a removal that neither the API nor a rebuild
// could make within RemoveBy. It ends the connections of every exit once, and that is
// taken over leaving a removed credential live with no limit.
func (m *Manager) restartForRemoval(ctx context.Context) {
	// A restart that does not take (a refused stop job) is tried again after another limit,
	// not at every tick.
	for i := range m.st.Leaving {
		if m.st.Leaving[i].Slot == m.st.Slot {
			m.st.Leaving[i].Since = m.opt.Now().UnixNano()
		}
	}
	// Without a new file the old one may still name the removed exit: a restart would bring it
	// back, and the end of the process would drop the only record of it.
	wrote := m.writeActive()
	_ = m.saveState()
	if wrote != nil {
		// Said at every limit: the removal is stuck for as long as the file cannot be written.
		m.opt.Alert.Alert(alert.Alert{Code: "xray_slot_file_failed", Detail: slotFileText})
		return
	}
	gone := m.restartSlot(ctx)
	m.sweepLeaving(ctx)
	if !gone {
		// Nothing was restarted and the removed exit is still there: no word of a restart, the
		// rebuild stays queued, and it is said at every limit.
		m.opt.Alert.Alert(alert.Alert{Code: "xray_slot_stop_failed", Detail: removalStuckText})
		return
	}
	m.opt.Alert.Alert(alert.Alert{Code: "xray_removal_forced", Detail: removalForcedText})
	if m.rb != nil && m.rb.reason == rbRemove && !m.rb.isUpgrade() {
		m.dropRebuild() // what it was for has happened; a change merged into it is tried on its own
		m.queueReconcile()
	}
}
