package xray

import (
	"context"
	"os"
	"slices"
	"sort"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

const (
	kPending  = hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_PENDING
	kApplied  = hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_APPLIED
	kRefused  = hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_REFUSED
	kLastGood = hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_LAST_GOOD
)

func (m *Manager) poll() time.Duration {
	if d := m.t.Tick / 4; d > 0 {
		return d
	}
	return time.Millisecond
}

// sleep waits d or until ctx ends, and reports whether the wait ran to its end.
func (m *Manager) sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return !m.guardLost()
	}
}

// reconcile brings the running set to the wanted one, one config at a time (7.5).
func (m *Manager) reconcile(ctx context.Context) {
	if !m.guardOn {
		return // both slots are down; syncGuard starts them again and reconciles
	}
	if m.socketsMissing() {
		m.refuseNoSockets()
		return
	}
	// Noted before anything writes: what was behind here, or fails later in the pass, holds for
	// the whole pass (goodFirst), also when a later write works.
	m.unwritten = m.st.Stale
	m.ensureActive(ctx)
	m.fillLegacyDebts()
	// st.BaseSig is the base the running process was rendered from, kept in state.json
	// because the slots outlive the agent: a node address that changed while the agent
	// was down is a change of the base like any other (7.5 step 5). A signature is asked
	// for once per run of the agent, so a rebuild that is refused does not start again
	// at every tick.
	switch cur := m.baseSignature(); {
	case m.st.BaseSig == "":
		m.st.BaseSig = cur
	case cur != m.st.BaseSig && cur != m.baseTried && m.slotUp:
		m.baseTried = cur
		m.queueRebuild(rbBase, "")
	}
	m.becomeRemovals()
	// Removed or disabled, all of them in one go (removeConfigs).
	var removed []string
	for _, r := range m.st.Running {
		if _, ok := m.wanted[r.ID]; !ok {
			removed = append(removed, r.ID)
		}
	}
	// A config that only an older generation or the draining slot still carries (a rebuild
	// that left it out, a search that took it out) goes from there too (7.5, removed or
	// disabled): its credential must not stay for the rest of a drain.
	for _, id := range m.onlyInOldSlots() {
		if _, ok := m.wanted[id]; !ok && m.running(id) == nil {
			removed = append(removed, id)
		}
	}
	m.removeConfigs(ctx, removed, false)
	// After the removals: a restore is a test by the ctl and a restart of the slot, and no
	// removed exit waits in the list behind either.
	m.retestRestored(ctx)
	for id := range m.status {
		if _, ok := m.wanted[id]; !ok && m.running(id) == nil {
			delete(m.status, id)
			delete(m.st.Crashed, id)
			m.forgive(id)
			m.deleteGood(id)
		}
	}
	for id := range m.st.Crashed {
		if _, ok := m.wanted[id]; !ok {
			delete(m.st.Crashed, id)
		}
	}
	// A removal, or an edit of the fragment or of its list, ends the hold. An edit that goes
	// back to the held fragment later is a new one, and tried at once.
	for id, h := range m.holds {
		if c := m.wanted[id]; c == nil || c.hash != h.hash || c.acc != h.acc {
			delete(m.holds, id)
		}
	}
	m.freeOrphanHolds()
	// Before any change is looked at: one that is held or refused must not hold the move back.
	m.followPlaces()
	for _, id := range m.order {
		c := m.wanted[id]
		if !m.toApply(c) {
			continue
		}
		if m.guardLost() {
			return
		}
		// What the look below sees can change what is true of this very config: a third end
		// puts its good fragment back or leaves it owed, a search takes it out. So the config
		// is looked at again, and nothing is added on what held before: a held change would go
		// in with no running exit to answer against, and stay.
		m.between(ctx)
		if !m.toApply(c) {
			continue
		}
		m.applyOne(ctx, c)
		if _, owed := m.st.Restore[id]; owed && m.running(id) != nil {
			// An edit that runs takes the place of the good fragment the debt was for.
			m.forgive(id)
		}
	}
	_ = m.saveState()
	m.runRebuild(ctx)
}

// toApply reports whether this pass has to apply the wanted fragment of a config. Where it has
// not, it leaves the config showing what holds. The answer lasts only until the next look at the
// process (between).
func (m *Manager) toApply(c *cfgRec) bool {
	id := c.hex
	if mark := m.st.Crashed[id]; mark != "" {
		if mark == c.hash {
			// Nothing renders a marked hash (7.5 step 4); the admin sees why.
			// Restamped unless the status already is a verdict for this fragment under this
			// list: the mark is by hash alone, so an edit of the list only (never tried, since
			// nothing renders a marked hash) must not keep showing an earlier applied (XD r1-1).
			// A pending status is the verdict owed by the binary (putBack stamps it while the good
			// fragment waits); restamping it refused would show an edit as refused before anything
			// judged it (XD r2-1). It is kept only while a restore verdict is owed for this
			// config: nothing renders a marked hash, so once the debt is gone (forgiven by
			// retestRestored, or a rebuild stamped pending on a marked hash) no path would turn
			// it into a verdict and the admin would never be told it crashed (XD r3-1).
			_, owed := m.st.Restore[id]
			if s := m.status[id]; s == nil || s.hash != c.hash || s.acc != c.acc || (s.kind != kRefused && s.kind != kLastGood && !(s.kind == kPending && owed)) {
				kind := kRefused
				if m.running(id) != nil {
					kind = kLastGood
				}
				m.setStatus(id, kind, "crashed", c.hash)
			}
			return false
		}
		delete(m.st.Crashed, id) // another fragment ends the mark
	}
	if m.inSearch(id) {
		// Also one that was disabled and enabled again while the search holds it: the disable
		// took its status, and a wanted config always shows one (7.5).
		if m.status[id] == nil {
			m.showStatus(id, kRefused, "crash_suspect", c.hash)
		}
		return false
	}
	// A held change always says why it is not in: a path that took the exit from under it,
	// or restored it, or took the status away, leaves nothing else that would.
	m.showHeld(c)
	if m.running(id) == nil && m.goodFirst(c) {
		// The config's good fragment waits for a verdict of the binary, and the pass that
		// asked has just been told there is none. Neither the fragment that stopped the
		// start nor a held change goes in ahead of it: with a ctl that comes back in the
		// middle of this pass it would be tested and run first, and the next pass would
		// drop the debt as "put back by another path". A pass that finds the ctl working
		// restores the good fragment before this is reached (retestRestored). Another
		// edit does not wait for the ctl, since nothing has judged it, but it does wait
		// while the slot's file cannot be written; until then it shows as pending.
		if s := m.status[id]; s == nil || s.hash != c.hash || s.acc != c.acc {
			m.setStatus(id, kPending, "", c.hash)
		}
		return false
	}
	if r := m.running(id); r != nil && r.Hash == c.hash {
		if accKey(r.Accepted) != c.acc && !m.acceptNewList(r, c) {
			// The admin changed the accepted list of the fragment that runs, and the
			// list no longer makes it valid: it is judged like an edit, and the running
			// generation stays as last_good (B5 r3-3).
			return !m.waitsForAdmin(c)
		}
		if s := m.status[id]; s == nil || s.hash != c.hash || s.acc != c.acc || s.kind != kApplied {
			m.setStatus(id, kApplied, "", c.hash)
		}
		return false
	}
	if m.waitsForAdmin(c) {
		// Refused for this very fragment (waits for the admin), or held until its next try.
		// retryAt is one timer: every pass names the later ones again.
		if h := m.held(c); h != nil {
			if !h.onDeath {
				m.retryBy(h.until)
			}
		} else if s := m.status[id]; s != nil && !s.retryAt.IsZero() {
			m.retryBy(s.retryAt)
		}
		return false
	}
	return true
}

// followPlaces gives every running generation the location and the priority of its wanted
// config, whatever fragment it runs. Neither is part of the fragment, so a change of either
// takes effect also while an edit of the fragment is held, refused or waiting for a rebuild:
// the running record, the list dns reads, the heartbeat and the good file follow, or the old
// location keeps serving the exit and the new one stays empty.
func (m *Manager) followPlaces() {
	moved := false
	for i := range m.st.Running {
		r := &m.st.Running[i]
		c := m.wanted[r.ID]
		if c == nil || r.Location == c.Location && r.Priority == c.Priority {
			continue
		}
		r.Location, r.Priority = c.Location, c.Priority
		moved = true
		// Also when the good file holds an older fragment than the one that runs: a restore of
		// it must not put the exit back where it was.
		if g, ok := m.readGood(r.ID); ok {
			g.Location, g.Priority = c.Location, c.Priority
			m.saveGood(r.ID, g)
		}
	}
	if moved {
		_ = m.saveState()
		m.publish()
	}
}

// ensureActive starts the active slot from its file when it is not up (7.5 end).
// retryIn asks the loop to look again at what a transient failure left undone (the
// control socket not up yet, a start that failed, no release installed yet): without
// it only the next NodeConfig would, and the hub does not resend an unchanged one.
func (m *Manager) retryIn(d time.Duration) {
	t := m.opt.Now().Add(d)
	if m.retryAt.IsZero() || t.Before(m.retryAt) {
		m.retryAt = t
	}
}

// retryDelay is the short wait before a transient failure is tried again.
func (m *Manager) retryDelay() time.Duration { return 10 * m.t.Tick }

// waitsForAdmin is a refusal that stays until the fragment changes: the config's
// status is for this very fragment and says refused or last_good, unless it was
// marked to be tried again (rbFail). A change that is held (an exit that did not
// answer) waits for its next try only.
func (m *Manager) waitsForAdmin(c *cfgRec) bool {
	if h := m.held(c); h != nil {
		return h.onDeath || m.opt.Now().Before(h.until)
	}
	s := m.status[c.hex]
	if s == nil || s.hash != c.hash || s.acc != c.acc || (s.kind != kRefused && s.kind != kLastGood) {
		return false
	}
	return s.retryAt.IsZero() || m.opt.Now().Before(s.retryAt)
}

// between is what the loop looks at between two configs of a long reconcile: a first
// import of 64 configs takes minutes (5 s of trial each), and an end of the process,
// a hang or the end of a drain must not wait for all of it. It touches no config.
func (m *Manager) between(ctx context.Context) {
	if !m.guardOn || m.guardLost() {
		return
	}
	now := m.opt.Now()
	m.supervise(ctx)
	m.expireRetired(ctx, now)
	m.superviseDrain(ctx, now)
	m.hangCheck(ctx, now)
	m.settleLeaving(ctx)
}

// ensureActive starts the active slot from its file when it is not up (7.5 end).
func (m *Manager) ensureActive(ctx context.Context) {
	if m.slotUp || !m.guardOn || m.guardLost() || m.socketsMissing() {
		return
	}
	if m.version == "" {
		m.version = m.st.Version
	}
	if m.version == "" {
		m.version = m.lowestAllowed()
	}
	if m.version == "" {
		m.retryIn(m.retryDelay())
		return // no release is installed yet: nothing can run
	}
	if m.st.Version != m.version {
		m.st.Version = m.version
	}
	if err := m.writeActive(); err != nil {
		m.retryIn(m.retryDelay())
		return
	}
	before, berr := m.opt.Units.Status(ctx, m.st.Slot)
	if m.opt.Units.Start(ctx, m.st.Slot) != nil {
		m.retryIn(m.retryDelay())
		return
	}
	// A start of a unit that is up does nothing, and the slot can be up with slotUp false (not
	// adopted while the count failed, a refused stop). Only a new process has read the file
	// written just now; for one that may be older, what was owed stays owed and the base it was
	// rendered from stays on record.
	fresh := berr == nil && (!before.Active || before.AutoRestart)
	if fresh {
		m.startedFresh()
	}
	if m.guardLost() {
		// The guard went off between the check and the start: the watcher's stop came
		// first, so this start would leave a slot up with no guard.
		m.stopSlots(ctx)
		return
	}
	if fresh {
		m.st.BaseSig = m.baseSignature()
	}
	m.rewatch(ctx)
	m.afterRestart()
	m.slotUp = m.waitUp(ctx, m.st.Slot, m.t.StartWait)
}

func (m *Manager) writeSlotFiles(slot, version string, running []runRec) error {
	cfg, err := slotConfig(m.base(slot), running)
	if err != nil {
		return err
	}
	if err := writeFile(m.opt.Layout.SlotJSON(slot), cfg, 0o640); err != nil {
		return err
	}
	// The records say that a written file names them: a process that systemd starts holds only
	// those (putBack).
	for i := range running {
		running[i].Filed = true
	}
	return writeFile(m.opt.Layout.SlotVersion(slot), []byte(version+"\n"), 0o644)
}

// slotFileText is the detail of xray_slot_file_failed.
const slotFileText = "the file of the active Xray slot could not be written; the older file may still name a removed exit, so it is written again until that works"

// writeActive writes the file the active slot starts from. A write that fails leaves an
// older file there that may still name a removed exit, which a restart of Xray would bring
// back, so it is remembered (persisted.Stale) until a write works.
func (m *Manager) writeActive() error {
	m.unstopped = 0 // a process seen before this write says nothing about the new file
	err := m.writeSlotFiles(m.st.Slot, m.version, m.st.Running)
	switch {
	case err != nil:
		if !m.st.Stale {
			m.opt.Alert.Alert(alert.Alert{Code: "xray_slot_file_failed", Detail: slotFileText})
		}
		m.st.Stale, m.unwritten = true, true
	case m.st.Stale:
		m.st.Stale = false
		m.takeOutAgain()
	}
	return err
}

// rewriteStale is the tick's next try at a slot file that could not be written, and at the
// restart that waited for one that could (rewriteAndRestart). It waits for a NodeConfig: a
// file written without one would lack the node addresses of the base. A restart that does not
// take (a refused stop job) is paced, or every tick would reset the health of every exit.
func (m *Manager) rewriteStale(ctx context.Context) {
	now := m.opt.Now()
	owed := m.st.RestartOwed && m.guardOn && !m.guardLost() && !m.socketsMissing() && !now.Before(m.owedNext)
	if !m.st.Stale && !owed || m.cur == nil || m.version == "" || m.writeActive() != nil {
		return
	}
	if owed {
		m.owedNext = now.Add(m.retryDelay())
		m.restartSlot(ctx)
	}
	_ = m.saveState()
}

// waitUp waits until the slot answers a SOCKS greeting on `direct`.
func (m *Manager) waitUp(ctx context.Context, slot string, d time.Duration) bool {
	deadline := m.opt.Now().Add(d)
	for {
		if m.opt.Prober.Greet(ctx, socksAddr(slot, DirectPort)) {
			return true
		}
		if ctx.Err() != nil || !m.opt.Now().Before(deadline) || m.guardLost() {
			return false
		}
		m.sleep(ctx, m.poll())
	}
}

// rewatch takes the process of the active slot as the baseline for end detection.
func (m *Manager) rewatch(ctx context.Context) {
	m.death = nil
	if st, err := m.opt.Units.Status(ctx, m.st.Slot); err == nil {
		m.watch = watchState{pid: st.PID, restarts: st.Restarts, known: true}
	}
}

// afterRestart: a process that comes up from its file holds the running set and
// nothing else, with no health yet. Every config is probed at once (6.4).
func (m *Manager) afterRestart() {
	m.silentAdds = 0
	now := m.opt.Now()
	for _, r := range m.st.Running {
		h := m.hl[r.ID]
		if h == nil {
			h = &health{}
			m.hl[r.ID] = h
		}
		h.reset()
		m.nextPr[r.ID] = now
	}
}

// applyOne is steps 1 to 3 of 7.5 for one config.
func (m *Manager) applyOne(ctx context.Context, c *cfgRec) {
	old := m.running(c.hex)
	tbl, known := m.table()
	if !known {
		m.refuse(c, old, "this release has no allow list in the agent")
		return
	}
	res := tbl.Check(c.Fragment, c.Accepted)
	if !res.OK() {
		m.refuse(c, old, issueText(res))
		return
	}
	stateful := tbl.Stateful(c.Fragment)
	if old != nil && (stateful || old.Stateful) || m.rb != nil || m.leavingStateful(c.hex) {
		// The change of a stateful config, and any change while a rebuild is queued,
		// goes through the idle slot (step 5). So does a config whose removed stateful
		// generation is still in the process: a second device with its key must not join it.
		// A change that is tried again keeps the reason it shows until there is a verdict.
		retry := m.held(c) != nil
		if !retry && !m.saysAPISilent(c) {
			m.setStatus(c.hex, kPending, "", c.hash)
		}
		// A held change needs an answer of its own, so it is tried alone first also while
		// the generation in use is down.
		probeFirst := retry && (m.rb == nil || m.rb.probeFirst)
		m.queueRebuild(rbAdd, "")
		m.rb.probeFirst = probeFirst
		return
	}
	port := m.freePort()
	if port == 0 {
		m.refuse(c, old, "no free port")
		return
	}
	rec := runRec{ID: c.hex, Gen: m.st.Gens[c.hex] + 1, Port: port, Outs: len(outboundsOf(res.Normalized)),
		Hash: c.hash, Frag: res.Normalized, Location: c.Location, Priority: c.Priority, Stateful: stateful, Accepted: c.Accepted}
	cfg, err := slotConfig(m.base(m.st.Slot), []runRec{rec})
	if err != nil {
		m.refuse(c, old, "the fragment could not be rendered")
		return
	}
	if err := m.testConfig(ctx, m.version, cfg); err != nil {
		if !binaryRefused(err) {
			// ctrlz-xrayctl is not answering: nothing was judged about the fragment, so it
			// is tried again soon and not left for the admin to edit.
			m.pendingAgain(c)
			return
		}
		m.refuse(c, old, errText(err, c.Fragment))
		return
	}
	m.liveAdd(ctx, c, rec, old)
}

// apiSilentText is what a config shows while the node replaces a process whose API is dead.
const apiSilentText = "not applied yet: the API of the running Xray does not answer; the node starts a new process and tries again"

func (m *Manager) saysAPISilent(c *cfgRec) bool {
	s := m.status[c.hex]
	return s != nil && s.kind == kPending && s.err == apiSilentText && s.hash == c.hash && s.acc == c.acc
}

// apiDidNotAnswer counts the adds in a row that the active slot's API did not answer. One says
// nothing, but a process whose API stays dead while its SOCKS side still answers passes every
// greeting and takes no change at all, so after a few a fresh process is asked for, with no
// refusal: nothing has judged the fragment (7.5 step 5).
func (m *Manager) apiDidNotAnswer(c *cfgRec) {
	if m.silentAdds++; m.silentAdds < stallsToVerdict {
		return
	}
	m.queueRebuild(rbAPI, "")
	// A held change keeps its status: a new one would end the hold.
	if m.held(c) == nil {
		m.setStatus(c.hex, kPending, apiSilentText, c.hash)
	}
}

// pendingAgain leaves a config that has no state yet pending and asks the loop to
// try it again soon.
func (m *Manager) pendingAgain(c *cfgRec) {
	if m.status[c.hex] == nil {
		m.setStatus(c.hex, kPending, "", c.hash)
	}
	m.retryIn(m.retryDelay())
}

func (m *Manager) refuse(c *cfgRec, old *runRec, text string) {
	if old != nil {
		m.setStatus(c.hex, kLastGood, text, c.hash)
		return
	}
	m.setStatus(c.hex, kRefused, text, c.hash)
}

func (m *Manager) freePort() int {
	used := map[int]bool{}
	// Xray sets SO_REUSEPORT on every listener: a port whose old inbound may still be open would
	// bind a second time and the kernel would share the new exit's users with the old one.
	for _, l := range m.st.Leaving {
		if l.Slot == m.st.Slot {
			used[l.Port] = true
		}
	}
	for _, r := range m.st.Running {
		used[r.Port] = true
	}
	for _, r := range m.st.Retired {
		used[r.Rec.Port] = true
	}
	if t := m.st.Trial; t != nil {
		used[t.Rec.Port] = true
	}
	for p := FirstPort; p <= LastPort; p++ {
		if !used[p] {
			return p
		}
	}
	return 0
}

// processEnded tells whether the slot's process is not the one that was looked at
// before: it ended (a restart or the wait before it), or the unit is not active.
func processEnded(before, after UnitStatus) bool {
	return !after.Active || after.AutoRestart || after.PID != before.PID || after.Restarts != before.Restarts
}

// liveAdd is steps 2 and 3: write the trial record, add through the API, probe, and
// require that the same process runs on after TrialWait.
func (m *Manager) liveAdd(ctx context.Context, c *cfgRec, rec runRec, old *runRec) {
	slot, ver := m.st.Slot, m.version
	held := m.held(c) != nil
	st, err := m.opt.Units.Status(ctx, slot)
	if err != nil {
		m.pendingAgain(c)
		return
	}
	// The trial needs a process that is the one the loop is watching and is not between two
	// lives: a start that finds the slot in auto-restart, or a new pid that supervise has
	// not taken in yet, would take that end as this config's own and lose the real one
	// (7.5 step 4; B5 r2-4). The config stays pending and supervise attributes the end.
	if !st.Active || st.AutoRestart || st.PID == 0 || !m.watch.known || st.PID != m.watch.pid || st.Restarts != m.watch.restarts || m.death != nil || !m.slotUp {
		m.pendingAgain(c)
		return
	}
	m.st.Trial = &trialRec{Rec: rec, Boot: m.opt.BootID(), PID: st.PID}
	_ = m.saveState()
	ado, adr, adi, err := addCalls(m.base(slot), rec)
	if err == nil {
		err = m.ctlDo(ctx, ver, slot, sock.OpAddOut, nil, ado)
	}
	if err == nil {
		err = m.ctlDo(ctx, ver, slot, sock.OpAddRules, nil, adr)
	}
	if err == nil {
		err = m.ctlDo(ctx, ver, slot, sock.OpAddIn, nil, adi)
	}
	if err != nil {
		if m.guardLost() {
			m.endTrial() // the slot was stopped under it: nothing was judged
			return
		}
		// The call may have failed because the fragment killed the process while it was
		// built into a handler, which is exactly what a trial is for.
		after, serr := m.opt.Units.Status(ctx, slot)
		if m.guardLost() {
			m.endTrial() // the stop that ended it was the guard's, not the fragment's
			return
		}
		if serr == nil && processEnded(st, after) {
			m.trialCrashed(ctx, c, rec, old)
			return
		}
		// An API error while the process runs: undo what went in, keep the config out
		// until it changes, and rebuild (step 5).
		m.discard(ctx, slot, ver, rec)
		m.st.Trial = nil
		if !binaryRefused(err) || apiUnanswered(err) {
			// ctl.sock or the slot's API did not answer: that says nothing about this fragment.
			_ = m.saveState()
			m.pendingAgain(c)
			if apiUnanswered(err) {
				m.apiDidNotAnswer(c)
			}
			return
		}
		m.refuse(c, old, errText(err, c.Fragment))
		m.queueRebuild(rbAPI, "")
		_ = m.saveState()
		return
	}
	m.silentAdds = 0
	lat, ok := m.opt.Prober.Probe(ctx, socksAddr(slot, rec.Port), m.probeURLs())
	if !m.sleep(ctx, m.t.TrialWait) {
		if ctx.Err() == nil {
			m.endTrial() // the guard went off: the slots are stopped, the file never held it
		}
		return // the agent is stopping; the trial record is what the next start reads
	}
	after, serr := m.opt.Units.Status(ctx, slot)
	if m.guardLost() {
		m.endTrial() // read after the unit, see the same check in runRebuild
		return
	}
	if serr != nil {
		m.discard(ctx, slot, ver, rec)
		m.st.Trial = nil
		_ = m.saveState()
		m.pendingAgain(c)
		return
	}
	if processEnded(st, after) {
		m.trialCrashed(ctx, c, rec, old)
		return
	}
	// A generation that is not known to be down is only replaced by one that answers, and a
	// held change only by its own answer in any case (mustAnswer).
	protect := old != nil && old.Hash != rec.Hash && (held || !m.knownDown(c.hex))
	if protect && !ok {
		// Once more, after the trial's wait: one lost probe must not cost the change its turn.
		lat, ok = m.opt.Prober.Probe(ctx, socksAddr(slot, rec.Port), m.probeURLs())
		after, serr = m.opt.Units.Status(ctx, slot)
		if m.guardLost() {
			m.endTrial()
			return
		}
		if serr == nil && processEnded(st, after) {
			m.trialCrashed(ctx, c, rec, old) // still the trial: it ended under this probe
			return
		}
	}
	if protect && !ok {
		m.discard(ctx, slot, ver, rec)
		m.st.Trial = nil
		m.hold(c, kLastGood, notAnsweringText)
		_ = m.saveState()
		return
	}
	// Passed: the slot's file is rewritten with the running set, so that a restart of
	// Xray comes up with it (step 3).
	if old != nil {
		m.st.Retired = append(m.st.Retired, retiredRec{Rec: *old, Until: m.opt.Now().Add(m.t.Drain).UnixNano()})
		m.dropRunning(c.hex)
	}
	m.st.Running = append(m.st.Running, rec)
	m.st.Gens[c.hex] = rec.Gen
	m.st.Trial = nil
	_ = m.writeActive() // a failure is remembered and written again by the tick
	h := &health{}
	h.observe(ok, lat)
	m.hl[c.hex] = h
	m.nextPr[c.hex] = m.opt.Now().Add(m.spread(c.hex))
	m.setStatus(c.hex, kApplied, "", c.hash)
	_ = m.saveState()
	m.publish()
}

// discard takes out a generation that was added and is not kept, as for any failed add.
// Of a stateful one only the rule and the inbound can go: `rmo` would drop the only handle
// on its device or session, which stays up with its key. Its record stays, so that the next
// try goes through the idle slot and a removal of the config replaces the process. While its
// record stays, its tags and port stay reserved, so the next try takes others.
func (m *Manager) discard(ctx context.Context, slot, version string, rec runRec) {
	m.noteUnused(slot, rec)
	m.tieLeaving(ctx)
	_ = m.saveState()
	m.takeOut(ctx, slot, version, rec.ID, rec.Gen)
	// While a record names these tags no generation may get them again: the calls for the
	// record would take the next one out of Xray while it serves. It stays when a call did
	// not get through, for a stateful one, and while the slot file cannot be written.
	if m.findLeaving(slot, rec.ID, rec.Gen) >= 0 {
		m.st.Gens[rec.ID] = rec.Gen
	}
}

// endTrial drops a trial that a stopped slot cut short.
func (m *Manager) endTrial() {
	m.st.Trial = nil
	_ = m.saveState()
}

// trialCrashed: the process ended while a config was on trial. The hash is marked,
// and systemd starts the slot from its file, which never held the config. The end is
// the trial's alone: the new process becomes the baseline of end detection, so the
// same death is not counted again as an end outside a trial (7.5 step 4).
func (m *Manager) trialCrashed(ctx context.Context, c *cfgRec, rec runRec, old *runRec) {
	m.st.Crashed[c.hex] = rec.Hash
	m.st.Trial = nil
	if old != nil {
		m.setStatus(c.hex, kLastGood, "crashed", c.hash)
	} else {
		m.setStatus(c.hex, kRefused, "crashed", c.hash)
	}
	_ = m.saveState()
	m.settleRestart(ctx)
}

// oweIfStale follows a process that systemd started by itself: it holds what the slot's file
// says, and a file that could not be written says something else than state.json does, so one
// restart from a written file is owed (rewriteStale).
func (m *Manager) oweIfStale() {
	if m.st.Stale {
		m.st.RestartOwed = true
		_ = m.saveState()
	}
}

// settleRestart waits for systemd to bring the active slot back and takes the new
// process as the baseline of end detection.
func (m *Manager) settleRestart(ctx context.Context) {
	deadline := m.opt.Now().Add(m.t.StartWait)
	for {
		st, err := m.opt.Units.Status(ctx, m.st.Slot)
		if err == nil && st.Active && !st.AutoRestart && st.PID != 0 {
			break
		}
		if ctx.Err() != nil || !m.opt.Now().Before(deadline) || m.guardLost() {
			break
		}
		m.sleep(ctx, m.poll())
	}
	m.rewatch(ctx)
	m.oweIfStale() // supervise will not see this end
	m.afterRestart()
}

// removeHandlers takes one generation out of a slot, rule first so no new
// connection is routed to it, then the inbound, then the outbounds. A tag that is not there
// is done: `rmrules` and `rmo` of an unknown tag exit 0, and `rmi` exits 1 with its own words
// (B0 E05). Every other failure (ctl.sock down, a timeout, the slot's API not answering,
// which exits 1 too) leaves the handler, and the credential in it, possibly live, so it is
// reported and a caller that is removing a config on purpose asks for the rebuild that
// leaves it behind (7.5 step 5, "an API error"). silent is a call with no answer at all.
func (m *Manager) removeHandlers(ctx context.Context, slot, version string, r runRec) (notReached, silent bool) {
	rule, in, outs := removeTags(r)
	// A call with no answer ends them: each further one would hold the loop as long for nothing.
	call := func(op string, tags []string) (answered bool) {
		err := m.ctlDo(ctx, version, slot, op, tags, nil)
		if !removalDone(op, err) {
			notReached = true
			silent = !binaryRefused(err) || apiUnanswered(err)
		}
		return !silent
	}
	if !call(sock.OpRmRules, []string{rule}) || !call(sock.OpRmIn, []string{in}) {
		return notReached, silent
	}
	for len(outs) > 0 {
		n := min(len(outs), sock.MaxCtlTags)
		if !call(sock.OpRmOut, outs[:n]) {
			break
		}
		outs = outs[n:]
	}
	return notReached, silent
}

// removeConfig is "Removed or disabled" of 7.5 for one config.
func (m *Manager) removeConfig(ctx context.Context, id string) {
	m.removeConfigs(ctx, []string{id}, false)
}

// removeConfigs is "Removed or disabled" of 7.5: at once every file that holds a config is
// rewritten without it, its good file and mark are deleted, its address leaves the list and
// its handlers are removed from the active slot and from a draining one. A stateful config is
// removed by the rebuild instead. keepGood leaves the good files, for a removal that judged
// nothing about the fragments (an agent with no table for the release, B5 r2-7).
//
// Everything that needs no call to Xray is done first, for all of them: a process that answers
// nothing holds each call for 5 s, and no removal may wait behind another's (a leaked set of
// credentials disabled at once must be out of the list at once).
func (m *Manager) removeConfigs(ctx context.Context, ids []string, keepGood bool) {
	var active []runRec // the removed generations that run
	var seen []string
	var old oldHold
	for _, id := range ids {
		if slices.Contains(seen, id) {
			continue
		}
		seen = append(seen, id)
		r := m.running(id)
		if r == nil {
			continue
		}
		rec := *r
		m.dropRunning(id)
		delete(m.st.Crashed, id)
		delete(m.status, id)
		delete(m.holds, id)
		delete(m.hl, id)
		delete(m.nextPr, id)
		m.forgive(id)
		if !keepGood {
			m.deleteGood(id)
		}
		// `rmo` would leave a stateful one's device or session up (finding 4); the rebuild
		// leaves it behind with the old slot. A wireguard device must not outlive the switch.
		if rec.Stateful && hasWireguard(rec.Frag) {
			m.hadWG = true
		}
		active = append(active, rec)
	}
	if len(seen) == 0 {
		return
	}
	if len(active) > 0 {
		_ = m.writeActive()
	}
	// The older generations and the draining slot leave state first, so draining[] does not name
	// them either.
	for _, id := range seen {
		m.takeOutOfOld(id, &old)
	}
	for _, rec := range active {
		m.noteLeaving(m.st.Slot, rec)
	}
	_ = m.saveState()
	// The address leaves the list before the handlers go (7.5): until dns has the new list it
	// would still route to a listener that is closing, and step() publishes only after the whole
	// reconcile.
	m.publish()
	m.tieLeaving(ctx)
	// The rule and inbound of a stateful one go too, so that its route and its port are gone even
	// while the rebuild that ends its device has not come through. The first call with no answer
	// ends the calls for the slot; settleLeaving and the rebuild finish the rest.
	mute, stateful, undone := false, false, false
	for _, rec := range active {
		done := false
		if !mute {
			done, mute = m.takeOut(ctx, m.st.Slot, m.version, rec.ID, rec.Gen)
		}
		if rec.Stateful {
			stateful = true
		} else if !done {
			undone = true
		}
	}
	if stateful {
		m.queueRebuild(rbRemove, "")
	}
	if undone {
		// The handler may still be live with its credential: a rebuild leaves it behind.
		m.queueRebuild(rbAPI, "")
	}
	m.finishOld(ctx, old, mute)
	for _, id := range seen {
		m.forgetGen(id)
	}
	_ = m.saveState()
}

// onlyInOldSlots are the ids that an older generation or the draining slot carries.
func (m *Manager) onlyInOldSlots() []string {
	seen := map[string]bool{}
	var ids []string
	add := func(id string) {
		if !seen[id] {
			seen[id] = true
			ids = append(ids, id)
		}
	}
	for _, rt := range m.st.Retired {
		add(rt.Rec.ID)
	}
	if d := m.st.Drain; d != nil {
		for _, dr := range d.Running {
			add(dr.ID)
		}
	}
	return ids
}

// oldHold is what takeOutOfOld detached: the handlers still to remove from the older
// generations and the draining slot, and whether the draining slot carried a stateful copy.
type oldHold struct {
	gens     []runRec // retired generations, in the active slot
	drain    []runRec // stateless copies in the draining slot
	stateful bool
}

// takeOutOfOld removes a config from the older generations and the draining slot in state
// only, so that the next publish() no longer names its address in draining[], and adds what it
// detached to h. The handlers are removed afterwards by finishOld (7.5: the address leaves the list first, from every
// slot, then the handlers go). Each one is noted as leaving as it is taken off its list, so
// that no save of the state names it nowhere while its handlers are still there.
func (m *Manager) takeOutOfOld(id string, h *oldHold) {
	keep := m.st.Retired[:0]
	for _, rt := range m.st.Retired {
		if rt.Rec.ID == id {
			h.gens = append(h.gens, rt.Rec)
			m.noteLeaving(m.st.Slot, rt.Rec)
			continue
		}
		keep = append(keep, rt)
	}
	m.st.Retired = keep
	if d := m.st.Drain; d != nil {
		keepD := d.Running[:0]
		for _, dr := range d.Running {
			if dr.ID == id {
				// Also the stateful copy, which no call takes out: were the stop of its slot to
				// fail, the record is what says that the process still holds it.
				m.noteLeaving(d.Slot, dr)
				if dr.Stateful {
					h.stateful = true
				} else {
					h.drain = append(h.drain, dr)
				}
				continue
			}
			keepD = append(keepD, dr)
		}
		d.Running = keepD
	}
}

// finishOld removes the handlers takeOutOfOld detached; mute says that the active slot's API
// has just left a call unanswered, so its records wait for settleLeaving. A stateful config
// cannot be taken out of a live process (`rmo` leaves its device or session up), so the
// draining slot that holds it ends at once, as the removal of a stateful config does (7.5
// step 5).
func (m *Manager) finishOld(ctx context.Context, h oldHold, mute bool) {
	d := m.st.Drain
	// The draining slot's file first, as every file is, before any call.
	if d != nil && !h.stateful && m.writeSlotFiles(d.Slot, d.Version, d.Running) != nil {
		// The older file still names the removed exit. A draining process that ends must
		// not come back from it: with no file the start fails and the drain is over.
		m.dropSlotFile(d.Slot)
	}
	if !mute {
		m.takeOutNoted(ctx, m.st.Slot, m.version, h.gens)
	}
	if d != nil {
		m.takeOutNoted(ctx, d.Slot, d.Version, h.drain)
		if h.stateful {
			m.endDrain(ctx)
		}
	}
}

// ---- supervision, 7.5 step 4 ---------------------------------------------------

func (m *Manager) tick(ctx context.Context) {
	now := m.opt.Now()
	m.syncGuard(ctx)
	switch {
	case !m.guardOn:
		m.enforceOff(ctx)
	case m.socketsMissing():
		if !m.countGrace {
			m.enforceNoCount(ctx)
		}
	default:
		m.stopFailed = false
	}
	if !m.retryAt.IsZero() && !now.Before(m.retryAt) {
		m.retryAt = time.Time{}
		m.step(ctx) // what a transient failure left undone (retryIn)
	}
	// supervise reads slotUp from the unit: with the count missing, a slot that is up
	// anyway (a stop that failed) must not be taken for a serving one.
	if m.guardOn && !m.socketsMissing() {
		m.supervise(ctx)
	}
	m.expireRetired(ctx, now)
	m.superviseDrain(ctx, now)
	m.superviseIdle(ctx, now)
	m.rewriteStale(ctx)
	if m.guardOn && m.slotUp {
		m.launchProbes(ctx, now)
		m.hangCheck(ctx, now)
		m.checkSockets(ctx, now)
	} else if m.guardOn && !m.stuck.countOK.Load() {
		// No slot runs while the count is unproven or broken, so this is the only place
		// that tries it again; without it the count would stay broken for good.
		m.checkSockets(ctx, now)
	}
	m.pollCandidate(ctx, now)
	if now.Sub(maxTime(m.lastEnd, m.lastQuiet)) >= m.t.QuietHour {
		m.quiet(ctx)
	}
	m.settleLeaving(ctx)
	m.runRebuild(ctx)
	m.tickAlerts()
	m.refreshView()
	m.publish()
}

// deathRec is how a process ended, as read while systemd waited to restart it.
type deathRec struct {
	result string
	exit   int
}

func maxTime(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// supervise reads the active slot's unit and tells an end (a death by a signal or
// exit status 2) from a start that failed (7.5 step 4).
//
// That the process ended is read from NRestarts, which systemd keeps. How it ended shows
// only in the wait before the restart (UnitStatus.AutoRestart): the next start clears
// Result and ExecMainStatus. That wait is 2 s and a look comes each second, but the loop
// is not always looking (a live add waits TrialWait, a rebuild takes longer, systemctl
// can be slow), so a look can find the new process and nothing of how the old one ended.
func (m *Manager) supervise(ctx context.Context) {
	st, err := m.opt.Units.Status(ctx, m.st.Slot)
	if err != nil {
		return
	}
	m.slotUp = st.Active
	// Last, after an end was judged: the process that ended did not hold what was owed. The pid on
	// record is taken now: one that is written down while the end is handled says nothing about
	// the process that this look saw.
	defer m.payOwed(st, m.unstopped)
	if !st.Active && !st.AutoRestart {
		// The active slot is to run, and systemd is not about to start it: a stop job that was
		// given up on has landed, or it was stopped by hand. Nothing else would start it again
		// before the next change (ensureActive).
		m.retryIn(m.retryDelay())
	}
	if !m.watch.known {
		m.watch = watchState{pid: st.PID, restarts: st.Restarts, known: true}
		return
	}
	// restarted: systemd itself started the unit again since the last look. A stop and a
	// start by hand or by the agent moves the pid and not this count.
	restarted := st.Restarts > m.watch.restarts
	if st.AutoRestart && !restarted {
		if m.death == nil {
			m.death = &deathRec{result: st.Result, exit: st.ExitStatus}
		}
		return
	}
	changed := st.PID != 0 && m.watch.pid != 0 && st.PID != m.watch.pid
	if !restarted && !changed {
		if st.PID != 0 {
			// A process runs and nothing is left to count. The count falls when the unit was
			// started by hand.
			m.watch.pid, m.watch.restarts, m.death = st.PID, st.Restarts, nil
		}
		return
	}
	var ended bool
	switch {
	case m.death != nil:
		ended = IsEnd(m.death.result, m.death.exit)
	case restarted && st.Result == "success":
		// Nobody read how it ended. It counts as an end: taken for a failed start, a crash
		// would mark no config, and one that kills Xray over and over would never be put
		// back. A failed start that goes unread costs one count, and the next one is read.
		ended = true
	default:
		ended = IsEnd(st.Result, st.ExitStatus)
	}
	m.death = nil
	m.watch = watchState{pid: st.PID, restarts: st.Restarts, known: true}
	if st.AutoRestart {
		// The process after the counted one has ended too. A unit that fails at every start
		// is almost never seen running, so this is where most of its failures are read.
		m.death = &deathRec{result: st.Result, exit: st.ExitStatus}
	}
	m.oweIfStale()
	m.afterRestart()
	if ended {
		m.onEnd(ctx)
	} else {
		m.onStartFail(ctx)
	}
}

// hangCheck greets the active slot. A rebuild that only waits (for a drain, for its next
// try) is no reason to skip it: a rebuild that runs holds the loop, so this is not reached.
func (m *Manager) hangCheck(ctx context.Context, now time.Time) {
	if now.Sub(m.lastHang) < m.t.HangEvery {
		return
	}
	m.lastHang = now
	if m.opt.Prober.Greet(ctx, socksAddr(m.st.Slot, DirectPort)) {
		m.hangFails = 0
		m.setStartDown(false)
		return
	}
	if m.hangFails++; m.hangFails < 3 {
		return
	}
	// A hang is an end: the agent restarts the slot (3 greetings missed, 10 s apart).
	m.hangFails = 0
	m.restartSlot(ctx)
	m.onEnd(ctx)
}

// restartSlot stops the active slot and starts it from its file. It reports whether the process
// that ran is gone. A stop that failed proves that only where the unit can be read and holds no
// process. Otherwise (the job was refused, or systemd answers nothing) no restart is taken to have
// happened: a reset of the health would send every location of the node to Bypass at each try of
// an owed restart, with no exit probed often enough to be seen down, and a slot taken for down
// would do the same while its process serves. What is owed stays owed, and the operator is told
// once.
func (m *Manager) restartSlot(ctx context.Context) bool {
	gone := m.opt.Units.Stop(ctx, m.st.Slot) == nil
	seen := 0
	if !gone {
		if st, err := m.opt.Units.Status(ctx, m.st.Slot); err == nil {
			gone, seen = !st.Active || st.AutoRestart, st.PID
		}
	}
	start := !m.guardLost() && !m.socketsMissing()
	var startErr error
	if start {
		// Also after a stop that failed: it brings the unit back where a late stop job ends it,
		// and does nothing to one that stays up.
		startErr = m.opt.Units.Start(ctx, m.st.Slot)
	}
	if gone && start {
		if startErr != nil {
			// A unit that was stopped is not started by Restart=always, and the hub does not
			// resend an unchanged NodeConfig: without this every location of the node would
			// stay down until the next change. slotUp goes now, not at the next look, or a
			// reconcile that runs first would take the slot for up (ensureActive).
			m.slotUp = false
			m.retryIn(m.retryDelay())
		} else {
			m.startedFresh() // the unit held no process, so this start made the one it runs
		}
	}
	if start && m.guardLost() {
		m.stopSlots(ctx)
	}
	if !gone {
		if !m.restartStopFailed {
			m.opt.Alert.Alert(alert.Alert{Code: "xray_slot_stop_failed", Detail: "the active Xray slot could not be stopped, so it was not started again"})
		}
		m.restartStopFailed = true
		if !m.st.Stale {
			m.unstopped = seen
		}
		return false
	}
	m.restartStopFailed = false
	m.rewatch(ctx)
	m.afterRestart()
	return true
}

// payOwed follows a process that systemd started by itself after the file was written, while the
// stop of the one before it had failed: it holds what the file says, so the restart that was owed
// is made. Without this a stop job that is always refused would keep the debt, and with it the
// freeze of the crash handling, for as long as it is refused. before is the pid that was on record
// when st was read; a write of the file since then ends what it says.
func (m *Manager) payOwed(st UnitStatus, before int) {
	if m.st.RestartOwed && before != 0 && m.unstopped == before && st.Active && !st.AutoRestart && st.PID != 0 && st.PID != before {
		m.startedFresh()
	}
}

// superviseIdle stops the slot that is neither active nor draining when it runs. Nothing
// should: every path that leaves such a slot stops it, but a stop can fail (a refused stop
// job, a D-Bus timeout, a missing polkit rule), and then it runs on with everything it
// held, removed exits and their keys included. A rebuild runs inside one step of the loop,
// so none has its new slot up here.
func (m *Manager) superviseIdle(ctx context.Context, now time.Time) {
	if !m.guardOn || m.guardLost() || m.socketsMissing() || m.st.Drain != nil || now.Sub(m.lastIdle) < m.retryDelay() {
		return
	}
	m.lastIdle = now
	idle := otherSlot(m.st.Slot)
	st, err := m.opt.Units.Status(ctx, idle)
	// A unit that cannot be read is stopped anyway, as stopUnits does: stop is idempotent.
	if err == nil && !st.Active && !st.AutoRestart {
		m.idleStopFailed = false
		return
	}
	failed := m.opt.Units.Stop(ctx, idle) != nil
	if !failed {
		m.dropSlotFile(idle)
	} else if !m.idleStopFailed {
		m.opt.Alert.Alert(alert.Alert{Code: "xray_slot_stop_failed", Detail: "an Xray slot that should not run could not be stopped"})
	}
	m.idleStopFailed = failed
}

// onEnd counts an end outside a trial (a trial's end is handled by liveAdd).
func (m *Manager) onEnd(ctx context.Context) {
	m.lastEnd = m.opt.Now()
	// While a restart is owed the process does not hold the running set, so its ends do not say
	// which config of that set is the cause: the search takes no step until the restart is made.
	// Read before the third end, which may owe one itself.
	owed := m.st.RestartOwed
	if m.searching() {
		if !owed {
			m.searchStep(ctx)
		}
		return
	}
	if m.ends++; m.ends < 3 {
		return
	}
	m.ends = 0
	m.setEndsDown(true)
	if m.putBack(ctx) || owed {
		return
	}
	m.searchStep(ctx)
}

// putBack is the third end: every config whose running fragment is not its good one
// is marked and runs its good fragment, or nothing. It reports whether any changed.
func (m *Manager) putBack(ctx context.Context) bool {
	changed := false
	var next []runRec
	var swaps []swapRec
	for _, r := range m.st.Running {
		g, ok := m.readGood(r.ID)
		// While the file cannot be written, a generation that no written file names went in
		// through the API and is in no process that systemd has started since: these ends say
		// nothing about it. It goes in with the owed restart, and is judged by what follows.
		if ok && g.Hash == r.Hash || m.st.Stale && !r.Filed {
			next = append(next, r)
			continue
		}
		changed = true
		m.st.Crashed[r.ID] = r.Hash
		// What comes out of the restore is stamped only on a judged wanted fragment: the one
		// that ran and failed, or an edit that was already refused. An edit nothing has
		// judged (it was pending when the end came) gets no status, or reconcile would take
		// it for judged (waitsForAdmin) and never try it (XD r2-2, r2-3). Empty: no stamp.
		wantedHash := r.Hash
		if c := m.wanted[r.ID]; c != nil {
			wantedHash = ""
			if m.judgedWanted(r.ID, c, r.Hash, accKey(r.Accepted), true) {
				wantedHash = c.hash
			}
		}
		why := m.restoreWhy(r.ID, wantedHash)
		if ok {
			// The good fragment is judged again with its own accepted list: a table tightened
			// since it was written leaves the config with no good fragment (B5 r3-7).
			rr, refusal := m.restoreGood(r, g)
			if refusal == "" {
				// The restored fragment is tested by the binary that will run it: a good file
				// can be older than the release now installed (B5 r1-2).
				switch m.testRestored(ctx, rr, wantedHash) {
				case restoreOK:
					next = append(next, rr)
					swaps = append(swaps, swapRec{ran: r, good: rr.Hash})
					if wantedHash != "" {
						m.setStatus(r.ID, kLastGood, why, wantedHash)
					}
				case restoreNoVerdict:
					// The ctl did not judge it, so the binary is not handed it: a good file
					// can be older than the release now installed, and a fragment it refuses
					// would fail the start and take every location of the node down (B5
					// r1-1, r1-4). The config stays out of the slot file, owed a test in
					// state.json: retestRestored puts it back after a verdict of the binary,
					// also after a restart of the agent. Reconcile never applies a
					// crash-marked hash, so it would not do it.
					m.owe(r.ID, rr.Hash, r.Hash, accKey(r.Accepted))
					if wantedHash != "" {
						// Nothing runs for the config now, so an edit that was already refused
						// shows refused with its own text, not last_good; the others wait (XD r3-2).
						if e := m.ownRefusal(r.ID, wantedHash); e != "" {
							m.setStatus(r.ID, kRefused, e, wantedHash)
						} else {
							m.setStatus(r.ID, kPending, why, wantedHash)
						}
					}
				}
				continue
			}
			why = refusal
			m.dropRefusedGood(r.ID, refusal)
		}
		if wantedHash != "" {
			// Nothing runs for the config: refused, with the edit's own text when it has one
			// (also when it was stamped last_good while an older generation ran, XD r3-2).
			m.setStatus(r.ID, kRefused, m.refusedWith(r.ID, wantedHash, why), wantedHash)
		}
	}
	if !changed {
		return false
	}
	gone := without(m.st.Running, next)
	for _, rt := range m.st.Retired {
		gone = append(gone, rt.Rec) // the older generations end with the process too
	}
	m.st.Running = next
	m.st.Retired = nil
	m.rewriteAndRestart(ctx, gone, swaps...)
	// A wanted fragment that got no status (nothing judged it) is tried by the next reconcile.
	m.queueReconcile()
	return true
}

// rewriteAndRestart brings the active slot to a running set that no API call made: the file,
// then a new process from it. A process is started again only from a written file. Until then
// the restart is owed, on record before it is made, so that neither a disk that refuses the
// write nor a stop of the agent in between leaves state.json saying what the process does not
// hold. gone is what left the running set: it is on record as leaving until its process has
// ended, and while the restart cannot be made it is taken out through the API as a removed
// exit is, so that its port stays taken and a later disable cannot miss it. swaps are the good
// fragments in the running set that took another one's place.
func (m *Manager) rewriteAndRestart(ctx context.Context, gone []runRec, swaps ...swapRec) {
	m.st.RestartOwed = true
	err := m.writeActive()
	if err != nil {
		gone = append(gone, m.oweSwapped(swaps)...)
	}
	for _, r := range gone {
		m.noteLeaving(m.st.Slot, r)
	}
	m.tieLeaving(ctx)
	_ = m.saveState()
	if err != nil {
		m.publish()
		m.takeOutNoted(ctx, m.st.Slot, m.version, gone)
		return
	}
	m.restartSlot(ctx)
	_ = m.saveState()
}

// swapRec is a good fragment that the crash handling puts where another one ran. It has that
// one's generation and port.
type swapRec struct {
	ran   runRec // the one that ran
	good  string // hash of the good one
	start bool   // after a failed start, which judged no fragment
}

// oweSwapped takes the good fragments that no written file names out of the running set again,
// and owes them: a good fragment goes back only with a file that names it (7.5). Kept in, the
// record would give the process's handlers the good one's name: the fragment that ended the
// process would go on serving under it with nothing that takes it out. It returns what ran, which
// is what leaves.
func (m *Manager) oweSwapped(swaps []swapRec) (ran []runRec) {
	for _, s := range swaps {
		id := s.ran.ID
		m.dropRunning(id)
		if s.start {
			m.oweAfterStart(id, s.good, s.ran.Hash, accKey(s.ran.Accepted))
		} else {
			m.owe(id, s.good, s.ran.Hash, accKey(s.ran.Accepted))
		}
		ran = append(ran, s.ran)
	}
	return ran
}

// without is the records of before whose config is not in after.
func without(before, after []runRec) []runRec {
	var out []runRec
	for _, r := range before {
		if !slices.ContainsFunc(after, func(a runRec) bool { return a.ID == r.ID }) {
			out = append(out, r)
		}
	}
	return out
}

// searchRec is one config the search took out: the fragment that ran and the accepted list it
// ran under.
type searchRec struct {
	id   string
	hash string
	acc  string
}

func (m *Manager) searching() bool { return len(m.searchOut) > 0 }

func (m *Manager) inSearch(id string) bool {
	for _, s := range m.searchOut {
		if s.id == id {
			return true
		}
	}
	return false
}

// searchStep takes one more config out: those with accepted_unknown first, then the
// rest, each time the newest good file (7.5 step 4). With none left the cause is
// none of the configs: all come back, none is marked, and no search starts for 24 h.
//
// A config that is taken out owes its good fragment from that moment, in state.json: the
// search itself is in memory, and what was wanted may be a held change, which gets in only
// with its own answer and so must find the exit it would replace running again, also after a
// restart of the agent. Where what is wanted is still what was taken out, the debt is dropped
// and the config comes back as a first add (retestRestored).
func (m *Manager) searchStep(ctx context.Context) {
	now := m.opt.Now()
	if now.Before(m.noSearchTil) {
		return
	}
	cands := append([]runRec(nil), m.st.Running...)
	if len(cands) == 0 {
		if m.searching() {
			// A held change of one of them is tried again with the others. One that waits for
			// the running generation to die stays: that one comes back, and a try beside it
			// would take its wireguard session.
			for _, s := range m.searchOut {
				if h := m.holds[s.id]; h != nil && !h.onDeath {
					h.until = now
				}
			}
			m.bringBack(m.searchOut)
			m.noSearchTil = now.Add(m.t.NoSearch)
		}
		return
	}
	mt := func(id string) time.Time {
		if fi, err := os.Stat(m.goodPath(id)); err == nil {
			return fi.ModTime()
		}
		return time.Time{}
	}
	unk := func(id string) bool { c := m.wanted[id]; return c != nil && len(c.Accepted) > 0 }
	sort.SliceStable(cands, func(i, j int) bool {
		if ui, uj := unk(cands[i].ID), unk(cands[j].ID); ui != uj {
			return ui
		}
		return mt(cands[i].ID).After(mt(cands[j].ID))
	})
	pick := cands[0]
	out := searchRec{id: pick.ID, hash: pick.Hash, acc: accKey(pick.Accepted)}
	m.searchOut = append(m.searchOut, out)
	if g, ok := m.readGood(out.id); ok {
		m.oweForSearch(out, g.Hash)
	}
	m.dropRunning(pick.ID)
	m.setStatus(pick.ID, kRefused, "crash_suspect", pick.Hash)
	m.rewriteAndRestart(ctx, []runRec{pick})
}

// bringBack ends the search: the configs in back are wanted again, and the next reconcile
// puts them in (retestRestored for one whose good fragment goes back first, else a first add).
// Until then each shows a state, the hold's own for a held change.
func (m *Manager) bringBack(back []searchRec) {
	m.searchOut = nil
	for _, s := range back {
		delete(m.status, s.id)
		if c := m.wanted[s.id]; c != nil {
			m.showStatus(s.id, kPending, "", c.hash)
			m.showHeld(c)
		}
	}
	m.queueReconcile()
}

func (m *Manager) queueReconcile() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

func (m *Manager) onStartFail(ctx context.Context) {
	now := m.opt.Now()
	m.startFails = append(m.startFails, now)
	keep := m.startFails[:0]
	for _, t := range m.startFails {
		if now.Sub(t) <= 10*time.Second {
			keep = append(keep, t)
		}
	}
	m.startFails = keep
	if len(m.startFails) < 2 {
		return
	}
	// A file it cannot start from twice in 10 s is written again from good/, each
	// config tested alone first; three such rounds set xray_down.
	m.startFails = nil
	m.rewrites++
	if m.rewrites >= 3 {
		m.setStartDown(true)
	}
	var next []runRec
	var swaps []swapRec
	for _, r := range m.st.Running {
		g, ok := m.readGood(r.ID)
		if !ok {
			continue
		}
		// A failed start ends the process for the whole slot and marks no config (7.5), so it
		// judged no fragment: neither the one that ran nor an edit wanted since. The good
		// fragment's refusal is stamped only on a wanted fragment that already stands refused
		// or last_good under its list, with that fragment's own text; any other is left
		// without a status and reconcile tries it (XD r1-2, r1-5).
		stamp := ""
		if c := m.wanted[r.ID]; c != nil && m.verdictOn(r.ID, c) != nil {
			stamp = c.hash
		}
		rr, refusal := m.restoreGood(r, g)
		if refusal != "" {
			m.dropRefusedGood(r.ID, refusal)
			if stamp != "" {
				m.setStatus(r.ID, kRefused, m.refusedWith(r.ID, stamp, refusal), stamp)
			}
			continue
		}
		switch m.testRestored(ctx, rr, stamp) {
		case restoreRefused:
			continue
		case restoreNoVerdict:
			// Left out of the file until the binary has judged it (B5 r1-1, r1-4). The debt
			// holds the fragment that ran out of the slot but judges nothing (XD r1-4).
			m.oweAfterStart(r.ID, rr.Hash, r.Hash, accKey(r.Accepted))
			if stamp != "" {
				m.setStatus(r.ID, kRefused, m.refusedWith(r.ID, stamp, "crashed"), stamp)
			} else {
				m.setStatus(r.ID, kPending, "crashed", r.Hash)
			}
			continue
		}
		next = append(next, rr)
		if rr.Hash != r.Hash {
			swaps = append(swaps, swapRec{ran: r, good: rr.Hash, start: true})
		}
	}
	gone := without(m.st.Running, next)
	m.st.Running = next
	m.rewriteAndRestart(ctx, gone, swaps...)
	// A config left out with no status (a failed start judges none) is tried by the next
	// reconcile; nothing else would wake the loop for it (XD r1-2, r1-5).
	m.queueReconcile()
}

// restoreVerdict is what the -test of a restored fragment said.
type restoreVerdict int

const (
	restoreOK        restoreVerdict = iota
	restoreRefused                  // the binary refused it: the good file is gone, status set
	restoreNoVerdict                // the ctl did not judge it: nothing changed
)

// testRestored runs `-test` on a fragment restored from good/ alone, as every other path
// that puts a fragment into a slot file does. A refusal by the binary (its own exit status,
// above 0) leaves the config out with the test's text and drops the good file, which that
// release cannot run. A ctl that does not answer, or answers a timeout or a release it does
// not allow, judged nothing: the good file stays and the caller keeps the fragment and asks
// again soon (B5 r2-4). An empty hash sets no status: the wanted fragment is an edit nothing
// has judged, and the good fragment's refusal is not its verdict (XD r1-1).
func (m *Manager) testRestored(ctx context.Context, r runRec, hash string) restoreVerdict {
	// An edit that was already refused keeps its own text: the good fragment's refusal says
	// nothing about it and would hide what the admin has to fix (XD r2-1).
	stamp := hash != ""
	cfg, err := slotConfig(m.base(m.st.Slot), []runRec{r})
	if err != nil {
		if stamp {
			m.setStatus(r.ID, kRefused, m.refusedWith(r.ID, hash, "the fragment could not be rendered"), hash)
		}
		return restoreRefused
	}
	err = m.testConfig(ctx, m.version, cfg)
	if err == nil {
		return restoreOK
	}
	if !binaryRefused(err) {
		m.retryIn(m.retryDelay())
		return restoreNoVerdict
	}
	var ce *CtlError
	if !(asCtl(err, &ce) && ce.Stalled) {
		// Only the binary's own refusal proves the release cannot run the fragment. Stalls
		// that the agent turned into a refusal may be the node's, and the good file is all
		// there is to restore from (B5 r2-2).
		m.deleteGood(r.ID)
	}
	if stamp {
		m.setStatus(r.ID, kRefused, m.refusedWith(r.ID, hash, errText(err, r.Frag)), hash)
	}
	return restoreRefused
}

// owe records that a config's good fragment waits for a verdict of the binary. failed is the
// hash of the fragment that ended the process and failedAcc the accepted list it ran under.
// The fragment hash does not cover the list, so the debt is against the pair: an edit into
// another fragment, or into another list alone, ends it (debtHolds) instead of being held out
// and then reported against the good fragment's verdict (O11N r4-3, XD r4-1).
func (m *Manager) owe(id, good, failed, failedAcc string) {
	if m.st.RestoreFailed == nil {
		m.st.RestoreFailed = map[string]string{}
	}
	if m.st.RestoreFailedAcc == nil {
		m.st.RestoreFailedAcc = map[string]string{}
	}
	m.st.Restore[id] = good
	m.st.RestoreFailed[id] = failed
	m.st.RestoreFailedAcc[id] = failedAcc
	// A debt judges its failed fragment unless oweAfterStart says otherwise; a mark left by an
	// earlier failed-start debt must not turn a third end's debt into an unjudged one (XD r2-2).
	delete(m.st.RestoreStart, id)
	delete(m.st.RestoreSearch, id)
}

// forgive drops the debt of a config, with the hash it was against.
func (m *Manager) forgive(id string) {
	delete(m.st.Restore, id)
	delete(m.st.RestoreFailed, id)
	delete(m.st.RestoreFailedAcc, id)
	delete(m.st.RestoreStart, id)
	delete(m.st.RestoreSearch, id)
}

// oweForSearch is the debt of a config the crash search took out. The search judged no
// fragment, and only a fragment that differs from the one taken out needs the good one first.
func (m *Manager) oweForSearch(s searchRec, good string) {
	m.oweAfterStart(s.id, good, s.hash, s.acc)
	if m.st.RestoreSearch == nil {
		m.st.RestoreSearch = map[string]bool{}
	}
	m.st.RestoreSearch[s.id] = true
}

// goodFirst reports that the wanted fragment of a config waits for its good one, which is owed:
// the fragment that failed (debtHolds), or a held change, which has to answer against a running
// exit and would otherwise go in over nothing. While the slot's file cannot be written every
// wanted fragment waits: the good one cannot go back, and another that went in meanwhile would
// need no answer and take its place for good.
func (m *Manager) goodFirst(c *cfgRec) bool {
	_, owed := m.st.Restore[c.hex]
	return owed && (m.unwritten || m.debtHolds(c.hex, c) || m.held(c) != nil)
}

// oweAfterStart is owe for a debt that a failed start wrote. Such a debt holds the fragment
// that ran out of the slot until the good one is back (an edit tried first would be run, or
// found no good fragment, depending on when the ctl answers), but the start judged no config:
// when the good fragment is back, reconcile tries that fragment instead of stamping it
// last_good "crashed" and freezing it (XD r1-4).
func (m *Manager) oweAfterStart(id, good, failed, failedAcc string) {
	m.owe(id, good, failed, failedAcc)
	if m.st.RestoreStart == nil {
		m.st.RestoreStart = map[string]bool{}
	}
	m.st.RestoreStart[id] = true
}

// failedAccOf is the accepted list the failed fragment of the debt of id ran under. A debt
// written before the list was kept has none recorded; it is read as the wanted list, which is
// what fillLegacyDebts stores for it too.
func (m *Manager) failedAccOf(id string, c *cfgRec) string {
	if acc, has := m.st.RestoreFailedAcc[id]; has {
		return acc
	}
	return c.acc
}

// debtHolds reports whether the wanted fragment of id stays out because the config's good
// fragment is owed a verdict. Only the fragment that failed is held out: another wanted
// fragment is an edit made since, and it is judged and run like any other. The debt itself
// is not touched here. It ends only when the good fragment is back or refused by the binary
// (retestRestored), the config is removed, or an edit runs in its place (reconcile): an edit
// that is refused or crashes must still find the good fragment restored, or the location
// stays dark although a good fragment is on disk (O11N r5-1). A debt written before the
// failed hash was kept (state.json of an older agent) gets it from fillLegacyDebts.
func (m *Manager) debtHolds(id string, c *cfgRec) bool {
	if _, owed := m.st.Restore[id]; !owed {
		return false
	}
	failed := m.st.RestoreFailed[id]
	if failed == "" {
		return true // not filled yet (fillLegacyDebts), hold
	}
	// The same hash under another accepted list is an edit, not the fragment that failed.
	return failed == c.hash && m.failedAccOf(id, c) == c.acc
}

// judgedWanted reports whether the wanted fragment c of a config whose debt is against
// failed (hash) under failedAcc (accepted list) has been judged: it is that fragment, with the
// same list (the hash does not cover it, XD r4-1), or an edit that was already refused
// (a refusal is a verdict). Only a judged fragment may take a status that comes out of the
// restore of the good one. failedJudged is false for a debt of a failed start, which judged no
// fragment (XD r1-4). An edit nothing has judged gets none: a status for its hash would
// make reconcile treat it as judged (waitsForAdmin) and never try it (O11N r6-1, XD r1-1).
func (m *Manager) judgedWanted(id string, c *cfgRec, failed, failedAcc string, failedJudged bool) bool {
	if failedJudged && failed != "" && failed == c.hash && failedAcc == c.acc {
		return true
	}
	return m.verdictOn(id, c) != nil
}

// verdictOn is the verdict that stands on the wanted fragment c: a status for this very
// fragment that says refused or last_good and is not marked to be tried again. A verdict holds
// for the fragment together with its accepted list, as waitsForAdmin reads it: one given under
// an earlier list says nothing about the list the admin has set since, so it is not returned
// (XD r3-1, r3-3). last_good counts as much as refused: refuse and trialCrashed stamp it on an
// edit that was refused while an older generation ran, which is where a third end finds it
// (XD r3-2).
func (m *Manager) verdictOn(id string, c *cfgRec) *cfgStatus {
	s := m.status[id]
	// A held change shows last_good and is no verdict of the binary: a restore must not write
	// over its status, which would end the hold and leave it never tried.
	if s == nil || m.held(c) != nil || s.hash != c.hash || s.acc != c.acc || (s.kind != kRefused && s.kind != kLastGood) || !s.retryAt.IsZero() {
		return nil
	}
	return s
}

// ownRefusal is the text of an edit that was already refused (a verdict that stays until the
// fragment or its accepted list changes), or "" when the wanted fragment has none. A restore
// that follows must not write the good fragment's text over it (XD r2-1).
func (m *Manager) ownRefusal(id, hash string) string {
	c := m.wanted[id]
	if c == nil || c.hash != hash {
		return ""
	}
	if s := m.verdictOn(id, c); s != nil {
		return s.err
	}
	return ""
}

// refusedWith is the text a config that ends with nothing running shows for the wanted hash:
// the edit's own refusal when it has one, else fallback (the good fragment's refusal).
func (m *Manager) refusedWith(id, hash, fallback string) string {
	if e := m.ownRefusal(id, hash); e != "" {
		return e
	}
	return fallback
}

// restoreWhy is the text a restored good fragment shows for the wanted hash: the edit's own
// refusal when it has one, else that the fragment crashed.
func (m *Manager) restoreWhy(id, hash string) string {
	if e := m.ownRefusal(id, hash); e != "" {
		return e
	}
	return "crashed"
}

// unknownFailed is the failed hash of a legacy debt that names none. It matches no fragment.
const unknownFailed = "unknown"

// fillLegacyDebts gives a debt that an older agent wrote (restore without restore_failed) the
// hash of the fragment that failed, so a later edit is judged and not held or stamped as if
// it had failed. The crash mark names it when there is one; otherwise none is known and the
// debt is against no fragment (unknownFailed): the older agent did not hold the wanted
// fragment, so what is wanted may be an edit nothing has judged (XD r1-3, r1-6).
func (m *Manager) fillLegacyDebts() {
	for id := range m.st.Restore {
		if m.st.RestoreFailed[id] != "" {
			m.fillLegacyAcc(id)
			continue
		}
		failed := m.st.Crashed[id]
		if failed == "" {
			if m.wanted[id] == nil {
				continue // not wanted: retestRestored forgives it
			}
			// No mark: the agent that wrote the debt did not hold the wanted fragment (it had
			// no debtHolds), so an edit may have been wanted and untried when it stopped. No
			// fragment is known to have failed: the sentinel matches no hash, so nothing is
			// held and nothing is judged, and reconcile tries what is wanted (XD r1-3, r1-6).
			failed = unknownFailed
		}
		if m.st.RestoreFailed == nil {
			m.st.RestoreFailed = map[string]string{}
		}
		m.st.RestoreFailed[id] = failed
		m.fillLegacyAcc(id)
	}
}

// fillLegacyAcc gives a debt that has a failed hash but no recorded list the list of the wanted
// config, when that config is the fragment that failed (the crash mark names it). The mark is by
// hash, so the list it ran under is the best that is known (XD r4-1).
func (m *Manager) fillLegacyAcc(id string) {
	if _, has := m.st.RestoreFailedAcc[id]; has {
		return
	}
	c := m.wanted[id]
	if c == nil || c.hash != m.st.RestoreFailed[id] {
		return
	}
	if m.st.RestoreFailedAcc == nil {
		m.st.RestoreFailedAcc = map[string]string{}
	}
	m.st.RestoreFailedAcc[id] = c.acc
}

// retestRestored asks again for the good fragments that wait for a verdict of the binary
// (st.Restore). One that the binary accepts goes back into the slot file and the slot is
// started again; one that it refuses is dropped with the text; a ctl that still gives no
// verdict stops the pass, since the other fragments would get the same answer and each would
// hold the loop for the ctl's whole timeout (B5 r1-6). One whose slot file cannot be written
// stays owed and out: no restart could bring it in.
func (m *Manager) retestRestored(ctx context.Context) {
	ids := make([]string, 0, len(m.st.Restore))
	for id := range m.st.Restore {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	// Every debt that needs no test ends first: the good file of a removed exit holds its
	// credential, and must not stay behind another's test that gets no verdict.
	var due []string
	for _, id := range ids {
		if _, _, ok := m.owedTest(id); ok {
			due = append(due, id)
		}
	}
	for i, id := range due {
		if i > 0 {
			// A pass that did tests takes long: an end, a hang or a drain must not wait for
			// all of it, the same as between two configs of a reconcile.
			m.between(ctx)
		}
		if m.guardLost() {
			return
		}
		g, c, ok := m.owedTest(id) // asked again: the look above can have changed it
		if !ok {
			continue
		}
		// An edit made since does not end the debt: the good fragment is put back first and
		// reconcile then judges the edit against it, so a refused edit shows last_good.
		port := m.freePort()
		if port == 0 {
			return // no port for it; reconcile's own add refuses the same way
		}
		rr, refusal := m.restoreGood(runRec{ID: id, Gen: m.st.Gens[id] + 1, Port: port}, g)
		// Read before the debt goes. The good fragment's refusal is a status for the wanted
		// fragment only when that one is judged; an edit made while the debt was owed is not,
		// and is left for reconcile to try (XD r1-1).
		judged := m.judgedWanted(id, c, m.st.RestoreFailed[id], m.failedAccOf(id, c), !m.st.RestoreStart[id])
		if refusal != "" {
			m.forgive(id)
			m.dropRefusedGood(id, refusal)
			if judged {
				m.setStatus(id, kRefused, m.refusedWith(id, c.hash, refusal), c.hash)
			}
			_ = m.saveState()
			continue
		}
		testHash := ""
		if judged {
			testHash = c.hash
		}
		switch m.testRestored(ctx, rr, testHash) {
		case restoreNoVerdict:
			return
		case restoreRefused:
			m.forgive(id)
			_ = m.saveState()
		case restoreOK:
			// The status of the wanted fragment becomes last_good only when it is judged: the
			// fragment that failed, or an edit that was already refused (judgedWanted, O11N r6-1).
			m.st.Running = append(m.st.Running, rr)
			// The file first: nothing says the exit is back while no restart could bring it in.
			if m.writeActive() != nil {
				m.dropRunning(id)
				m.retryIn(m.retryDelay())
				return
			}
			m.forgive(id)
			why := m.restoreWhy(id, c.hash)
			m.st.Gens[id] = rr.Gen
			// New to the process, whatever was known of the config before: where the restart does
			// not take, nothing else resets it and it would be listed healthy with nothing there.
			m.hl[id] = &health{}
			m.nextPr[id] = m.opt.Now().Add(m.spread(id))
			if judged {
				m.setStatus(id, kLastGood, why, c.hash)
			}
			m.rewriteAndRestart(ctx, nil)
		}
	}
}

// owedTest reports whether the good fragment of id still waits for its test, and drops a debt
// on which nothing is owed any more. It asks nothing of the ctl.
func (m *Manager) owedTest(id string) (goodRec, *cfgRec, bool) {
	hash, owed := m.st.Restore[id]
	if !owed {
		return goodRec{}, nil, false
	}
	g, ok := m.readGood(id)
	c := m.wanted[id]
	if c != nil && m.inSearch(id) {
		return goodRec{}, nil, false // taken out on purpose; the debt is for when the search ends
	}
	if c == nil || !ok || g.Hash != hash || m.running(id) != nil || m.st.RestoreSearch[id] && m.debtHolds(id, c) {
		// Removed, the good file changed or gone, already put back by another path (an edit
		// that runs counts), or the search took out exactly what is wanted, which comes back as
		// a first add (7.5 step 4).
		if c == nil {
			// Removed: the good file holds the credentials, and after a restart no status or
			// running entry reaches it any more (B5 r2-1).
			m.deleteGood(id)
		}
		m.forgive(id)
		_ = m.saveState()
		return goodRec{}, nil, false
	}
	return g, c, true
}

// noTableRefusal is the refusal of a release the agent has no allow list for. It is a fact
// about this agent build, not about the fragment, so it never costs a good file: a build
// that has the table can still restore it (B5 r2-7).
const noTableRefusal = "this release has no allow list in the agent"

func (m *Manager) dropRefusedGood(id, refusal string) {
	if refusal != noTableRefusal {
		m.deleteGood(id)
	}
}

func (m *Manager) setEndsDown(on bool) { m.setDown(&m.downEndsB, on) }
func (m *Manager) setStartDown(on bool) {
	m.setDown(&m.downStartB, on)
	if !on {
		m.rewrites = 0
	}
}

func (m *Manager) setDown(flag *bool, on bool) {
	*flag = on
	m.downFault = m.downEndsB || m.downStartB
	m.setFault(hubv1.NodeFault_NODE_FAULT_XRAY_DOWN, m.downFault)
}

// paid marks an owed restart as made: the hour without an end starts with the process that holds
// the running set, since what came before says nothing about it.
func (m *Manager) paid() {
	if m.st.RestartOwed {
		m.lastQuiet = m.opt.Now()
	}
	m.st.RestartOwed = false
}

// quiet is an hour with no end: the count becomes 0 and the running set is the last
// good set, each fragment written to its good file where it differs (7.5 step 4).
func (m *Manager) quiet(ctx context.Context) {
	m.lastQuiet = m.opt.Now()
	m.ends = 0
	m.setEndsDown(false)
	if m.st.RestartOwed {
		// The process does not hold the running set, so its hour says nothing about it: no
		// cause is named and no fragment is called good.
		return
	}
	if n := len(m.searchOut); n > 0 {
		// The config taken out last is the cause: it is marked, and the others come back
		// as first adds, one at a time.
		last := m.searchOut[n-1]
		m.st.Crashed[last.id] = last.hash
		m.setStatus(last.id, kRefused, "crash_suspect", last.hash)
		m.forgive(last.id) // the cause is not put back
		m.bringBack(m.searchOut[:n-1])
	}
	for _, r := range m.st.Running {
		if g, ok := m.readGood(r.ID); !ok || g.Hash != r.Hash || accKey(g.Accepted) != accKey(r.Accepted) {
			m.writeGood(r)
		}
	}
	_ = m.saveState()
}

// expireRetired ends the drain of an older generation of a config (10 min).
func (m *Manager) expireRetired(ctx context.Context, now time.Time) {
	if len(m.st.Retired) == 0 {
		return
	}
	var keep []retiredRec
	var gone []runRec
	for _, rt := range m.st.Retired {
		if now.UnixNano() >= rt.Until {
			gone = append(gone, rt.Rec)
			continue
		}
		keep = append(keep, rt)
	}
	if len(gone) == 0 {
		return
	}
	// Noted before it leaves Retired, so that no save of the state names it in neither.
	for _, r := range gone {
		m.noteLeaving(m.st.Slot, r)
	}
	m.st.Retired = keep
	m.tieLeaving(ctx)
	_ = m.saveState()
	m.takeOutNoted(ctx, m.st.Slot, m.version, gone)
}

// ---- probes, 6.4 ----------------------------------------------------------------

// spread puts a config's probes at a fixed point of the period, so 64 configs are
// not probed in one second.
func (m *Manager) spread(id string) time.Duration {
	var h uint32
	for i := 0; i < len(id); i++ {
		h = h*31 + uint32(id[i])
	}
	return time.Duration(uint64(h) % uint64(m.t.ProbeEvery+1))
}

func (m *Manager) launchProbes(ctx context.Context, now time.Time) {
	for _, r := range m.st.Running {
		if m.probing[r.ID] {
			continue
		}
		due, ok := m.nextPr[r.ID]
		if !ok {
			m.nextPr[r.ID] = now.Add(m.spread(r.ID))
			continue
		}
		if now.Before(due) {
			continue
		}
		select {
		case m.probeSm <- struct{}{}:
		default:
			continue
		}
		m.probing[r.ID] = true
		m.nextPr[r.ID] = now.Add(m.t.ProbeEvery)
		rec, urls, slot := r, m.probeURLs(), m.st.Slot
		go func() {
			lat, ok := m.opt.Prober.Probe(ctx, socksAddr(slot, rec.Port), urls)
			<-m.probeSm
			select {
			case m.probeCh <- probeResult{id: rec.ID, gen: rec.Gen, ok: ok, lat: lat}:
			case <-ctx.Done():
			}
		}()
	}
}

func (m *Manager) onProbe(r probeResult) {
	delete(m.probing, r.id)
	run := m.running(r.id)
	if run == nil || run.Gen != r.gen {
		return
	}
	h := m.hl[r.id]
	if h == nil {
		h = &health{}
		m.hl[r.id] = h
	}
	was := m.knownDown(r.id)
	h.observe(r.ok, r.lat)
	c := m.wanted[r.id]
	if c == nil {
		return
	}
	hd := m.held(c)
	switch {
	case hd == nil:
	case !was && m.knownDown(r.id):
		// The settings in use have just been seen to be down: the provider may have switched
		// them off for the new ones, so a held change is tried now and not at the end of its wait.
		hd.until, hd.onDeath = m.opt.Now(), false
		m.queueReconcile()
	case r.ok && hd.silent && !hd.onDeath && m.sharesWireguardKey(c):
		// They answer again, after a try that was made while they did not.
		m.waitForDeath(r.id, hd)
	}
}

// acceptNewList takes the admin's new accepted list for the fragment that runs, when the
// allow list still passes the fragment with it. The process is untouched: the list is no
// part of what Xray runs, only of what the agent lets in (B5 r3-3).
func (m *Manager) acceptNewList(r *runRec, c *cfgRec) bool {
	tbl, known := m.table()
	if !known {
		return false
	}
	if res := tbl.Check(r.Frag, c.Accepted); !res.OK() {
		return false
	}
	r.Accepted = append([]string(nil), c.Accepted...)
	return true
}

// restoreGood puts a config's good/ fragment into its running record, judged again by
// the allow list this agent ships with and by the accepted list stored with it. A
// fragment the table refuses now is not restored, so no path of the manager runs a
// fragment that xrayschema has not accepted (B5 r3-2, r3-7). why says what refused it.
func (m *Manager) restoreGood(r runRec, g goodRec) (runRec, string) {
	// With no allow list for the running release nothing is restored, as applyOne refuses
	// every config then: a stored fragment is no way around the table (B5 r1-9).
	tbl, known := m.table()
	if !known {
		return r, noTableRefusal
	}
	res := tbl.Check(g.Frag, g.Accepted)
	if !res.OK() {
		return r, "the last good fragment is refused by the allow list now: " + issueText(res)
	}
	frag := res.Normalized
	r.Hash, r.Frag, r.Location, r.Priority, r.Stateful = g.Hash, frag, g.Location, g.Priority, g.Stateful
	r.Accepted = append([]string(nil), g.Accepted...)
	r.Outs = len(outboundsOf(frag))
	return r, ""
}
