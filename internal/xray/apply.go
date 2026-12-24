package xray

import (
	"context"
	"os"
	"sort"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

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
	m.ensureActive(ctx)
	m.fillLegacyDebts()
	m.retestRestored(ctx)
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
	// Removed or disabled.
	for _, r := range append([]runRec(nil), m.st.Running...) {
		if _, ok := m.wanted[r.ID]; !ok {
			m.removeConfig(ctx, r.ID)
		}
	}
	// A config that only an older generation or the draining slot still carries (a rebuild
	// that left it out, a search that took it out) goes from there too (7.5, removed or
	// disabled): its credential must not stay for the rest of a drain.
	for _, id := range m.onlyInOldSlots() {
		if _, ok := m.wanted[id]; !ok && m.running(id) == nil {
			m.removeFromOld(ctx, id)
		}
	}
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
	for _, id := range m.order {
		c := m.wanted[id]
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
				continue
			}
			delete(m.st.Crashed, id) // another fragment ends the mark
		}
		if m.inSearch(id) {
			continue
		}
		if m.running(id) == nil && m.debtHolds(id, c) {
			// The config's good fragment waits for a verdict of the binary, and the pass that
			// asked has just been told there is none. The wanted fragment is the one that
			// stopped the start, so it does not go in ahead of the good one: with a ctl that
			// comes back in the middle of this pass it would be tested and run first, and the
			// next pass would drop the debt as "put back by another path". A pass that finds
			// the ctl working restores the good fragment before this loop is reached
			// (retestRestored). An edit is not held: nothing has judged it.
			continue
		}
		if r := m.running(id); r != nil && r.Hash == c.hash {
			if accKey(r.Accepted) != c.acc && !m.acceptNewList(r, c) {
				// The admin changed the accepted list of the fragment that runs, and the
				// list no longer makes it valid: it is judged like an edit, and the running
				// generation stays as last_good (B5 r3-3).
				if !m.waitsForAdmin(c) {
					m.between(ctx)
					m.applyOne(ctx, c)
				}
				continue
			}
			// The location and the priority are not part of the fragment, so an edit of either
			// leaves the hash alone: the running record, the list dns reads, the heartbeat and
			// the good file must follow the wanted config or the old location keeps serving it.
			if r.Location != c.Location || r.Priority != c.Priority {
				r.Location, r.Priority = c.Location, c.Priority
				if g, ok := m.readGood(id); ok && g.Hash == r.Hash {
					m.writeGood(*r)
				}
			}
			if s := m.status[id]; s == nil || s.hash != c.hash || s.acc != c.acc || s.kind != kApplied {
				m.setStatus(id, kApplied, "", c.hash)
			}
			continue
		}
		if m.waitsForAdmin(c) {
			continue // refused for this very fragment: waits for the admin
		}
		if m.guardLost() {
			return
		}
		m.between(ctx)
		m.applyOne(ctx, c)
		if _, owed := m.st.Restore[id]; owed && m.running(id) != nil {
			// An edit that runs takes the place of the good fragment the debt was for.
			m.forgive(id)
		}
	}
	_ = m.saveState()
	m.runRebuild(ctx)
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
// marked to be tried again (rbFail).
func (m *Manager) waitsForAdmin(c *cfgRec) bool {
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
	if err := m.writeSlotFiles(m.st.Slot, m.version, m.st.Running); err != nil {
		m.retryIn(m.retryDelay())
		return
	}
	if m.opt.Units.Start(ctx, m.st.Slot) != nil {
		m.retryIn(m.retryDelay())
		return
	}
	if m.guardLost() {
		// The guard went off between the check and the start: the watcher's stop came
		// first, so this start would leave a slot up with no guard.
		m.stopSlots(ctx)
		return
	}
	m.st.BaseSig = m.baseSignature()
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
	return writeFile(m.opt.Layout.SlotVersion(slot), []byte(version+"\n"), 0o644)
}

func (m *Manager) writeActive() error { return m.writeSlotFiles(m.st.Slot, m.version, m.st.Running) }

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
	if old != nil && (stateful || old.Stateful) || m.rb != nil {
		// The change of a stateful config, and any change while a rebuild is queued,
		// goes through the idle slot (step 5).
		m.setStatus(c.hex, kPending, "", c.hash)
		m.queueRebuild(rbAdd, "")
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
		m.removeHandlers(ctx, slot, ver, rec)
		m.st.Trial = nil
		if !binaryRefused(err) {
			// ctl.sock did not answer: that says nothing about this fragment.
			_ = m.saveState()
			m.pendingAgain(c)
			return
		}
		m.refuse(c, old, errText(err, c.Fragment))
		m.queueRebuild(rbAPI, "")
		_ = m.saveState()
		return
	}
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
		m.removeHandlers(ctx, slot, ver, rec)
		m.st.Trial = nil
		_ = m.saveState()
		m.pendingAgain(c)
		return
	}
	if processEnded(st, after) {
		m.trialCrashed(ctx, c, rec, old)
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
	_ = m.writeActive()
	h := &health{}
	h.observe(ok, lat)
	m.hl[c.hex] = h
	m.nextPr[c.hex] = m.opt.Now().Add(m.spread(c.hex))
	m.setStatus(c.hex, kApplied, "", c.hash)
	_ = m.saveState()
	m.publish()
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
	m.afterRestart()
}

// removeHandlers takes one generation out of a slot, rule first so no new
// connection is routed to it, then the inbound, then the outbounds. A refusal by the
// binary is not an error here: the tag may already be gone, and `rmo` of an unknown tag
// exits 0 while `rmi` exits 1 (B0 E05). A call that did not get through at all
// (ctl.sock down, a timeout) is different: the handler, and the credential in it, may
// still be live, so it is reported and a caller that is removing a config on purpose
// asks for the rebuild that leaves it behind (7.5 step 5, "an API error").
func (m *Manager) removeHandlers(ctx context.Context, slot, version string, r runRec) (notReached bool) {
	rule, in, outs := removeTags(r)
	note := func(err error) {
		if err != nil && !binaryRefused(err) {
			notReached = true
		}
	}
	note(m.ctlDo(ctx, version, slot, sock.OpRmRules, []string{rule}, nil))
	note(m.ctlDo(ctx, version, slot, sock.OpRmIn, []string{in}, nil))
	for len(outs) > 0 {
		n := min(len(outs), sock.MaxCtlTags)
		note(m.ctlDo(ctx, version, slot, sock.OpRmOut, outs[:n], nil))
		outs = outs[n:]
	}
	return notReached
}

// removeConfig is "Removed or disabled" of 7.5: at once every file that holds it is
// rewritten without it, its good file and mark are deleted, its address leaves the
// list and its handlers are removed from the active slot and from a draining one.
// A stateful config is removed by the rebuild instead.
func (m *Manager) removeConfig(ctx context.Context, id string) { m.removeConfigKeeping(ctx, id, false) }

// removeConfigKeeping is removeConfig that can leave the good file, for a removal that
// judged nothing about the fragment (an agent with no table for the release, B5 r2-7).
func (m *Manager) removeConfigKeeping(ctx context.Context, id string, keepGood bool) {
	r := m.running(id)
	if r == nil {
		return
	}
	rec := *r
	m.dropRunning(id)
	delete(m.st.Gens, id)
	delete(m.st.Crashed, id)
	delete(m.status, id)
	delete(m.hl, id)
	delete(m.nextPr, id)
	m.forgive(id)
	if !keepGood {
		m.deleteGood(id)
	}
	if rec.Stateful {
		// `rmo` would leave its device or session up (finding 4); the rebuild leaves it
		// behind with the old slot. A wireguard device must not outlive the switch.
		if hasWireguard(rec.Frag) {
			m.hadWG = true
		}
		_ = m.writeActive()
		_ = m.saveState()
		m.publish()
		m.queueRebuild(rbRemove, "")
		return
	}
	_ = m.writeActive()
	// The address leaves the list before the handlers go (7.5): the ctl calls below take time, and until dns
	// has the new list it would still route to a listener that is closing. step() publishes only after the
	// whole reconcile, so the list named the removed config for a while after its port was closed.
	// The older generations and the draining slot leave state first, so draining[] does not name them either.
	old := m.takeOutOfOld(id)
	m.publish()
	if m.removeHandlers(ctx, m.st.Slot, m.version, rec) {
		// The handler may still be live with its credential: a rebuild leaves it behind.
		m.queueRebuild(rbAPI, "")
	}
	m.finishOld(ctx, old)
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
// only, so that the next publish() no longer names its address in draining[]. The handlers
// are removed afterwards by finishOld (7.5: the address leaves the list first, from every
// slot, then the handlers go).
func (m *Manager) takeOutOfOld(id string) (h oldHold) {
	keep := m.st.Retired[:0]
	for _, rt := range m.st.Retired {
		if rt.Rec.ID == id {
			h.gens = append(h.gens, rt.Rec)
			continue
		}
		keep = append(keep, rt)
	}
	m.st.Retired = keep
	if d := m.st.Drain; d != nil {
		keepD := d.Running[:0]
		for _, dr := range d.Running {
			if dr.ID == id {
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
	return h
}

// finishOld removes the handlers takeOutOfOld detached. A stateful config cannot be taken
// out of a live process (`rmo` leaves its device or session up), so the draining slot that
// holds it ends at once, as the removal of a stateful config does (7.5 step 5).
func (m *Manager) finishOld(ctx context.Context, h oldHold) {
	for _, rec := range h.gens {
		m.removeHandlers(ctx, m.st.Slot, m.version, rec)
	}
	d := m.st.Drain
	if d == nil {
		_ = m.saveState()
		return
	}
	for _, dr := range h.drain {
		m.removeHandlers(ctx, d.Slot, d.Version, dr)
	}
	if h.stateful {
		m.endDrain(ctx)
		return
	}
	_ = m.writeSlotFiles(d.Slot, d.Version, d.Running)
	_ = m.saveState()
}

// removeFromOld takes a config out of the older generations and the draining slot. The list is
// published between the two halves, as removeConfigKeeping does (7.5): until dns has the list without
// the copy's address, it would still route draining traffic to a listener whose handlers are closing.
func (m *Manager) removeFromOld(ctx context.Context, id string) {
	old := m.takeOutOfOld(id)
	m.publish()
	m.finishOld(ctx, old)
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
func (m *Manager) supervise(ctx context.Context) {
	st, err := m.opt.Units.Status(ctx, m.st.Slot)
	if err != nil {
		return
	}
	m.slotUp = st.Active
	if !m.watch.known {
		m.watch = watchState{pid: st.PID, restarts: st.Restarts, known: true}
		return
	}
	if st.AutoRestart {
		// The only moment systemd still says how the process ended: once it starts the
		// unit again, Result is success and ExecMainStatus is 0 (UnitStatus.AutoRestart).
		// RestartSec is 2 s and a tick is 1 s, so a tick lands in it.
		if m.death == nil {
			m.death = &deathRec{result: st.Result, exit: st.ExitStatus}
		}
		return
	}
	if st.Restarts > m.watch.restarts || (st.PID != 0 && m.watch.pid != 0 && st.PID != m.watch.pid) {
		ended := IsEnd(st.Result, st.ExitStatus)
		if m.death != nil {
			ended = IsEnd(m.death.result, m.death.exit)
		}
		m.death = nil
		m.watch = watchState{pid: st.PID, restarts: st.Restarts, known: true}
		m.afterRestart()
		if ended {
			m.onEnd(ctx)
		} else {
			m.onStartFail(ctx)
		}
		return
	}
	if st.PID != 0 {
		m.watch.pid = st.PID
	}
}

func (m *Manager) hangCheck(ctx context.Context, now time.Time) {
	if m.rb != nil || now.Sub(m.lastHang) < m.t.HangEvery {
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

func (m *Manager) restartSlot(ctx context.Context) {
	_ = m.opt.Units.Stop(ctx, m.st.Slot)
	if !m.guardLost() && !m.socketsMissing() {
		_ = m.opt.Units.Start(ctx, m.st.Slot)
		if m.guardLost() {
			m.stopSlots(ctx)
		}
	}
	m.rewatch(ctx)
	m.afterRestart()
}

// onEnd counts an end outside a trial (a trial's end is handled by liveAdd).
func (m *Manager) onEnd(ctx context.Context) {
	m.lastEnd = m.opt.Now()
	if m.searching() {
		m.searchStep(ctx)
		return
	}
	if m.ends++; m.ends < 3 {
		return
	}
	m.ends = 0
	m.setEndsDown(true)
	if m.putBack(ctx) {
		return
	}
	m.searchStep(ctx)
}

// putBack is the third end: every config whose running fragment is not its good one
// is marked and runs its good fragment, or nothing. It reports whether any changed.
func (m *Manager) putBack(ctx context.Context) bool {
	changed := false
	var next []runRec
	for _, r := range m.st.Running {
		g, ok := m.readGood(r.ID)
		if ok && g.Hash == r.Hash {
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
	m.st.Running = next
	m.st.Retired = nil
	m.rewriteAndRestart(ctx)
	// A wanted fragment that got no status (nothing judged it) is tried by the next reconcile.
	m.queueReconcile()
	return true
}

func (m *Manager) rewriteAndRestart(ctx context.Context) {
	_ = m.writeActive()
	_ = m.saveState()
	m.restartSlot(ctx)
}

type searchRec struct {
	id   string
	hash string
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
func (m *Manager) searchStep(ctx context.Context) {
	now := m.opt.Now()
	if now.Before(m.noSearchTil) {
		return
	}
	cands := append([]runRec(nil), m.st.Running...)
	if len(cands) == 0 {
		if m.searching() {
			for _, s := range m.searchOut {
				delete(m.status, s.id) // so that reconcile adds them again
			}
			m.searchOut = nil
			m.noSearchTil = now.Add(m.t.NoSearch)
			m.queueReconcile()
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
	m.searchOut = append(m.searchOut, searchRec{id: pick.ID, hash: pick.Hash})
	m.dropRunning(pick.ID)
	m.setStatus(pick.ID, kRefused, "crash_suspect", pick.Hash)
	m.rewriteAndRestart(ctx)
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
	}
	m.st.Running = next
	m.rewriteAndRestart(ctx)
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
}

// forgive drops the debt of a config, with the hash it was against.
func (m *Manager) forgive(id string) {
	delete(m.st.Restore, id)
	delete(m.st.RestoreFailed, id)
	delete(m.st.RestoreFailedAcc, id)
	delete(m.st.RestoreStart, id)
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
	if s == nil || s.hash != c.hash || s.acc != c.acc || (s.kind != kRefused && s.kind != kLastGood) || !s.retryAt.IsZero() {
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
// hold the loop for the ctl's whole timeout (B5 r1-6).
func (m *Manager) retestRestored(ctx context.Context) {
	ids := make([]string, 0, len(m.st.Restore))
	for id := range m.st.Restore {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for i, id := range ids {
		hash, owed := m.st.Restore[id]
		if !owed {
			continue
		}
		if i > 0 {
			// A pass that did tests takes long: an end, a hang or a drain must not wait for
			// all of it, the same as between two configs of a reconcile.
			m.between(ctx)
		}
		if m.guardLost() {
			return
		}
		g, ok := m.readGood(id)
		c := m.wanted[id]
		if c == nil || !ok || g.Hash != hash || m.running(id) != nil {
			// Removed, the good file changed or gone, or already put back by another path
			// (an edit that runs counts): nothing is owed any more.
			if c == nil {
				// Removed: the good file holds the credentials, and after a restart no status
				// or running entry reaches it any more (B5 r2-1).
				m.deleteGood(id)
			}
			m.forgive(id)
			_ = m.saveState()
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
			m.forgive(id)
			why := m.restoreWhy(id, c.hash)
			m.st.Running = append(m.st.Running, rr)
			m.st.Gens[id] = rr.Gen
			if m.hl[id] == nil {
				m.hl[id] = &health{}
			}
			m.nextPr[id] = m.opt.Now().Add(m.spread(id))
			if judged {
				m.setStatus(id, kLastGood, why, c.hash)
			}
			m.rewriteAndRestart(ctx)
		}
	}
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

// quiet is an hour with no end: the count becomes 0 and the running set is the last
// good set, each fragment written to its good file where it differs (7.5 step 4).
func (m *Manager) quiet(ctx context.Context) {
	m.lastQuiet = m.opt.Now()
	m.ends = 0
	m.setEndsDown(false)
	if n := len(m.searchOut); n > 0 {
		// The config taken out last is the cause: it is marked, and the others come back
		// as first adds, one at a time.
		last := m.searchOut[n-1]
		m.st.Crashed[last.id] = last.hash
		m.setStatus(last.id, kRefused, "crash_suspect", last.hash)
		for _, s := range m.searchOut[:n-1] {
			delete(m.status, s.id)
		}
		m.searchOut = nil
		m.queueReconcile()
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
	keep := m.st.Retired[:0]
	for _, rt := range m.st.Retired {
		if now.UnixNano() >= rt.Until {
			m.removeHandlers(ctx, m.st.Slot, m.version, rt.Rec)
			continue
		}
		keep = append(keep, rt)
	}
	if len(keep) != len(m.st.Retired) {
		m.st.Retired = keep
		_ = m.saveState()
	}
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
	h.observe(r.ok, r.lat)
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
