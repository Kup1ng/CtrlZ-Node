package xray

import (
	"bytes"
	"context"
	"encoding/hex"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// rbReason is why a rebuild in the idle slot was asked for (7.5 step 5, 7.7).
type rbReason int

const (
	rbAdd       rbReason = iota + 1 // an add or an edit of a stateful config, or a change while one was queued
	rbBase                          // the node addresses of the base changed
	rbAPI                           // an API error while the process runs
	rbRemove                        // removal or disable of a stateful config
	rbStuck                         // a stuck remote (5.5)
	rbAllSilent                     // the memory of the uid (5.5)
	rbUpgrade                       // a new release (7.7)
)

// The journal lines of the slots (Options.Logf): what happened, why, and the slot by its letter.
const (
	rebuildLine    = "xray: rebuild in slot %s for %s"
	drainWaitLine  = "xray: the rebuild for %s waits for the drain of slot %s"
	switchLine     = "xray: switched to slot %s for %s; slot %s drains"
	switchStopLine = "xray: switched to slot %s for %s; slot %s stopped at once: %s"
	drainEndedLine = "xray: the drain of slot %s ended: %s"
	// A stop that failed is not journalled as done. The error's own words stay out of the line:
	// they are the service manager's.
	switchStuckLine = "xray: switched to slot %s for %s; slot %s was to stop at once (%s) and the stop failed"
	drainStuckLine  = "xray: the drain of slot %s ended: %s; the stop of its process failed"
)

// String is the reason as a journal line names it.
func (r rbReason) String() string {
	switch r {
	case rbAdd:
		return "an add or edit"
	case rbBase:
		return "a changed base"
	case rbAPI:
		return "an API error"
	case rbRemove:
		return "a removal"
	case rbStuck:
		return "a stuck remote"
	case rbAllSilent:
		return "the memory of the uid"
	case rbUpgrade:
		return "an upgrade"
	}
	return "an unknown reason"
}

// cutsDrain: the reasons that cannot wait for the idle slot to finish draining: an API error
// while the process runs, the removal of a stateful config and the memory of the uid. The
// draining slot stops first and its connections end (7.5 step 5). Everything else waits, at
// most 10 min, and cuts nothing. A change of the base waits too: nftables refuses the addresses
// it adds to the uid of Xray as well (5.5), a node's at once and the panel's at the agent's next
// host pass at the latest (agent.Config.PanelDeny), so the slot that runs on reaches none of them
// for the length of the drain, and the second of two changes of a node's bind addresses (9.1) no
// longer ends the connections that the first one left draining.
func (r rbReason) cutsDrain() bool { return r == rbAPI || r == rbRemove || r == rbAllSilent }

// givesWay: an add, an edit, an upgrade or a stuck remote only put something in. Merged with
// a request of another reason, the request takes that reason, which is what the healthy
// comparison reads (changesNoFragment, B5 r2-7).
func (r rbReason) givesWay() bool { return r == rbAdd || r == rbStuck || r == rbUpgrade }

type rebuildReq struct {
	reason  rbReason
	version string
	remote  string // for rbStuck
	tries   int
	// stalls counts the tests of a candidate release that timed out or were killed across all
	// the tries of this request: the second says the release itself hangs (B5 r2-3).
	stalls int
	// longWaits counts the rounds of failures of the node itself (ctl, files, units) that an
	// upgrade waited out; a bounded number of them ends in a blocked upgrade, the one signal
	// the owner gets (7.7 step 5, B5 r1-8).
	longWaits int
	retryAt   time.Time
	// stuck and allSilent say which latches of 5.5 this request holds, also when it was
	// merged into a request of another reason.
	stuck, allSilent bool
	// cut is set by any reason of this request that cannot wait for a drain (cutsDrain),
	// whichever of them came first.
	cut bool
	// waitSaid is set once the journal has said that this request waits for a drain.
	waitSaid bool
	// refused holds what a candidate release's own check said about a config while this request
	// renders the new slot (config id in hex -> text). It is never written to a config's status
	// during the render: the status is the running release's verdict, and a request that ends
	// blocked must leave it as it was (XLAB-r1-1, D106). switchTo stamps it when the candidate
	// does become the running release; blockUpgrade reports it in the upgrade's result.
	refused map[string]string
	// inSlot is the set of configs (hex) that went into the new slot in the last pass. A refusal
	// names a cause of a blocked upgrade only for a config that is not in it: one whose carried
	// fragment passed is in the slot, and a block by a crash or a start failure is not its doing
	// (XU-r1-4). Nil while a pass has not finished its render.
	inSlot map[string]bool
	// leftOut is the changes this request renders no more (config id in hex to the wanted hash
	// and list): their exit did not answer, or they stood in the way of a removal. The configs
	// keep their running fragment in the next pass.
	leftOut map[string]string
	// due is the held changes that this request was a try of (config id in hex).
	due map[string]bool
	// probeFirst: the request is only the next try of held changes. They are probed alone
	// first, so that a try that fails doubles no other exit's device or session.
	probeFirst bool
}

// leaveOut takes a change out of this request.
func (r *rebuildReq) leaveOut(c *cfgRec) {
	if r.leftOut == nil {
		r.leftOut = map[string]string{}
	}
	r.leftOut[c.hex] = c.hash + c.acc
}

// leftOutFor is false once the admin has edited the change again.
func (r *rebuildReq) leftOutFor(c *cfgRec) bool { return r.leftOut[c.hex] == c.hash+c.acc }

// candidateRefusal records the verdict of the release this request builds for a config, when that
// release is not the running one, and says so. For the running release it records nothing, and the
// caller stamps the status as before.
func (m *Manager) candidateRefusal(rb *rebuildReq, version string, c *cfgRec, text string) bool {
	if version == m.version {
		return false
	}
	if rb.refused == nil {
		rb.refused = map[string]string{}
	}
	// The wanted fragment's verdict comes first; the verdict on the fragment that runs now adds
	// nothing for a config that is already named.
	if _, ok := rb.refused[c.hex]; !ok {
		rb.refused[c.hex] = text
	}
	return true
}

// isUpgrade: a request that carries a version is the switch to a new release (7.7), also
// when another reason was merged into it, so its end is reported as an upgrade's.
func (r *rebuildReq) isUpgrade() bool { return r.reason == rbUpgrade || r.version != "" }

// queueRebuild asks for a rebuild. A request that stops the draining slot stays one
// whatever is merged into it, and an upgrade keeps its version.
func (m *Manager) queueRebuild(reason rbReason, version string) {
	if m.rb == nil {
		m.rb = &rebuildReq{reason: reason, version: version}
	} else {
		m.rb.probeFirst = false // something else was asked for too
		if reason == rbRemove {
			m.rb.retryAt = time.Time{} // a removal does not wait out another request's long wait
		}
		if !reason.givesWay() && m.rb.reason.givesWay() {
			m.rb.reason = reason
		}
		if reason == rbAllSilent {
			m.rb.reason = reason
		}
		if version != "" {
			m.rb.version = version
		}
	}
	switch reason {
	case rbStuck:
		m.rb.stuck = true
	case rbAllSilent:
		m.rb.allSilent = true
	}
	if reason.cutsDrain() {
		m.rb.cut = true
	}
}

type upgradeState struct {
	version string // the release in flight or last tried
	ok      bool
	failed  [][]byte
	blocked bool
	// refusals is the text with which the candidate release refused each config of failed that
	// the node itself found (config id in hex). It is the upgrade's result and nothing else: a
	// config's own status never carries it (XLAB-r1-1, D106). The hub's XrayUpgradeState has no
	// field for it, so it reaches the operator through the detail of xray_upgrade_refusal (the
	// node's journal line) until a shared change adds one.
	refusals map[string]string
}

func (m *Manager) upgradeView() *hubv1.XrayUpgradeState {
	// Version and Ok are a result (7.7: the last upgrade tried, its result). An upgrade in flight, the
	// wait for the switch or for a retry, has none yet, and the hub reads a version with ok false as
	// blocked: sending it would raise xray_upgrade_blocked for every healthy upgrade.
	u := &hubv1.XrayUpgradeState{FailedIds: m.upgrade.failed}
	if m.upgrade.ok || m.upgrade.blocked {
		u.Version, u.Ok = m.upgrade.version, m.upgrade.ok
		// Blocked is the node's own verdict (G-PG1-19): the hub raises xray_upgrade_blocked at once
		// for it instead of inferring the state after UpgradeBlockedAfter. It is never set with Ok.
		u.Blocked = m.upgrade.blocked && !m.upgrade.ok
	}
	// Fetched is the newest release that is installed and allowed and is not the one
	// running: the bundle the admin fetched and the owner installed.
	for _, v := range m.allowed() {
		if v != m.version {
			u.Fetched = v
		}
	}
	if u.Fetched == "" && u.Version == "" && !u.Ok && len(u.FailedIds) == 0 {
		return nil
	}
	return u
}

func (m *Manager) allowed() []string {
	b, err := m.files.read(m.opt.Layout.Allow())
	if err != nil {
		return nil
	}
	var vs []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); xrayrun.ValidVersion(l) {
			vs = append(vs, l)
		}
	}
	sort.Slice(vs, func(i, j int) bool { return versionLess(vs[i], vs[j]) })
	return vs
}

func (m *Manager) lowestAllowed() string {
	if vs := m.allowed(); len(vs) > 0 {
		return vs[0]
	}
	return ""
}

func versionLess(a, b string) bool {
	pa, pb := strings.Split(a[1:], "."), strings.Split(b[1:], ".")
	for i := 0; i < 3 && i < len(pa) && i < len(pb); i++ {
		x, _ := strconv.Atoi(pa[i])
		y, _ := strconv.Atoi(pb[i])
		if x != y {
			return x < y
		}
	}
	return false
}

// pollCandidate is 7.7 step 4: xray.candidate holds "<version> <run id>", and the
// agent acts once per run id. xray.failed holds the version on its first line and
// the ids of the configs the new release refused on the others (7.7 step 3).
func (m *Manager) pollCandidate(ctx context.Context, now time.Time) {
	if now.Sub(m.lastCand) < m.t.CandidateEvery {
		return
	}
	m.lastCand = now
	if b, err := m.files.read(m.opt.Layout.Failed()); err == nil {
		lines := strings.Fields(string(b))
		if len(lines) > 0 && xrayrun.ValidVersion(lines[0]) {
			var ids [][]byte
			for _, l := range lines[1:] {
				if id, err := hex.DecodeString(l); err == nil && len(id) == 16 && len(ids) < 64 {
					ids = append(ids, id)
				}
			}
			// What the node itself found for this release stays: the root's file names ids only,
			// and the next poll must not wipe the texts or the ids the rebuild reported (XU-r1-2).
			var refusals map[string]string
			if m.upgrade.version == lines[0] {
				refusals = m.upgrade.refusals
				for _, id := range m.upgrade.failed {
					if len(ids) < 64 && !containsID(ids, id) {
						ids = append(ids, id)
					}
				}
			}
			if m.upgrade.version != lines[0] || !m.upgrade.blocked {
				m.alertUpgradeBlocked(refusals)
			}
			m.upgrade = upgradeState{version: lines[0], failed: ids, blocked: true, refusals: refusals}
		}
	}
	b, err := m.files.read(m.opt.Layout.Candidate())
	if err != nil {
		return
	}
	f := strings.Fields(string(b))
	if len(f) != 2 || !xrayrun.ValidVersion(f[0]) || len(f[1]) > 64 || f[1] == m.st.CandidateRun {
		return
	}
	if f[0] == m.version {
		m.st.CandidateRun = f[1]
		_ = m.saveState()
		return
	}
	// Once per run id: a restart of the agent in the middle does not start it again.
	m.st.CandidateRun = f[1]
	_ = m.saveState()
	m.upgrade = upgradeState{version: f[0]}
	m.queueRebuild(rbUpgrade, f[0])
}

// ---- the rebuild -------------------------------------------------------------------

// runRebuild is 7.5 step 5 and 7.7 steps 4 to 6: render the idle slot with the
// wanted set, test, start, probe everything at once, and switch when the new slot
// has at least as many healthy configs as the old one within SwitchWait.
func (m *Manager) runRebuild(ctx context.Context) {
	rb := m.rb
	if rb == nil || !m.guardOn || m.cur == nil || ctx.Err() != nil || m.guardLost() {
		return
	}
	// While the node is not well the rebuild waits and costs no try.
	if m.opt.Now().Before(rb.retryAt) || m.hostFault() != "" {
		return
	}
	// An end that was read and is not counted yet is counted first: the switch would take the new
	// slot's process for the one that is watched and forget it (7.5 step 4).
	if m.death != nil && IsEnd(m.death.result, m.death.exit) {
		return
	}
	if m.socketsMissing() {
		// The rebuild waits and costs no try: reconcile already refuses the wanted configs
		// with noSocketsText, which a working count clears. Spending tries here would leave
		// a refusal and a retry timer of five minutes behind a count that healed (NX-r3-2).
		return
	}
	if m.st.Drain != nil {
		if !rb.cut {
			if !rb.waitSaid {
				rb.waitSaid = true
				m.opt.Logf(drainWaitLine, rb.reason, m.st.Drain.Slot)
			}
			for _, id := range m.order {
				if m.status[id] == nil {
					m.setStatus(id, kPending, "", m.wanted[id].hash)
				}
			}
			return
		}
		m.endDrain(ctx, "a rebuild for "+rb.reason.String()+" cannot wait")
		m.publish() // without its addresses, before the new slot listens on them
	}
	version := rb.version
	if version == "" {
		version = m.version
	}
	rb.refused, rb.inSlot = nil, nil // each pass judges again
	// Noted before anything can end the request: whatever does, these have had their turn. One
	// that the pass keeps out had none, and its time stands.
	for _, c := range m.wanted {
		if m.held(c) != nil && !m.waitsForAdmin(c) && !m.keptOut(c) {
			if rb.due == nil {
				rb.due = map[string]bool{}
			}
			rb.due[c.hex] = true
		}
	}
	tbl, known := m.tableFor(version)
	if !known {
		// A release this build has no allow list for is judged by no other release's
		// list (7.2): nothing is rendered, the old slot stays.
		m.blockUpgrade(rb)
		m.rbDone(rb, false)
		return
	}
	idle := otherSlot(m.st.Slot)
	sig := m.baseSignature()
	m.rbBroken = false
	var recs []runRec
	port := FirstPort
	for _, id := range m.order {
		c := m.wanted[id]
		if m.inSearch(id) || rb.probeFirst && m.held(c) == nil {
			continue
		}
		if m.guardLost() {
			return // the per-config tests take long: the watcher may have cut the slots meanwhile
		}
		if m.removalWaits() {
			return // the request stays and costs no try; the removal goes first (removalWaits)
		}
		rec, ok, fatal := m.renderForRebuild(ctx, rb, version, tbl, idle, c, port)
		if fatal {
			m.rbFail(rb, m.fatalWhy())
			return
		}
		if !ok && !rb.probeFirst {
			// The wanted fragment is out (marked, refused, or waiting for the admin), but a
			// generation of it runs: its last good fragment goes on (7.5 step 1,
			// last_good), or the rebuild would take its exit away.
			if old := m.running(id); old != nil {
				rec, ok, fatal = m.carryRunning(ctx, rb, version, tbl, idle, c, old, port)
				if fatal {
					m.rbFail(rb, m.fatalWhy())
					return
				}
			}
		}
		if ok {
			recs = append(recs, rec)
			port++
		}
	}
	rb.inSlot = make(map[string]bool, len(recs))
	for _, r := range recs {
		rb.inSlot[r.ID] = true
	}
	// Everything this request was for has been left out: no new slot is needed, and none is
	// started that would double the other exits for nothing.
	if rb.probeFirst && len(recs) == 0 || len(rb.leftOut) > 0 && rb.reason == rbAdd && !rb.isUpgrade() && !rb.stuck && !rb.allSilent &&
		!m.removalIn(m.st.Slot) && sig == m.st.BaseSig && m.sameAsRunning(recs) {
		m.rbDone(rb, false)
		return
	}
	// The new slot must hold at least as many healthy configs as the old one. A config
	// that the new release refuses in both of its fragments is missing from it, and so
	// blocks an upgrade (7.7 steps 3 and 5).
	need := 0
	for _, r := range m.st.Running {
		if m.effectiveHealthy(r.ID) {
			need++
		}
	}
	if rb.probeFirst {
		need = len(recs) // wait for all of the changes that are tried
	}
	if m.guardLost() || m.removalWaits() {
		return // nothing is written: the slot file holds every credential
	}
	// The idle slot may still run an older rendering: a rebuild that an agent restart cut
	// short leaves it up, and `systemctl start` does nothing for an active unit, so the
	// probes below would greet the stale process and the switch would put it in charge
	// (B5 r1-1). It is stopped, with its file, before the new file is written.
	m.opt.Logf(rebuildLine, idle, rb.reason)
	m.abandonIdle(ctx, idle)
	if st, err := m.opt.Units.Status(ctx, idle); err != nil || st.Active {
		m.rbFail(rb, "units")
		return
	}
	if err := m.writeSlotFiles(idle, version, recs); err != nil {
		if m.writeActive() != nil {
			return // the disk and not the rebuild: it waits and costs no try (hostFault)
		}
		m.rbFail(rb, "files")
		return
	}
	// The guard is read right before the start and right after it: a slot that comes up
	// after the watcher stopped both would serve with no nft rule (5.5), and every
	// second of it counts.
	if m.guardLost() {
		m.dropSlotFile(idle)
		return
	}
	startErr := m.opt.Units.Start(ctx, idle)
	if m.guardLost() {
		m.abandonIdle(ctx, idle)
		return // syncGuard drops the request
	}
	if startErr != nil || !m.waitUp(ctx, idle, m.t.StartWait) {
		m.abandonIdle(ctx, idle)
		if m.guardLost() {
			return // syncGuard drops the request
		}
		m.rbFail(rb, "start")
		return
	}
	started, serr := m.opt.Units.Status(ctx, idle)
	results, healthy := m.probeAll(ctx, idle, recs, need, rb.reason == rbAllSilent)
	after, aerr := m.opt.Units.Status(ctx, idle)
	// Read after the unit: a stop by the watcher sets the guard before it stops, so a
	// guard that is still on here means the end below was not the agent's own (7.5 step 4).
	if m.guardLost() {
		m.abandonIdle(ctx, idle)
		return
	}
	if serr == nil && aerr != nil {
		// An unreadable unit proves no end: nothing is marked, and the request is tried again.
		m.abandonIdle(ctx, idle)
		m.rbFail(rb, "units")
		return
	}
	if serr == nil && processEnded(started, after) {
		// The new slot's process ended before the switch: whatever this rebuild adds or
		// changes is marked as the cause, as a trial's end is (7.5 step 4), and the old
		// slot stays.
		m.abandonIdle(ctx, idle)
		m.markRebuildCrash(recs)
		m.blockUpgrade(rb)
		m.rbDone(rb, false)
		return
	}
	if m.removalWaits() {
		// A removal does not wait for the probes, and the set they ran on holds the removed exit.
		// Nothing is judged from them.
		m.abandonIdle(ctx, idle)
		return
	}
	if rb.probeFirst {
		// Only the changes that are tried again ran.
		m.abandonIdle(ctx, idle)
		if anyAnswered(results) {
			rb.probeFirst = false
			return // the next pass puts them in beside the others
		}
		for _, r := range recs {
			if c := m.wanted[r.ID]; c != nil && m.held(c) != nil {
				m.hold(c, m.holdKind(c.hex), notAnsweringText)
			}
		}
		m.rbDone(rb, false)
		return
	}
	// A change that does not answer never takes the place of a generation that does, whatever
	// the count of healthy configs says: a new exit beside it must not make up the number.
	if bad := m.unanswered(recs, results); len(bad) > 0 {
		m.abandonIdle(ctx, idle)
		for _, c := range bad {
			rb.leaveOut(c)
			// A candidate release's pass stamps nothing on the running one (D106): rbDone has
			// these judged again, by the release that then runs.
			if !rb.isUpgrade() {
				m.hold(c, kLastGood, notAnsweringText)
			}
		}
		return // the next pass carries their running fragments
	}
	removal := m.removalIn(m.st.Slot) && !rb.isUpgrade()
	if healthy < need && rb.reason != rbAllSilent && !m.changesNoFragment(rb, recs) && !(removal && m.sameAsRunning(recs)) {
		// The new slot is no better: it is stopped and the old one stays (7.7 step 5). Only a
		// request that changes no fragment is exempt (changesNoFragment, and a removal): one
		// flapping exit must not keep the new address list out of the slot (R9, B5 r2-7), or a
		// removed credential in the process.
		m.abandonIdle(ctx, idle)
		others := m.changed(recs)
		if removal && len(others) > 0 {
			// Another change does not keep a removed exit in the process: the next pass
			// carries only what runs, and that one switches.
			for _, c := range others {
				rb.leaveOut(c)
			}
			return
		}
		if !rb.isUpgrade() {
			// Without this the change would stay pending with no reason and nobody would ask again.
			for _, c := range others {
				m.hold(c, m.holdKind(c.hex), blockedText)
			}
		}
		m.blockUpgrade(rb)
		m.rbDone(rb, false)
		return
	}
	// The last look at the old slot's process, which the switch gives up. An end of it that fell
	// into this rebuild is left to supervise, or it would be counted by nobody: no step of a
	// search, and a quiet hour that names a cause the process ended without.
	old, oerr := m.opt.Units.Status(ctx, m.st.Slot)
	m.noteRead(ctx, oerr)
	if oerr != nil || m.endUnread(old) {
		m.abandonIdle(ctx, idle)
		return // the request stays and costs no try
	}
	m.switchTo(ctx, rb, idle, version, sig, recs, results)
	m.rbDone(rb, true)
}

// changesNoFragment: a pure base rebuild (the node addresses changed) whose every config
// goes in with the hash that runs now. Any other request, also a base change merged into
// an upgrade, an add or a stuck remote, must still pass the healthy comparison, or a worse
// new release or a failing new fragment would take the place of the old one (B5 r3-1, r3-5).
func (m *Manager) changesNoFragment(rb *rebuildReq, recs []runRec) bool {
	if rb.reason != rbBase || rb.isUpgrade() || rb.stuck || rb.allSilent {
		return false
	}
	return m.sameAsRunning(recs)
}

// sameAsRunning: every config goes in with the hash that runs now, and no config that is
// still wanted is left out.
func (m *Manager) sameAsRunning(recs []runRec) bool {
	in := map[string]bool{}
	for _, r := range recs {
		old := m.running(r.ID)
		if old == nil || old.Hash != r.Hash {
			return false
		}
		in[r.ID] = true
	}
	for _, r := range m.st.Running {
		// A running config that the new slot leaves out is a change too, unless it is gone.
		if !in[r.ID] && m.wanted[r.ID] != nil {
			return false
		}
	}
	return true
}

// changed are the configs that the new slot would run otherwise than the old one does.
func (m *Manager) changed(recs []runRec) []*cfgRec {
	var out []*cfgRec
	for _, r := range recs {
		old := m.running(r.ID)
		if c := m.wanted[r.ID]; c != nil && (old == nil || old.Hash != r.Hash) {
			out = append(out, c)
		}
	}
	return out
}

// guarded are the changes that would take the place of a generation and have to answer
// themselves for it (mustAnswer).
func (m *Manager) guarded(recs []runRec) []*cfgRec {
	var out []*cfgRec
	for _, c := range m.changed(recs) {
		if m.running(c.hex) != nil && m.mustAnswer(c) {
			out = append(out, c)
		}
	}
	return out
}

// unanswered are the guarded changes that did not answer.
func (m *Manager) unanswered(recs []runRec, results map[string]probeResult) []*cfgRec {
	var out []*cfgRec
	for _, c := range m.guarded(recs) {
		if !results[c.hex].ok {
			out = append(out, c)
		}
	}
	return out
}

func anyAnswered(results map[string]probeResult) bool {
	for _, p := range results {
		if p.ok {
			return true
		}
	}
	return false
}

// keptOut reports that no pass may try the wanted fragment of a config now: the crash search
// holds the config, or its good fragment has to be back first.
func (m *Manager) keptOut(c *cfgRec) bool {
	return m.inSearch(c.hex) || m.running(c.hex) == nil && m.goodFirst(c)
}

// renderForRebuild is the wanted fragment of a config as the new slot would run it.
// ok is false when the config stays out of it for now; fatal when the control
// socket did not answer, which says nothing about the fragment.
func (m *Manager) renderForRebuild(ctx context.Context, rb *rebuildReq, version string, tbl xrayschema.Table, idle string, c *cfgRec, port int) (rec runRec, ok, fatal bool) {
	old := m.running(c.hex)
	if m.st.Crashed[c.hex] == c.hash {
		return runRec{}, false, false // nothing renders a marked hash (7.5 step 4)
	}
	if rb.leftOutFor(c) {
		return runRec{}, false, false
	}
	if m.keptOut(c) {
		// The fragment that stopped the start, or a held change, waits behind the config's good
		// one (reconcile, goodFirst): a rebuild must not run it ahead of the restore (XD r1-4).
		return runRec{}, false, false
	}
	res := tbl.Check(c.Fragment, c.Accepted)
	if !res.OK() {
		if text := issueText(res); !m.candidateRefusal(rb, version, c, text) {
			m.refuse(c, old, text)
		}
		return runRec{}, false, false
	}
	if m.waitsForAdmin(c) && !rb.isUpgrade() {
		// Refused by the binary for this very fragment (an API error): it stays out
		// until it changes (step 5), though a new release gets another try. A base
		// rebuild carries the running fragment instead (B5 r3-5).
		return runRec{}, false, false
	}
	rec = runRec{ID: c.hex, Gen: m.st.Gens[c.hex] + 1, Port: port, Outs: len(outboundsOf(res.Normalized)), Hash: c.hash,
		Frag: res.Normalized, Location: c.Location, Priority: c.Priority, Stateful: tbl.Stateful(c.Fragment), Accepted: c.Accepted}
	cfg, err := slotConfig(m.base(idle), []runRec{rec})
	if err != nil {
		return runRec{}, false, false
	}
	if err := m.testConfig(ctx, version, cfg); err != nil {
		if !binaryRefused(err) {
			m.noteBroken(version, err)
			return runRec{}, false, true
		}
		// A refusal by a candidate release is not this config's state on the running one (D106).
		if text := errText(err, c.Fragment); !m.candidateRefusal(rb, version, c, text) {
			m.refuse(c, old, text)
		}
		return runRec{}, false, false
	}
	return rec, true, false
}

// noteBroken remembers that a rebuild of another release found its binary unable to run:
// the new release is at fault, not the control socket (B5 r1-5).
func (m *Manager) noteBroken(version string, err error) {
	if version == m.version {
		return
	}
	if binaryMissing(err) {
		m.rbBroken = true
		return
	}
	// A new release whose binary hangs or dies on a signal for a second test is broken
	// itself: one stall can be a busy node, two are not (B5 r2-3).
	if stalled(err) {
		if m.rb == nil {
			return
		}
		m.rb.stalls++
		if m.rb.stalls >= 2 {
			m.rbBroken = true
		}
	}
}

// fatalWhy names why a rebuild could not judge a fragment. A new release whose binary does
// not execute is a release that did not start (7.7 step 5): the upgrade is blocked after the
// short tries, not after the long waits that a node failure gets.
func (m *Manager) fatalWhy() string {
	if m.rbBroken {
		return "start"
	}
	return "ctl"
}

// carryRunning renders the fragment that a config runs now, for the new slot, when
// its wanted fragment cannot go in. A release that refuses it too leaves it out.
func (m *Manager) carryRunning(ctx context.Context, rb *rebuildReq, version string, tbl xrayschema.Table, idle string, c *cfgRec, old *runRec, port int) (rec runRec, ok, fatal bool) {
	// Checked against the table the slot is built with, whatever the release: the table
	// ships with the agent and is tightened over time, so a fragment that was good when it
	// went in is not carried into a new process once the table refuses it (B5 r2-5).
	res := tbl.Check(old.Frag, old.Accepted)
	if !res.OK() {
		if version == m.version {
			m.setStatus(c.hex, kRefused, "the running fragment is refused by the allow list now: "+issueText(res), c.hash)
		} else {
			m.candidateRefusal(rb, version, c, issueText(res))
		}
		return runRec{}, false, false
	}
	frag := res.Normalized
	rec = runRec{ID: c.hex, Gen: m.st.Gens[c.hex] + 1, Port: port, Outs: len(outboundsOf(frag)), Hash: old.Hash,
		Frag: frag, Location: c.Location, Priority: c.Priority, Stateful: old.Stateful, Accepted: old.Accepted}
	cfg, err := slotConfig(m.base(idle), []runRec{rec})
	if err != nil {
		return runRec{}, false, false
	}
	if err := m.testConfig(ctx, version, cfg); err != nil {
		fatal = !binaryRefused(err)
		if fatal {
			m.noteBroken(version, err)
		} else {
			m.candidateRefusal(rb, version, c, errText(err, old.Frag))
		}
		return runRec{}, false, fatal
	}
	return rec, true, false
}

// abandonIdle stops the idle slot and deletes its file, which holds credentials.
func (m *Manager) abandonIdle(ctx context.Context, idle string) {
	// The stop must not depend on the loop's context: an agent that is stopping has a
	// cancelled one, and the process would keep the credentials of the file in memory.
	_ = m.opt.Units.Stop(context.WithoutCancel(ctx), idle)
	m.dropSlotFile(idle)
}

// blockUpgrade is the end of an upgrade that did not come up (7.7 step 5).
func (m *Manager) blockUpgrade(rb *rebuildReq) {
	if !rb.isUpgrade() {
		return
	}
	m.upgrade.blocked = true
	m.upgrade.ok = false
	m.reportRefusals(rb)
	m.alertUpgradeBlocked(m.upgrade.refusals)
}

// alertUpgradeBlocked raises xray_upgrade_blocked and, when the node knows what the candidate
// refused, the text under a code of its own. The journal keeps one line a minute per code, and the
// text is the only operator-visible copy of the candidate's refusal (XU-r1-1): sharing the code
// with a blocked alert that has no text, such as the poll of a stale xray.failed file, would let
// that line hold back the one that carries it (XU-r2-1). Two different candidates refused within
// a minute still share the refusal code; the journal line is best effort, the hub's state is not.
func (m *Manager) alertUpgradeBlocked(refusals map[string]string) {
	m.opt.Alert.Alert(alert.Alert{Code: "xray_upgrade_blocked"})
	if d := refusalDetail(refusals); d != "" {
		m.opt.Alert.Alert(alert.Alert{Code: "xray_upgrade_refusal", Detail: d})
	}
}

// reportRefusals puts what the candidate refused into the upgrade's result (D106): the ids that
// the hub shows with the blocked upgrade, and the texts. The configs' own status is not touched.
// Only a config that is missing from the new slot is a cause of the block; one whose carried
// fragment went in is not named, so a crash or a start failure is not pinned on it (XU-r1-4).
func (m *Manager) reportRefusals(rb *rebuildReq) {
	if m.upgrade.version != rb.version {
		return
	}
	ids := make([]string, 0, len(rb.refused))
	for id := range rb.refused {
		if rb.inSlot != nil && !rb.inSlot[id] {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return
	}
	sort.Strings(ids)
	m.upgrade.failed = nil
	m.upgrade.refusals = map[string]string{}
	for _, id := range ids {
		b, err := hex.DecodeString(id)
		if err != nil || len(b) != 16 || len(m.upgrade.failed) >= 64 {
			continue
		}
		m.upgrade.failed = append(m.upgrade.failed, b)
		m.upgrade.refusals[id] = rb.refused[id]
	}
}

// maxRefusalDetail bounds the alert's detail so the journal line stays short. The texts are
// already redacted by errText and issueText.
const maxRefusalDetail = 600

// refusalDetail is the candidate release's text for each refused config, for the detail of
// xray_upgrade_refusal. The hub's XrayUpgradeState carries ids only, so this is the one place
// an operator reads what the new release objected to (XU-r1-1, D106).
func refusalDetail(refusals map[string]string) string {
	if len(refusals) == 0 {
		return ""
	}
	ids := make([]string, 0, len(refusals))
	for id := range refusals {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var b strings.Builder
	for _, id := range ids {
		if b.Len() > 0 {
			b.WriteString("; ")
		}
		b.WriteString("config " + id + ": " + refusals[id])
		if b.Len() >= maxRefusalDetail {
			break
		}
	}
	out := b.String()
	if len(out) > maxRefusalDetail {
		out = out[:maxRefusalDetail]
	}
	return strings.ToValidUTF8(out, "")
}

func containsID(ids [][]byte, id []byte) bool {
	for _, x := range ids {
		if bytes.Equal(x, id) {
			return true
		}
	}
	return false
}

// markRebuildCrash marks the hashes that a rebuild added or changed when the new
// slot's process ended before the switch (7.5 step 4, last bullet of "In a trial"):
// they are the ones that cannot have run before.
func (m *Manager) markRebuildCrash(recs []runRec) {
	for _, r := range recs {
		old := m.running(r.ID)
		if old != nil && old.Hash == r.Hash {
			continue
		}
		c := m.wanted[r.ID]
		if c == nil || c.hash != r.Hash {
			continue
		}
		m.st.Crashed[r.ID] = r.Hash
		if old != nil {
			m.setStatus(r.ID, kLastGood, "crashed", c.hash)
		} else {
			m.setStatus(r.ID, kRefused, "crashed", c.hash)
		}
	}
	_ = m.saveState()
}

func (m *Manager) dropSlotFile(slot string) {
	m.files.remove(m.opt.Layout.SlotJSON(slot))
	m.files.remove(m.opt.Layout.SlotVersion(slot))
}

// maxLongWaits is how many long waits an upgrade survives when the node itself fails.
const maxLongWaits = 3

// rbFail keeps the request and tries again later, three times; then the configs that
// waited for it are refused with a plain text, and the admin sees it. The refusal is
// the node's, not the fragment's, so it is tried again after a longer wait.
func (m *Manager) rbFail(rb *rebuildReq, why string) {
	rb.tries++
	if rb.tries < 3 {
		rb.retryAt = m.opt.Now().Add(30 * m.t.Tick)
		return
	}
	wait := 300 * m.t.Tick
	for _, id := range m.order {
		if s := m.status[id]; s != nil && s.kind == kPending {
			// A config whose fragment crashed (mark on the wanted hash) or whose good fragment
			// is owed a verdict waits for retestRestored or the next reconcile, not for this
			// rebuild. Refusing it with the node's text would hide the crash for the whole
			// outage and, with the retryAt, make the later verdict unreadable (XD r3-2).
			if c := m.wanted[id]; c != nil && (m.st.Crashed[id] == c.hash || (m.running(id) == nil && m.goodFirst(c))) {
				continue
			}
			// A config whose old generation runs stays last_good, not refused (7.5 step 1).
			kind := kRefused
			if m.running(id) != nil {
				kind = kLastGood
			}
			m.showStatus(id, kind, "the rebuild of the Xray slot failed: "+why, m.wanted[id].hash)
			m.status[id].retryAt = m.opt.Now().Add(wait)
		}
	}
	if rb.isUpgrade() && why != "start" && rb.longWaits < maxLongWaits {
		rb.longWaits++
		// The control socket or the slot files failed: nothing was judged about the new
		// release. The candidate run id is consumed, so the request itself is kept and tried
		// again after the long wait instead of being blocked (B5 r3-4). After maxLongWaits
		// rounds it is blocked with the alert, so a socket or a disk that stays broken shows
		// (B5 r1-8).
		rb.tries = 0
		rb.retryAt = m.opt.Now().Add(wait)
		m.retryIn(wait)
		return
	}
	// An upgrade whose new release did not start is blocked, not dropped silently (7.7 step 5).
	m.blockUpgrade(rb)
	m.retryIn(wait)
	m.rbDone(rb, false)
}

// rbDone ends a request, however it ended, and releases what it held.
func (m *Manager) rbDone(rb *rebuildReq, ok bool) {
	if m.rb == rb {
		m.rb = nil
	}
	if !ok {
		m.baseRetry()
		// A change that had joined a blocked upgrade has had no verdict: the running release
		// takes it up. reconcile leaves alone what is held, marked or refused.
		if rb.isUpgrade() {
			m.queueReconcile()
		}
	}
	m.rbEnded(rb)
	m.judgeLeftOut(rb)
	m.rearmHolds(rb.due)
	_ = m.saveState() // a hold that ended with the request leaves the record
}

// judgeLeftOut has a change that was left out without a hold (a candidate release's pass,
// or one that stood in the way of a removal) tried on its own: nothing has judged it.
func (m *Manager) judgeLeftOut(rb *rebuildReq) {
	for id := range rb.leftOut {
		if c := m.wanted[id]; c != nil && rb.leftOutFor(c) && m.held(c) == nil {
			m.setStatus(id, kPending, "", c.hash)
			m.queueReconcile()
		}
	}
}

// dropRebuild forgets the queued request (the guard went off, or what it was for has happened).
// A change of the base that it carried is asked for again: a process that could not be stopped
// runs on with the old refused addresses, and nothing else would rebuild it.
func (m *Manager) dropRebuild() {
	if rb := m.rb; rb != nil {
		m.rb = nil
		m.baseRetry()
		m.rbEnded(rb)
	}
}

// rbEnded clears the stuck latches of 5.5 that the request carried. A request merged
// into another one carries its flag along, so the latch is cleared when the merged
// request ends, not only when one that ran under its own reason does.
func (m *Manager) rbEnded(rb *rebuildReq) {
	m.stuck.rebuildEnded(rb.stuck, rb.allSilent)
}

// probeAll probes every config of the new slot at once, again and again until the
// healthy count reaches need and every guarded change has answered, or SwitchWait is over.
// The count alone is not enough: another exit can make it up, and a change would then be
// judged by its first probe, one lost or slow answer (a first WireGuard handshake) holding
// it. The results of the last round are what the new slot starts with.
func (m *Manager) probeAll(ctx context.Context, slot string, recs []runRec, need int, force bool) (map[string]probeResult, int) {
	must := m.guarded(recs)
	deadline := m.opt.Now().Add(m.t.SwitchWait)
	results := map[string]probeResult{}
	for {
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, 16)
		for _, r := range recs {
			wg.Add(1)
			sem <- struct{}{}
			go func() {
				defer func() { <-sem; wg.Done() }()
				lat, ok := m.opt.Prober.Probe(ctx, socksAddr(slot, r.Port), m.probeURLs())
				mu.Lock()
				if prev, had := results[r.ID]; !had || ok || !prev.ok {
					results[r.ID] = probeResult{id: r.ID, gen: r.Gen, ok: ok || prev.ok, lat: lat}
				}
				mu.Unlock()
			}()
		}
		wg.Wait()
		n := 0
		for _, p := range results {
			if p.ok {
				n++
			}
		}
		answered := !slices.ContainsFunc(must, func(c *cfgRec) bool { return !results[c.hex].ok })
		if n >= need && answered || ctx.Err() != nil || !m.opt.Now().Before(deadline) || m.removalWaits() {
			return results, n
		}
		if !m.sleep(ctx, m.poll()) {
			return results, n
		}
	}
}

// switchTo moves the map to the new slot: the old slot drains 10 min and stops, or
// stops at once when a wireguard outbound is in the wanted set or in the old slot's
// running set, when the memory of the uid asked for the rebuild, or when the old slot's
// process never carried an exit (7.5 step 5).
func (m *Manager) switchTo(ctx context.Context, rb *rebuildReq, idle, version, sig string, recs []runRec, res map[string]probeResult) {
	oldSlot, oldVersion, bare := m.st.Slot, m.version, m.st.Bare
	// The candidate is the running release from here on, so what it said about each config is now
	// that config's state, stamped against the generation that ran before the switch (D106).
	for _, id := range m.order {
		if text, ok := rb.refused[id]; ok && m.wanted[id] != nil {
			m.refuse(m.wanted[id], m.running(id), text)
		}
	}
	oldRunning := append([]runRec(nil), m.st.Running...)
	for _, rt := range m.st.Retired {
		oldRunning = append(oldRunning, rt.Rec)
	}
	wg := m.hadWG
	for _, r := range append(append([]runRec(nil), recs...), oldRunning...) {
		if hasWireguard(r.Frag) {
			wg = true
		}
	}
	// A removed wireguard exit that the old process still holds counts too: hadWG does not
	// outlive a restart of the agent. What was left in the new slot's letter went with its
	// old process.
	leaving := m.st.Leaving[:0]
	for _, l := range m.st.Leaving {
		if l.Slot == idle {
			continue
		}
		wg = wg || l.WG
		leaving = append(leaving, l)
	}
	m.st.Leaving = leaving
	m.hadWG = false
	// The new slot's file was written for this start. An older one that could not be written
	// since may name a removed exit, so a drain must not be restarted from it.
	stale := m.st.Stale
	m.st.Stale = false
	m.st.Slot, m.version, m.st.Version = idle, version, version
	// The other slot is another one now: what was said of a stop that failed was of the old one.
	m.idleStopFailed, m.restartStopFailed = false, false
	m.silentAdds = 0
	m.st.BaseSig = sig
	// Another base was asked for and taken back while it waited: asked for again, it is new.
	if m.baseTried != sig {
		m.baseTried = ""
	}
	m.st.Running = recs
	m.st.Retired = nil
	// A slot with no exit is bare only if the one it leaves was: after the last exit is removed
	// the tenants go on through direct of the new slot, and it keeps its drain like any other.
	m.st.Bare = bare && len(recs) == 0
	for _, r := range recs {
		m.st.Gens[r.ID] = r.Gen
		h := &health{}
		if old := m.hl[r.ID]; old != nil && old.answered {
			h.answered = slices.ContainsFunc(oldRunning, func(o runRec) bool { return o.ID == r.ID && o.Hash == r.Hash })
		}
		if p, ok := res[r.ID]; ok {
			h.observe(p.ok, p.lat)
		}
		m.hl[r.ID] = h
		m.nextPr[r.ID] = m.opt.Now().Add(m.spread(r.ID))
		if c := m.wanted[r.ID]; c != nil && c.hash != r.Hash {
			// A last-good generation carried over: the wanted fragment stays refused. A held
			// change already says why, and stamping it again would end its hold.
			if m.held(c) == nil {
				text, again := "", time.Time{}
				if s := m.status[r.ID]; s != nil && s.hash == c.hash {
					text, again = s.err, s.retryAt // a failure of the node is tried again (rbFail)
				}
				m.setStatus(r.ID, kLastGood, text, c.hash)
				m.status[r.ID].retryAt = again
			}
		} else {
			m.setStatus(r.ID, kApplied, "", r.Hash)
		}
	}
	for id := range m.hl {
		if m.running(id) == nil {
			delete(m.hl, id)
		}
	}
	stopWhy := ""
	switch {
	case wg:
		stopWhy = "a wireguard exit"
	case rb.reason == rbAllSilent:
		stopWhy = "the memory of the uid"
	case bare:
		// A drain is for the connections made while the node had an exit, and this process never
		// had one, nor did any it was switched from. Not "has none now": an exit that was just
		// disabled leaves `direct` with connections that tenants opened beside it, on this slot
		// and on the one its removal starts, and they keep their 10 min. A new node comes
		// here when its first list meets a base that changed after its first slot had started,
		// and a drain kept a second process up for 10 min with every later change that needs the
		// idle slot waiting behind it. What ends with the stop is at most the connections of
		// `direct`, which the manager does not count.
		stopWhy = "it never carried an exit"
	}
	if stopWhy != "" {
		m.st.Drain = nil
	} else {
		if stale {
			m.dropSlotFile(oldSlot)
		}
		m.st.Drain = &drainRec{Slot: oldSlot, Version: oldVersion, Running: oldRunning,
			Until: m.opt.Now().Add(m.t.Drain).UnixNano()}
		m.opt.Logf(switchLine, idle, rb.reason, oldSlot)
	}
	if rb.isUpgrade() {
		m.upgrade.ok, m.upgrade.blocked = true, false
	}
	m.slotUp = true
	m.rewatch(ctx)
	m.lastPub = nil
	_ = m.saveState()
	m.refreshView()
	m.publish()
	if stopWhy == "" {
		return
	}
	// Only now: under the old list dns would go on dialling `direct` of a process that is on its
	// way down, for as long as the stop takes (TimeoutStopSec). An agent that dies in between
	// finds the slot idle and stops it at its start (recover).
	line := switchStopLine
	if m.opt.Units.Stop(ctx, oldSlot) != nil {
		line = switchStuckLine // superviseIdle stops it again, and alerts
	}
	m.dropSlotFile(oldSlot)
	m.opt.Logf(line, idle, rb.reason, oldSlot, stopWhy)
}

// endDrain stops the draining slot and deletes its file, which holds credentials. why is
// for the journal.
func (m *Manager) endDrain(ctx context.Context, why string) {
	d := m.st.Drain
	if d == nil {
		return
	}
	line := drainEndedLine
	if m.opt.Units.Stop(ctx, d.Slot) != nil {
		line = drainStuckLine // superviseIdle stops it again, and alerts
	}
	m.dropSlotFile(d.Slot)
	m.st.Drain = nil
	m.opt.Logf(line, d.Slot, why)
	m.notePorts()
	_ = m.saveState()
}

// superviseDrain ends the drain when its time is up or its process ended: a draining
// slot that ends is stopped and nothing is counted (7.5 step 4).
func (m *Manager) superviseDrain(ctx context.Context, now time.Time) {
	d := m.st.Drain
	if d == nil {
		return
	}
	if now.UnixNano() >= d.Until {
		m.endDrain(ctx, "its time is up")
		m.publish()
		return
	}
	st, err := m.opt.Units.Status(ctx, d.Slot)
	if err == nil && !st.Active {
		m.endDrain(ctx, "its process ended")
		m.publish()
	}
}

// recover is the start of the agent (7.5, last paragraph): it takes the map, the ports
// and the generations from the state, removes what a stop of the agent may have left
// (an older generation, a trial that was cut short) and only then lets the first list
// go out.
func (m *Manager) recover(ctx context.Context) {
	// The health on record from the earlier agent, before a list of this one replaces it.
	kept := m.st.Healthy
	m.version = m.st.Version
	if m.version == "" {
		m.version = m.lowestAllowed()
	}
	// The slots are read whatever the guard says: a trial's verdict must not depend on
	// whether the guard happens to be off at this start.
	live, livePID := false, 0
	st, err := m.opt.Units.Status(ctx, m.st.Slot)
	m.noteRead(ctx, err)
	// Unknown is not down: a slot that answers its greeting serves, and the first list says so.
	if m.unread && m.guardOn && !m.socketsMissing() && m.opt.Prober.Greet(ctx, socksAddr(m.st.Slot, DirectPort)) {
		m.slotUp = true
	}
	// An unreadable unit proves nothing: its process may run on with everything it held.
	unread := err != nil
	if !unread && st.Active {
		live, livePID = true, st.PID
		// With the count missing a live slot is one whose stop failed: it is not adopted as
		// up, and the tick stops it again (enforceNoCount).
		if m.guardOn && !m.socketsMissing() {
			m.slotUp = true
			m.watch = watchState{pid: st.PID, restarts: st.Restarts, known: true}
		}
	}
	trial := m.st.Trial != nil
	if t := m.st.Trial; t != nil {
		m.st.Trial = nil
		boot := m.opt.BootID()
		// same: the trial's process runs, or for all that is known it may.
		same := (live && livePID == t.PID || unread) && t.Boot == boot
		switch {
		case t.Boot == boot && !same && m.guardOn && !m.stoppedAtStart:
			// A trial of this boot with another process: the process ended in it. Not when
			// Run stopped the slots itself for a missing count (NX2-r1-1).
			m.st.Crashed[t.Rec.ID] = t.Rec.Hash
			// The mark says more than a hold of the same change did, and reconcile stamps it.
			if h := m.holds[t.Rec.ID]; h != nil && h.hash == t.Rec.Hash {
				delete(m.holds, t.Rec.ID)
				delete(m.status, t.Rec.ID)
			}
		case t.Rec.Stateful:
			// `rmo` would leave its device or session beside a second `ado`: step 5.
			// Its rule and inbound go at once and its port stays reserved until it does.
			if same && m.guardOn {
				m.noteUnused(m.st.Slot, t.Rec)
				m.tieLeaving(ctx)
				m.st.Gens[t.Rec.ID] = t.Rec.Gen
				_ = m.saveState()
				m.takeOut(ctx, m.st.Slot, m.version, t.Rec.ID, t.Rec.Gen)
			}
			m.queueRebuild(rbAdd, "")
		case same && m.guardOn:
			m.discard(ctx, m.st.Slot, m.version, t.Rec)
		}
	}
	// Also in a live slot that is not adopted (the count is not proven yet): it may be taken
	// up as it is, older generations and their credentials included. Only a unit that was read
	// and is not active holds nothing; otherwise each one goes on record, its port reserved,
	// until a call or the end of the process takes it out (sweepLeaving).
	if live || unread {
		var old []runRec
		for _, rt := range m.st.Retired {
			m.noteLeaving(m.st.Slot, rt.Rec)
			old = append(old, rt.Rec)
		}
		m.tieLeaving(ctx)
		_ = m.saveState()
		if m.guardOn {
			m.takeOutNoted(ctx, m.st.Slot, m.version, old)
		}
	}
	m.st.Retired = nil
	if m.st.Drain != nil {
		m.endDrain(ctx, "the agent started")
	}
	// The other slot is recorded nowhere but as the drain: a rebuild that the stop of the
	// agent cut short leaves its idle slot running with credentials, and the next rebuild
	// must not meet it (B5 r1-1).
	m.abandonIdle(ctx, otherSlot(m.st.Slot))
	m.sweepSlotTemps()
	// An agent that was stopped in a live add may have written the file with the generation that
	// was on trial: it is written from the record again, which holds the running set whole.
	if trial {
		_ = m.writeActive()
	}
	m.recheckRunning(ctx)
	if !m.guardOn {
		// The units are not tied to the agent: slots that outlived it keep serving, and
		// with the guard off (or no guard yet) they would be open proxies. Only a change of
		// the guard stops them otherwise (5.5).
		m.stopSlots(ctx)
		m.slotUp = false
	}
	_ = m.saveState()
	m.ensureActive(ctx)
	m.afterRestart()
	m.takeUpHealth(kept)
	m.refreshView()
	m.publish()
}

// sweepSlotTemps deletes what a write of a slot file left when the agent or the power stopped it
// between its temporary file and the rename (writeFile): a whole file with every credential of
// that moment, which no later write or removal reaches. The store's own sweep covers only the
// agent's state directory.
func (m *Manager) sweepSlotTemps() {
	dir := filepath.Dir(m.opt.Layout.SlotJSON("a"))
	for _, name := range m.files.list(dir) {
		if strings.HasPrefix(name, ".tmp-") {
			m.files.remove(filepath.Join(dir, name))
		}
	}
}

// baseRetry lets a base change that ended without a switch be asked for again: the
// running process keeps the old finalRules on `direct` and on the freedom hops, so a
// new panel or node address stays reachable through it until the rebuild succeeds
// (R9, B5 r2-7). It is tried every few minutes, not at every tick, because a rebuild
// holds a probe round.
func (m *Manager) baseRetry() {
	if m.baseTried != "" && m.baseSignature() != m.st.BaseSig {
		m.baseTried = ""
		m.retryIn(300 * m.t.Tick)
	}
}

// recheckRunning judges every fragment of the running set again against the allow list
// of the release the slot runs. The table ships with the agent and is tightened over
// time, and a config whose hash equals the wanted one is never checked again by
// reconcile, so without this a fragment that a new agent calls dangerous would run on
// until its admin edited it (B5 r2-5). What the table refuses is taken out like a
// removed config and shows `refused` with the issue.
func (m *Manager) recheckRunning(ctx context.Context) {
	tbl, known := m.table()
	if !known {
		// Fail closed, as applyOne does: with no table nothing can be judged, so nothing
		// stays up on trust. The good files stay, since the refusal is about this agent
		// build and not about the fragments (B5 r2-7).
		running := append([]runRec(nil), m.st.Running...)
		var ids []string
		for _, r := range running {
			ids = append(ids, r.ID)
		}
		m.removeConfigs(ctx, ids, true)
		for _, r := range running {
			m.setStatus(r.ID, kRefused, noTableRefusal, r.Hash)
		}
		return
	}
	var refused []runRec
	var ids, texts []string
	for _, r := range m.st.Running {
		if res := tbl.Check(r.Frag, r.Accepted); !res.OK() {
			refused, ids = append(refused, r), append(ids, r.ID)
			texts = append(texts, issueText(res))
		}
	}
	m.removeConfigs(ctx, ids, false)
	for i, r := range refused {
		m.setStatus(r.ID, kRefused, "the running fragment is refused by the allow list now: "+texts[i], r.Hash)
	}
}
