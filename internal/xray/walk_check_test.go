package xray

// The checks of the walk (walk_test.go). They compare what the manager says, lists, writes and
// does with what the fake process really runs. The four promises:
//  1. an edit that does not answer never replaces a working exit;
//  2. a removed exit and its credential leave the process within their limit, or an alert says
//     they did not;
//  3. no exit is dark or disturbed without its state saying so;
//  4. three ends put the last good set back, and an exit is named the cause only on what ran.

import (
	"bytes"
	"encoding/hex"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// walkGrace is the slack the walk gives anything that waits for a later tick or a retry.
const walkGrace = 45 * time.Second

// tagID is the config of a handler tag.
func tagID(tag string) byte {
	tag = strings.TrimPrefix(strings.TrimPrefix(tag, "in:"), "L")
	if len(tag) < 2 {
		return 0
	}
	n, err := strconv.ParseUint(tag[:2], 16, 8)
	if err != nil {
		return 0
	}
	return byte(n)
}

// recent reports whether the process is so new that the agent may not have seen it yet.
func (w *world) recent(p *wproc) bool { return w.now.Sub(p.since) < 3*time.Second }

// waits reports whether an edit has waited longer than its turn can take. A gate that was shut
// (the guard, the disk, the service manager) restarts the clock: no call was made behind it, so
// the node learns only afterwards what else keeps the edit out.
func (w *world) waits(n byte) bool {
	since, grace := w.askedAt[n], 3*walkGrace
	if w.well() {
		grace = 2*w.m.t.Drain + 2*walkGrace
		if w.wellSince.After(since) {
			since = w.wellSince
		}
	} else if w.badSince.After(since) {
		since = w.badSince
	}
	// With two faults, the end of one is where the node learns what else holds the edit.
	if w.clearedAt.After(since) {
		since = w.clearedAt
	}
	if w.shutAt.After(since) {
		since = w.shutAt
	}
	return w.now.Sub(since) > grace
}

type shownState struct {
	kind    hubv1.XrayConfigStateKind
	err     string
	healthy bool
	host    string // of the fragment the state speaks of
}

// states is what the Panel makes of a heartbeat: the state of another fragment than the wanted
// one is shown as pending with no text, unless it is last_good (adminapi stateView).
// saidOf is the exit the state of a config speaks of. The heartbeat of a last_good state
// carries the fragment that runs instead.
func (w *world) saidOf(n byte) string {
	if s := w.m.status[hexID(n)]; s != nil {
		return w.hosts[s.hash]
	}
	return ""
}

func (w *world) states() (map[byte]shownState, *hubv1.Heartbeat) {
	hb := &hubv1.Heartbeat{}
	w.m.Heartbeat(hb)
	out := map[byte]shownState{}
	for _, c := range hb.XrayConfigs {
		n := c.Id[0]
		s := shownState{c.State, c.Error, c.Healthy, w.hosts[hexHash(c.FragmentSha256)]}
		if len(c.FragmentSha256) > 0 && c.State != kLastGood && hexHash(c.FragmentSha256) != w.sent[n] {
			s.err = ""
		}
		out[n] = s
	}
	return out, hb
}

// marks is promise 4: a new crash mark names only what a process that ended really ran, and the
// search takes one config out per end.
func (w *world) checkMarks(hb *hubv1.Heartbeat, states map[byte]shownState) {
	m := w.m
	for id, h := range m.st.Crashed {
		if w.marks[id] == h {
			continue
		}
		host := w.hosts[h]
		// The set may have changed since the end that decided, and another process have ended.
		held := slices.ContainsFunc(w.ends[max(0, min(len(w.ends), w.marked)-3):], func(e endRec) bool { return e.held[host] })
		// (4) a third end puts in nothing but what a quiet hour has called good.
		if n := tagID(id); states[n].err != "crash_suspect" {
			if h := w.running(n); h != "" && w.lastRan[n] != "" && h != w.lastRan[n] && h != w.wanted[n] && !w.proven[h] {
				w.failf("Unproven: the third end put %s in for config %d, and no quiet hour has run it", h, n)
			}
		}
		if s := states[tagID(id)]; s.err == "crash_suspect" {
			if d := w.now.Sub(w.brokenAt); !w.brokenAt.IsZero() && d < m.t.QuietHour-5*time.Second {
				w.failf("Cause: %s named the cause %v after a slot that did not start", host, d)
			}
			held = slices.ContainsFunc(w.ends, func(e endRec) bool { return e.held[host] })
			for _, e := range w.ends {
				if d := w.now.Sub(e.at); !e.trial && !e.at.After(w.tickAt) && d < m.t.QuietHour-5*time.Second {
					w.failf("Cause: %s named the cause %v after an end", host, d)
				}
				if at, out := w.outAt[tagID(id)]; out && !e.trial && e.at.After(at) && !e.held[host] {
					w.failf("Cause: %s named the cause, and the process ended without it after it was taken out", host)
				}
			}
		}
		if !held {
			w.failf("Blame: %s of config %d is marked, and the process that ended did not run it", host, tagID(id))
		}
		w.everMark[id+h] = true
		w.judged[host] = true
		if w.working[tagID(id)] == host {
			delete(w.working, tagID(id))
		}
	}
	w.marks = map[string]string{}
	for id, h := range m.st.Crashed {
		w.marks[id] = h
	}
	w.marked = len(w.ends)
	suspects := 0
	for _, c := range hb.XrayConfigs {
		n := c.Id[0]
		// taken out of a process, not a suspect that is enabled again
		if c.Error == "crash_suspect" && (w.outNow[n] || w.prev != nil && w.prev.host[n] != "") {
			suspects++
		}
	}
	if d := suspects - w.suspects; d > 0 && len(w.ends) == w.endsSeen {
		w.failf("StepWithoutEnd: %d configs taken out and no process ended", d)
	} else if d > 1 && len(w.ends)-w.endsSeen < d {
		w.failf("OneAtATime: %d configs taken out at %d ends", d, len(w.ends)-w.endsSeen)
	}
	if suspects > w.suspects {
		w.endsSeen = len(w.ends)
	}
	w.suspects = suspects
	for _, c := range hb.XrayConfigs {
		n := c.Id[0]
		if c.Error != "crash_suspect" {
			delete(w.outNow, n)
			delete(w.outAt, n)
		} else if w.prev != nil && w.prev.host[n] != "" {
			w.outNow[n], w.outAt[n] = true, w.now
		}
	}
}

// checkHeld is what all of it rests on (7.5): what runs is in the active process and in the active
// slot's file, and whatever more either of them holds is on a record.
func (w *world) checkHeld() {
	m := w.m
	known := map[string]bool{}
	for _, r := range m.st.Running {
		known[inTag(r.ID, r.Gen)] = true
	}
	for _, r := range m.st.Retired {
		known[inTag(r.Rec.ID, r.Rec.Gen)] = true
	}
	for _, l := range m.st.Leaving {
		if l.Slot == m.st.Slot {
			known[inTag(l.ID, l.Gen)] = true
		}
	}
	if t := m.st.Trial; t != nil {
		known[inTag(t.Rec.ID, t.Rec.Gen)] = true
	}
	held := func(name string, p *wproc) {
		if p == nil {
			return
		}
		for _, r := range m.st.Running {
			if _, ok := p.ins[inTag(r.ID, r.Gen)]; !ok {
				w.failf("Invariant: config %d runs %s and the %s does not hold it", tagID(r.ID), w.hosts[r.Hash], name)
			}
		}
		for _, in := range slices.Sorted(maps.Keys(p.ins)) {
			if strings.HasPrefix(in, "in:") && !known[in] {
				w.failf("Invariant: the %s holds %s, which no record names", name, p.hostOf(in))
			}
		}
	}
	held("process", w.units[m.st.Slot].proc)
	if b, err := w.files.read(w.layout.SlotJSON(m.st.Slot)); err == nil {
		file := newProc(w.now)
		if file.add(b, w.now) == nil {
			held("file", file)
		}
	}
}

func (w *world) check() {
	if w.fail != "" {
		return
	}
	m := w.m
	slot := m.st.Slot
	u := w.units[slot]
	p := u.proc
	states, hb := w.states()
	n := w.alerts.Count("xray_removal_forced") + w.alerts.Count("xray_slot_file_failed") + w.alerts.Count("xray_slot_stop_failed")
	if n != w.alertN {
		w.alertN, w.alertAt = n, w.now
	}
	w.checkMarks(hb, states)

	look := &prevLook{slot: slot, pid: u.pid, healthy: map[byte]bool{}, host: map[byte]string{}}
	list := map[byte]sock.LocationConfig{}
	if w.pub != nil {
		look.guard = w.pub.Guard
		for _, c := range w.pub.Configs {
			list[c.ID[0]] = c
		}
	}
	if !w.m.guardOn || w.m.hostFault() != "" {
		w.shutAt = w.now
	}
	serving := p != nil && !p.hung
	if u.active || u.window || w.silent || w.guardOff {
		w.downSince = w.now
	} else if w.now.Sub(w.downSince) > 15*time.Second+w.pace+w.now.Sub(w.tickAt) { // a tick that was busy made its retry late
		w.failf("NotStarted: the active slot is down for %v and nothing starts it", w.now.Sub(w.downSince))
	}
	for n := range w.wanted {
		w.checkWanted(n, p, serving, states, list, look)
	}
	// (3) nothing is disturbed while the same process runs the same exit.
	// A guard that is off withdraws everything, also a process that systemd would not stop.
	if v := w.prev; v != nil && v.slot == look.slot && v.pid == look.pid && look.pid != 0 && serving && !w.guardOff {
		if v.guard && !look.guard {
			w.failf("Disturbed: every location was withdrawn and the process runs on")
		}
		for n, h := range v.host {
			if h != "" && look.host[n] == h && w.up(h) && v.healthy[n] && !look.healthy[n] {
				w.failf("Disturbed: config %d lost its health and nothing happened to it", n)
			}
		}
	}
	w.prev = look
	// A stop of a process that hangs that is refused is said, in the second stretch as in the first.
	// A stretch ends with an answered greeting, so an alert from within one greeting before the
	// hang is of this stretch: a refused stop of another kind that no greeting has followed.
	if p != nil && p.hung && w.refuse && !w.silent && m.guardOn && !w.refusedAt.After(w.hungAt) && !w.clearedAt.After(w.hungAt) &&
		// Not an agent that was stopped in between: it counts the greetings again.
		w.born.Before(w.hungAt) && w.now.Sub(w.hungAt) > 35*time.Second && w.alertAt.Before(w.hungAt.Add(-m.t.HangEvery)) {
		w.failf("HungUnsaid: the process hangs for %v, its stop is refused and no alert says so", w.now.Sub(w.hungAt))
	}
	w.checkRemoved(list)
	w.checkNamed()
	w.checkRetired(p)
	w.noteOwed()
	// One cut more for each good fragment that was owed: it comes back with a restart of its own.
	if c := w.cuts() - w.cutsBase - len(w.owed); c > 1+len(w.ends) && c > 3 {
		w.failf("Cuts: the agent ended the process %d times", c)
	}
	// Last, so that a broken promise is reported as the promise it breaks.
	w.checkHeld()
}

// checkNamed is promise 4 the other way round: a search that nothing disturbed names the config it
// took out last at the next quiet hour.
func (w *world) checkNamed() {
	m := w.m
	if n := len(m.searchOut); n > 0 {
		if m.searchOut[n-1] != w.lastOut {
			w.lastOut = m.searchOut[n-1]
			w.cleanSearch = w.well() && w.fill == 0 && w.files.blip == 0 && w.die == 0 && !w.cut && len(w.deaf) == 0
		}
		return
	}
	out := w.lastOut
	w.lastOut = searchRec{}
	if out.id == "" {
		return
	}
	var last time.Time
	for _, e := range w.ends {
		if !e.trial {
			last = e.at
		}
	}
	// What the hour names is the cause, and is not put back, also where an older mark of an edit
	// stays in its place.
	if w.now.Sub(last) >= m.t.QuietHour {
		w.judged[w.hosts[out.hash]] = true
	}
	if !w.cleanSearch {
		return
	}
	// A mark stands only as long as its fragment is the wanted one.
	if c := m.wanted[out.id]; c != nil && c.hash == out.hash && w.now.Sub(last) >= m.t.QuietHour && m.st.Crashed[out.id] == "" {
		w.failf("Unnamed: the search ended at a quiet hour and config %d, taken out last, is not marked", tagID(out.id))
	}
}

// checkRetired is 7.5 step 3: an older generation leaves the process when its drain is over, with
// the credential it holds.
func (w *world) checkRetired(p *wproc) {
	m := w.m
	if p == nil {
		clear(w.oldSince)
		return
	}
	current := map[string]bool{}
	for _, r := range m.st.Running {
		current[inTag(r.ID, r.Gen)] = true
	}
	maps.DeleteFunc(w.oldSince, func(tag string, _ time.Time) bool { _, in := p.ins[tag]; return !in || current[tag] })
	limit := m.t.Drain + m.t.RemoveBy + walkGrace
	for tag := range p.ins {
		if !strings.HasPrefix(tag, "in:") || current[tag] {
			continue
		}
		since, ok := w.oldSince[tag]
		if !ok {
			w.oldSince[tag] = w.now
			continue
		}
		if w.well() && !p.hung && !p.mute && !w.guardOff && w.alertAt.Before(since) &&
			w.now.Sub(since) > limit && w.now.Sub(w.wellSince) > limit && w.now.Sub(p.since) > limit && w.now.Sub(w.born) > limit {
			w.failf("Retired: an older generation of config %d is still in the process after %v and no alert says so", tagID(tag), w.now.Sub(since))
		}
	}
}

// reconcileDue says that the loop has a pass still to make: one is queued, or the gate has a
// fault behind it that is over and that the next tick takes up (rewriteStale). What waits for
// that pass has not waited too long yet.
func (w *world) reconcileDue() bool { return len(w.m.wake) > 0 || w.m.gated && w.m.hostFault() == "" }

// checkWanted judges one wanted config.
func (w *world) checkWanted(n byte, p *wproc, serving bool, states map[byte]shownState, list map[byte]sock.LocationConfig, look *prevLook) {
	m := w.m
	want := w.wanted[n]
	s, ok := states[n]
	told := m.cur != nil // an agent that has not heard the panel has no states to show
	if !ok && told {
		w.failf("NoState: config %d is wanted and shows no state", n)
		return
	}
	if m.inSearch(hexID(n)) {
		if !w.suspectOf[n] {
			w.takes++
		}
		w.suspectOf[n] = true
	} else if w.suspectOf[n] {
		delete(w.suspectOf, n)
		last := time.Time{}
		for _, e := range w.ends {
			if !e.trial {
				last = e.at
			}
		}
		if w.now.Sub(last) >= m.t.QuietHour-5*time.Second {
			w.judged[w.working[n]] = true
			delete(w.working, n)
		}
	}
	// The third end judges a fragment that ran in it and is not the good one. The search judges
	// none: what it holds is taken out, not put back.
	// Only with a process there: in systemd's wait nothing runs and nothing is decided yet.
	if h := w.working[n]; p != nil && h != "" && !w.suspectOf[n] && h != w.goodHost(n) && w.running(n) != h && len(w.ends) >= 3 && w.ends[len(w.ends)-1].held[h] {
		w.judged[h] = true
		delete(w.working, n)
	}
	host := w.running(n)
	look.host[n], look.healthy[n] = host, list[n].Healthy
	if host != "" {
		w.lastRan[n] = host
	}
	// (1) An exit that is known to be down may be replaced, by any edit that was not already held.
	if h := w.working[n]; h != "" && w.seenDown(h) {
		if c := m.wanted[hexID(n)]; c != nil && m.held(c) == nil {
			w.judged[h] = true
			delete(w.working, n)
		}
	}
	// With every probe cut, the exit of the good file is down as far as anyone can see: an edit
	// that was never held goes in unanswered, and a quiet hour calls it good (7.5, not changed
	// here).
	if g := w.goodHost(n); g != "" && w.seenDown(g) {
		w.blind[g] = true
	}
	// A state that says the change is tried again has the hold that will do it.
	if c, st := m.wanted[hexID(n)], m.status[hexID(n)]; c != nil && st != nil && st.hash == c.hash && st.acc == c.acc &&
		(st.err == notAnsweringText || st.err == oneKeyText || st.err == newSilentText) && st.retryAt.IsZero() && m.held(c) == nil {
		w.failf("NeverTried: config %d shows %q for %s and nothing holds it for a try", n, st.err, want)
	}
	if serving {
		switch {
		case !ok:
		case s.kind == kApplied && host != s.host && !w.recent(p):
			w.failf("Applied: config %d shows applied for %s and the process runs %q", n, s.host, host)
		case s.kind == kApplied && s.host != want && w.waits(n) && !w.recent(p) && !w.reconcileDue():
			w.failf("WaitUnsaid: config %d waits with %s for %v and shows applied for %s", n, want, w.now.Sub(w.askedAt[n]), s.host)
		// An agent that has not heard the panel says what state.json or its last restore says, of
		// a fragment that may not be the wanted one any more, or of one that the save did not
		// reach. The first NodeConfig ends it.
		case s.kind == kLastGood && !w.recent(p) && (host == "" || host == want) && !(m.cur == nil && (w.staleState || w.saidOf(n) != want)):
			w.failf("LastGood: config %d shows last_good (%s) and the process runs %q", n, s.err, host)
		}
		if c, in := list[n]; in {
			port, _ := strconv.Atoi(c.Socks[strings.LastIndexByte(c.Socks, ':')+1:])
			tag, h, cnt := p.atPort(port)
			switch {
			case cnt > 1:
				w.failf("SharedPort: %d inbounds on port %d", cnt, port)
			case cnt == 0 && c.Healthy:
				w.failf("ListedDark: config %d is listed healthy at port %d and nothing listens", n, port)
			case cnt == 1 && tagID(tag) != n:
				w.failf("CrossWired: config %d is listed at the port of config %d", n, tagID(tag))
			case c.Healthy && !answers(h):
				w.failf("FalseHealthy: config %d", n)
			case ok && (s.kind == kApplied || s.kind == kLastGood) && s.healthy != c.Healthy:
				w.failf("Split: config %d: dns is told healthy %v and the panel %v", n, c.Healthy, s.healthy)
			}
		}
	}
	// (3) a dark exit says why within its turn. The panel shows the text of refused and
	// last_good only, so a reason on any other state is read by nobody.
	switch {
	case host != "" || !told:
		delete(w.darkSince, n)
	default:
		// xray_down is the node's own word for it: a slot that does not start leaves every
		// location down and says so for all of them (7.5).
		if _, had := w.darkSince[n]; !had || m.downStartB || s.err != "" && (s.kind == kRefused || s.kind == kLastGood) {
			w.darkSince[n] = w.now // it says why
		}
		since := w.darkSince[n]
		if w.well() && w.wellSince.After(since) {
			since = w.wellSince // the queue starts when the host is well
		}
		grace := 2*m.t.Drain + 2*walkGrace
		if !w.well() && !w.badSince.After(w.darkSince[n]) {
			// Three tries of a rebuild, seen in steps of 30 s, and two more steps: a rebuild does
			// not switch over an end that is not counted yet, and an exit that ends Xray every
			// 20 s gives such a step many of them.
			grace = 3*walkGrace + time.Minute
		}
		if serving && s.kind != kApplied && w.now.Sub(since) > grace {
			w.failf("DarkWithoutReason: config %d is dark for %v, state %v with no text that is shown (%q)", n, w.now.Sub(w.darkSince[n]), s.kind, s.err)
		}
	}
	// (3) up wherever Xray runs it.
	if serving && !w.guardOff && host != "" && w.up(host) && !list[n].Healthy {
		settled := max(35*time.Second, 4*w.pace)
		if w.now.Sub(p.since) >= settled && w.now.Sub(w.born) >= settled && w.now.Sub(w.shutAt) >= settled && w.now.Sub(w.backAt) >= settled &&
			w.now.Sub(p.routeT[inTag(hexID(n), m.running(hexID(n)).Gen)]) >= settled {
			w.failf("DarkWhileUp: config %d runs %s for %v and dns is told it is unhealthy (guard %v)", n, host, w.now.Sub(p.since), look.guard)
		}
	}
	// (1) A failed start puts the good set back and judges nothing: what ran is tried again.
	if h := w.goodHost(n); host != "" && host == h && !answers(h) && w.failStarts > 0 {
		// The quiet hour calls good what ran through it, also an exit that never answered
		// (GoodLost keeps a good file from going from one that answers to one that does not). A
		// failed start puts that set back: a known limit, older than this rule.
		delete(w.working, n)
	}
	if host != "" && !answers(host) && w.working[n] != "" && !(p != nil && host == w.goodHost(n) && w.now.Sub(p.since) < walkGrace) {
		w.failf("Unanswered: config %d runs %s, which never answered, in place of %s", n, host, w.working[n])
	}
	// The good settings ran through a quiet hour: an end of a new slot that held them is another's.
	if h := w.blamed[n]; h != "" && host == h && h != w.goodHost(n) {
		w.failf("CrashAgain: config %d runs %s again, which ended a trial or the new slot of a rebuild", n, h)
	}
	g := w.goodHost(n)
	if g != "" {
		w.proven[g] = true
	}
	if was := w.goodSeen[n]; g != was && was != "" && answers(was) && !w.judged[was] && !w.blind[was] && !answers(g) {
		w.failf("GoodLost: the good file of config %d holds %s in place of %s", n, g, was)
	}
	w.goodSeen[n] = g
	// The agent learns that an exit answers again at its next probe, up to one period later.
	heard := w.now.Sub(w.backAt) >= 35*time.Second
	switch {
	case !heard:
	case host != "" && w.up(host):
		delete(w.judged, host)
		delete(w.blind, host)
		w.working[n] = host
	// Not a good one that an edit may have replaced while it could not be seen.
	case host == "" && g != "" && w.up(g) && !w.judged[g] && !w.blind[g]:
		w.working[n] = g
	}
}

// checkRemoved is promise 2.
func (w *world) checkRemoved(list map[byte]sock.LocationConfig) {
	m := w.m
	slot := m.st.Slot
	for n, at := range w.removed {
		age := w.now.Sub(at)
		if _, in := list[n]; in {
			w.failf("RemovedListed: config %d", n)
		}
		if w.pub != nil {
			for _, d := range w.pub.Draining {
				if q, port := w.procAt(d); q != nil {
					if tag, _, _ := q.atPort(port); tag != "" && tagID(tag) == n {
						w.failf("RemovedDraining: config %d", n)
					}
				}
			}
		}
		if _, ok := m.readGood(hexID(n)); !w.files.full && ok {
			w.failf("RemovedGood: the good file of config %d is there", n)
		}
		// An agent that has not heard the panel writes the file only at the limit of a removal
		// (restartForRemoval).
		late := 5 * time.Second
		if m.cur == nil {
			late = m.t.RemoveBy + walkGrace
		}
		// Files need no guard and no ctl: whenever they can be written, they are.
		if w.hostWell() && w.now.Sub(w.writableSince) > late && age > late {
			// The draining slot's file too: a process that ends there starts again from it.
			for _, sl := range []string{"a", "b"} {
				if b, _ := w.files.read(w.layout.SlotJSON(sl)); strings.Contains(string(b), hexID(n)) {
					w.failf("RemovedFile: the file of slot %s names config %d", sl, n)
				}
			}
			if b, _ := w.files.read(m.statePath("wanted.json")); m.cur != nil && strings.Contains(string(b), `"id":"`+hexID(n)+`"`) {
				w.failf("RemovedWanted: wanted.json holds config %d", n)
			}
		}
		dir := filepath.Dir(w.layout.SlotJSON(slot))
		for _, name := range w.files.list(dir) {
			if b, _ := w.files.read(filepath.Join(dir, name)); strings.HasPrefix(name, ".tmp-") && strings.Contains(string(b), hexID(n)) {
				w.failf("RemovedTemp: a leftover of a write holds config %d", n)
			}
		}
		for _, sl := range []string{"a", "b"} {
			q := w.units[sl].proc
			limit := m.t.RemoveBy + walkGrace
			if sl != slot {
				limit += m.t.Drain
			}
			// A stateful exit that was taken away while its slot drained ends that drain at
			// once, with no Drain allowance.
			// It needs no ctl and no rebuild, so only systemd can hold it up.
			if q != nil && w.endsDrain[n] == q && age > walkGrace/3 && !w.refuse && !w.silent && !w.guardOff &&
				w.now.Sub(w.clearedAt) > walkGrace/3 && w.alerts.Count("xray_slot_stop_failed") == w.stopAlerts[n] {
				w.failf("RemovedDrainStays: config %d is stateful and still in the slot that drained when it was taken away, %v ago", n, age)
			}
			if q == nil || age <= limit || w.well() && w.now.Sub(w.wellSince) <= limit {
				continue
			}
			// A refused stop of the slot that holds it was said and is still open: it says why.
			if sl == slot && m.restartStopFailed || sl != slot && m.idleStopFailed {
				continue
			}
			for tag := range q.outs {
				if tagID(tag) == n && w.alertAt.Before(at) && (w.well() || w.alertAt.Before(w.badSince)) {
					w.failf("RemovedLive: config %d is in slot %s for %v and no alert says so", n, sl, age)
				}
			}
		}
	}
}

// finish makes the host well, lets it run and asks for the end state.
// holding reports a change that is held for an exit that would answer now.
func (w *world) holding() bool {
	for n, want := range w.wanted {
		if c := w.m.wanted[hexID(n)]; c != nil && answers(want) && w.m.held(c) != nil && w.running(n) != want {
			return true
		}
	}
	return false
}

func (w *world) finish() {
	if w.fail != "" {
		return
	}
	if !w.well() {
		w.wellSince = w.now
	}
	if !w.hostWell() {
		w.writableSince = w.now
	}
	// An end the agent has not read yet is taken up now, and may bring a third end with it.
	unread := w.silent && len(w.ends) > w.silentEnds || w.unseenEnd
	w.files.block, w.refuse, w.silent = false, false, false
	w.midEnd, w.die, w.fill, w.files.blip = false, 0, 0, 0
	w.broken, w.midOff, w.idleEnd = false, false, 0
	w.ctlDown, w.refuseTest, w.startRefused = false, false, false
	if w.cut || len(w.deaf) > 0 {
		w.cut, w.backAt = false, w.now
		clear(w.deaf)
	}
	w.testOff = false
	if w.guardOff {
		w.guard(true)
	}
	for _, u := range w.units {
		if u.proc != nil {
			u.proc.mute = false
		}
	}
	// Each good fragment that is owed comes back with a restart of its own.
	base, ends, owed := w.cuts(), len(w.ends), len(w.m.st.Restore)
	w.settle(10)
	soon := w.cuts() - base
	w.coarse(15, 30*time.Second)
	// An exit that ends Xray leaves it in systemd's wait after every long step. A crash loop
	// that began late in this stretch has not reached its third end yet.
	w.settle(5)
	for i := 0; i < 5 && w.fail == "" && w.units[w.m.st.Slot].proc == nil; i++ {
		w.coarse(14, 30*time.Second)
		w.settle(5)
	}
	// A held change waits longer after each try that got no answer, up to an hour.
	for i := 0; i < 14 && w.fail == "" && w.holding(); i++ {
		w.coarse(10, 30*time.Second)
		w.settle(5)
	}
	if w.fail != "" {
		return
	}
	m := w.m
	if m.cur == nil {
		return // the panel was never heard again: nothing new can be asked
	}
	for n, want := range w.wanted {
		host := w.running(n)
		k := m.status[hexID(n)]
		mark := m.st.Crashed[hexID(n)]
		marked := mark != "" || k != nil && (k.err == "crashed" || strings.Contains(k.err, walkRefusal)) || m.inSearch(hexID(n))
		// (4) a config whose change was marked has its good settings back, unless those were
		// named too: the cause of a search is taken out, not put back.
		if g := w.goodHost(n); mark != "" && g != "" && w.hosts[mark] != g && host == "" && !m.inSearch(hexID(n)) &&
			!w.judged[g] && (k == nil || k.err != "crash_suspect") {
			w.failf("GoodNotBack: config %d has good settings %s and nothing runs, state %+v", n, g, k)
		}
		switch {
		case marked:
		case answers(want) && host != want:
			w.failf("End: config %d wants %s, the process runs %q, state %+v", n, want, host, k)
		case !answers(want) && w.working[n] != "" && host != w.working[n]:
			w.failf("End: config %d has %s to serve with, the process runs %q, state %+v", n, w.working[n], host, k)
		}
	}
	for n := range w.removed {
		for _, sl := range []string{"a", "b"} {
			if q := w.units[sl].proc; q != nil {
				for tag := range q.outs {
					if tagID(tag) == n {
						w.failf("End: config %d is still in slot %s", n, sl)
					}
				}
			}
		}
	}
	if m.st.Stale {
		w.failf("End: the file is still taken for stale")
	}
	// A change of the node's addresses ends in a process started from a file that refuses them.
	based := func() bool {
		p := w.units[m.st.Slot].proc
		return p == nil || len(w.addrs) == 0 || bytes.Contains(p.file, []byte(w.addrs[0].String()+"/32"))
	}
	if !based() {
		// A rebuild that failed is asked for again after RetryEvery (New: 300 ticks) and then
		// takes its own time.
		w.coarse(14, 30*time.Second)
		w.settle(5)
	}
	if w.fail == "" && !based() {
		w.failf("Base: the running process was started without %v among the refused addresses", w.addrs[0])
	}
	// Each good fragment that is owed comes back with a restart of its own. Nothing else is
	// owed a restart: a file that can be written again is written, and the process runs on.
	if unread {
		owed++
	}
	if len(w.ends) == ends && soon > max(1, owed) {
		w.failf("Cuts: %d restarts as soon as the host was well, with %d good fragments owed", soon, owed)
	}
}

// hexHash is a fragment hash as the config states carry it.
func hexHash(b []byte) string { return hex.EncodeToString(b) }
