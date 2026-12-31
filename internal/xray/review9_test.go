package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// What the crash search, a dropped exit and a slow systemctl must not do to a held change and a
// removal. Each test names the mutation it catches.

// searchQuiet is long enough for the crashes of a search to follow each other with no quiet
// hour between them, and short enough to wait for one.
const searchQuiet = 2 * time.Second

// named is a host as a fragment spells it, quotes included: 198.51.100.8 is otherwise found in
// badHost too.
func named(host string) []byte { return []byte(`"` + host + `"`) }

// failExit makes every probe through a fragment that names host fail, on trial or running. It
// reads what the manager wrote, never its memory.
func (r *rig) failExit(host string) {
	path := filepath.Join(r.opts.StateDir, "state.json")
	r.pr.mu.Lock()
	defer r.pr.mu.Unlock()
	r.pr.onProbe = func(socks string) {
		var p persisted
		if decodeJSON(osFiles{}, path, &p) != nil {
			return
		}
		recs := slices.Clone(p.Running)
		if p.Trial != nil {
			recs = append(recs, p.Trial.Rec)
		}
		r.pr.setFail(r.pr.failProbe, socks, slices.ContainsFunc(recs, func(x runRec) bool {
			return socks == socksAddr(p.Slot, x.Port) && bytes.Contains(x.Frag, named(host))
		}))
	}
}

// addsOf counts the live adds of a fragment that names host.
func (r *rig) addsOf(host string) int {
	n := 0
	for _, c := range r.ctl.ops(sock.OpAddOut) {
		if bytes.Contains(c.Stdin, named(host)) {
			n++
		}
	}
	return n
}

// endProcess plays one death of the active slot's process.
func (r *rig) endProcess() {
	time.Sleep(60 * time.Millisecond)
	r.units.crashSeen(r.activeSlot(), "signal", 0)
}

// heldUnderSearch runs two configs with good files, holds an edit of the first and ends the
// process three times, so that the search takes the first one out. The first has an accepted
// path, which is why the search begins with it.
func heldUnderSearch(t *testing.T) (r *rig, old string) {
	t.Helper()
	r = newRig(t, func(tm *Timing) { tm.QuietHour, tm.RetryEvery = searchQuiet, time.Hour })
	r.failExit(badHost)
	r.start()
	other := xc(2, 8, 1, vless("198.51.100.8"))
	r.config(xc(1, 7, 1, vless("198.51.100.7"), bogusPath), other)
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)
	r.within("both have good files", func() bool {
		_, a := r.good(hexID(1))
		_, b := r.good(hexID(2))
		return a && b
	})
	old = r.hashOf(1)
	r.config(xc(1, 7, 1, vless(badHost), bogusPath), other)
	r.reaches(1, kLastGood)
	for range 3 {
		r.endProcess()
	}
	r.within("the config with the held edit is out", func() bool { return r.hashOf(1) == "" })
	return r, old
}

// backUnderTheHold waits for the exit that worked to run again and for the edit to stay held.
func (r *rig) backUnderTheHold(old string) {
	r.t.Helper()
	r.within("the exit that worked runs again", func() bool { return r.hashOf(1) == old })
	r.within("the edit is told as held", func() bool {
		k, e := r.stateOf(1)
		return k == kLastGood && e == notAnsweringText
	})
}

// Mutation: the config that the search took out owes no good fragment. At the quiet hour it
// comes back with its held edit alone, which then goes in over nothing and shows applied.
func TestTheSearchPutsTheExitBackUnderAHeldEdit(t *testing.T) {
	r, old := heldUnderSearch(t)
	r.endProcess()
	r.within("the other one is out too", func() bool { return r.hashOf(2) == "" })
	// The quiet hour: the one taken out last is the cause.
	r.within("the cause is marked", func() bool { return r.persisted().Crashed[hexID(2)] != "" })
	r.backUnderTheHold(old)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	if n := r.addsOf(badHost); n != 1 {
		t.Errorf("the held edit was added %d times, want only the first", n)
	}
	if r.hashOf(2) != "" || len(r.persisted().Restore) != 0 {
		t.Errorf("the cause runs %q, owed %v", r.hashOf(2), r.persisted().Restore)
	}
}

// Mutations: with no cause found the held config keeps its timer and no state; the edit goes in
// with no exit under it; a config with no change is put back by a restart and not added.
func TestASearchThatTakesEveryConfigOutBringsTheHeldOneBack(t *testing.T) {
	r, old := heldUnderSearch(t)
	r.endProcess()
	r.within("the other one is out too", func() bool { return r.hashOf(2) == "" })
	added := r.addsOf("198.51.100.8")
	r.endProcess() // all out and the process ends once more: none is the cause
	r.backUnderTheHold(old)
	r.within("the edit is tried with the others", func() bool { return r.addsOf(badHost) >= 2 })
	r.reaches(2, kApplied)
	r.within("the other one runs", func() bool { return r.hashOf(2) != "" })
	if r.addsOf("198.51.100.8") <= added {
		t.Error("the config with no change did not come back as a first add")
	}
	if r.hashOf(1) != old {
		t.Error("the held edit went in")
	}
	if p := r.persisted(); len(p.Crashed) != 0 || len(p.Restore) != 0 || len(p.RestoreSearch) != 0 {
		t.Errorf("marks %v, owed %v %v", p.Crashed, p.Restore, p.RestoreSearch)
	}
}

// Mutation: the search's debt is written only when the search ends. An agent that restarts
// during one forgets it, and the held edit is tried at once with nothing under it.
func TestARestartDuringASearchPutsTheExitBackUnderAHeldEdit(t *testing.T) {
	r, old := heldUnderSearch(t)
	r.restart()
	r.config(xc(1, 7, 1, vless(badHost), bogusPath), xc(2, 8, 1, vless("198.51.100.8")))
	r.backUnderTheHold(old)
	r.within("the edit is tried again", func() bool { return r.addsOf(badHost) >= 2 })
	r.backUnderTheHold(old)
}

// Mutation: a hold on a timer stays on it when the exit under it is dropped with no good file to
// put back, so the location is dark for up to an hour under a text about previous settings.
func TestAHeldEditOverAnExitWithNoGoodFileIsTriedWhenTheExitIsDropped(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour }) // no quiet hour, so no good file
	r.failExit(badHost)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	old := r.hashOf(1)
	r.config(xc(1, 7, 1, vless(badHost)))
	r.reaches(1, kLastGood)
	for range 3 {
		r.endProcess()
	}
	r.within("the edit is tried", func() bool { h := r.hashOf(1); return h != "" && h != old })
	r.reaches(1, kApplied)
}

// inHand is a manager whose active slot is up, for a test that calls the loop's steps itself.
func (r *rig) inHand() (*Manager, context.Context) {
	r.t.Helper()
	m, ctx := r.m, context.Background()
	m.loadState()
	if err := r.units.Start(ctx, "a"); err != nil {
		r.t.Fatal(err)
	}
	m.guardOn, m.slotUp, m.version, m.st.Version = true, true, "v26.11.9", "v26.11.9"
	m.guardNow.Store(true)
	m.stuck.countOK.Store(true)
	m.cur = &snapshot{}
	m.rewatch(ctx)
	return m, ctx
}

// wantedRecOf is a wanted config as Config makes it.
func wantedRecOf(n byte, frag string) *cfgRec {
	sum := sha256.Sum256([]byte(frag))
	return &cfgRec{ID: cid(n), hex: hexID(n), Location: 7, Fragment: []byte(frag), hash: hex.EncodeToString(sum[:])}
}

func (m *Manager) want(cs ...*cfgRec) {
	for _, c := range cs {
		m.wanted[c.hex] = c
		m.order = append(m.order, c.hex)
	}
}

func runOf(n byte, gen, port int, frag string) runRec {
	sum := sha256.Sum256([]byte(frag))
	return runRec{ID: hexID(n), Gen: gen, Port: port, Outs: 1, Location: 7, Hash: hex.EncodeToString(sum[:]), Frag: []byte(frag)}
}

// Mutations: every hold with nothing running is made due, so a dark exit is tried at every pass;
// one whose good fragment is owed, or that the search holds, is made due ahead of it; the text
// goes on naming previous settings.
func TestAHoldIsFreedOnceAndOnlyWithNothingToPutBack(t *testing.T) {
	m, ctx := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour }).inHand()
	c := wantedRecOf(1, vless("198.51.100.8"))
	m.want(c)

	m.hold(c, m.holdKind(c.hex), notAnsweringText)
	m.freeOrphanHolds()
	if !m.waitsForAdmin(c) {
		t.Fatal("a hold made with nothing running does not wait its turn")
	}

	m.st.Running = []runRec{runOf(1, 1, FirstPort, vless("198.51.100.7"))}
	m.hold(c, kLastGood, notAnsweringText)
	m.freeOrphanHolds()
	if !m.waitsForAdmin(c) {
		t.Fatal("a hold over a running exit was made due")
	}
	m.st.Running = nil

	m.owe(c.hex, "good", "other", "")
	m.freeOrphanHolds()
	if !m.waitsForAdmin(c) {
		t.Error("made due while the good fragment is owed")
	}
	m.forgive(c.hex)
	m.searchOut = []searchRec{{id: c.hex}}
	m.freeOrphanHolds()
	if !m.waitsForAdmin(c) {
		t.Error("made due while the search holds the config")
	}
	m.searchOut = nil
	m.freeOrphanHolds()
	if m.waitsForAdmin(c) {
		t.Fatal("the exit under the hold is gone and the change still waits its hour")
	}
	m.showHeld(c)
	if s := m.status[c.hex]; s.kind != kRefused || s.err != newSilentText {
		t.Errorf("shown %v %q", s.kind, s.err)
	}

	// Due, and the good fragment owed: neither a rebuild nor the pass runs it ahead.
	m.owe(c.hex, "good", "other", "")
	if _, ok, _ := m.renderForRebuild(ctx, &rebuildReq{reason: rbAdd}, m.version, xrayschema.Newest(), "b", c, FirstPort); ok {
		t.Error("a rebuild rendered the held change ahead of the restore")
	}
}

// Mutation: the pass runs a held change that is due while its good fragment waits for a verdict
// of the binary, and the change goes in with no exit to answer against.
func TestAHeldChangeWaitsForTheOwedGoodFragment(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	old := runOf(1, 1, FirstPort, vless("198.51.100.7"))
	m.writeGood(old)
	c := wantedRecOf(1, vless("198.51.100.9"))
	m.want(c)
	m.owe(c.hex, old.Hash, "other", "")
	m.holds[c.hex] = &holdRec{hash: c.hash, text: notAnsweringText, tries: 1, until: time.Now()}
	r.ctl.onCall = func(call sock.CtlRun) error {
		if call.Op == sock.OpTest && bytes.Contains(call.Stdin, []byte("198.51.100.7")) {
			return errors.New("ctl.sock did not answer")
		}
		return nil
	}
	m.reconcile(ctx)
	if n := r.addsOf("198.51.100.9"); n != 0 || m.running(c.hex) != nil {
		t.Errorf("added %d times, running %+v", n, m.running(c.hex))
	}
	if s := m.status[c.hex]; s == nil || s.kind != kRefused || s.err != newSilentText {
		t.Errorf("shown %+v", s)
	}
}

// Mutation: the switch of a rebuild stamps refused over a held change with nothing running,
// which as a verdict ends the hold and leaves the change never tried.
func TestASwitchLeavesAHoldWithNothingRunning(t *testing.T) {
	m, ctx := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour }).inHand()
	c := wantedRecOf(1, vless("198.51.100.9"))
	m.want(c)
	m.st.Running = []runRec{runOf(1, 1, FirstPort, vless("198.51.100.7"))}
	m.hold(c, kLastGood, notAnsweringText)
	m.st.Running = nil

	m.switchTo(ctx, &rebuildReq{reason: rbAdd}, "b", m.version, "sig", nil, nil)
	if m.held(c) == nil {
		t.Fatal("the switch ended the hold")
	}
	if s := m.status[c.hex]; s.kind != kRefused || s.err != newSilentText {
		t.Errorf("shown %v %q", s.kind, s.err)
	}
}

// Mutations: a removal reads the unit for each record before the list is published, so that a
// stuck systemctl keeps every removed exit in the list; the records are never tied to a process.
func TestRemovedExitsLeaveTheListBeforeAnyReadOfTheUnit(t *testing.T) {
	r := newRig(t, noForcedRestart)
	u := r.hooked()
	m, ctx := r.inHand()
	var silent atomic.Bool
	silent.Store(true) // so that the records stay
	r.silentRemovals(&silent)
	m.st.Running = []runRec{runOf(1, 2, FirstPort, vless("198.51.100.1")), runOf(2, 1, FirstPort+1, vless("198.51.100.2"))}
	m.st.Retired = []retiredRec{{Rec: runOf(1, 1, FirstPort+2, vless("198.51.100.3")), Until: time.Now().Add(time.Hour).UnixNano()}}
	m.publish()
	if l := r.locs(); l == nil || len(l.Configs) != 2 || len(l.Draining) != 1 {
		t.Fatalf("list %+v", r.locs())
	}

	release := make(chan struct{})
	open := sync.OnceFunc(func() { close(release) })
	done := make(chan struct{})
	u.setOnStatus(func(string) { <-release })
	t.Cleanup(func() { open(); <-done })
	go func() {
		defer close(done)
		m.removeConfigs(ctx, []string{hexID(1), hexID(2)}, false)
	}()
	r.eventually("out of the list while the unit is not read", func() bool {
		l := r.locs()
		return len(l.Configs) == 0 && len(l.Draining) == 0
	})
	open()
	<-done
	pid := r.units.get("a").pid
	if len(m.st.Leaving) != 3 || slices.ContainsFunc(m.st.Leaving, func(l leavingRec) bool { return l.PID != pid }) {
		t.Errorf("records %+v, want three of process %d", m.st.Leaving, pid)
	}
	if !strings.Contains(r.slotJSON("a"), `"inbounds"`) || strings.Contains(r.slotJSON("a"), hexID(1)) {
		t.Error("the slot file still names a removed exit")
	}
}

// Mutation: the good fragments that are owed a test are tested, and their slot restarted, before
// the removed exits leave the list.
func TestARemovalDoesNotWaitForARestore(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	good := runOf(1, 1, FirstPort, vless("198.51.100.7"))
	m.writeGood(good)
	m.want(wantedRecOf(1, vless("198.51.100.7")))
	m.owe(hexID(1), good.Hash, "other", "")
	m.st.Running = []runRec{runOf(2, 1, FirstPort+1, vless("198.51.100.2"))}
	m.publish()

	release := make(chan struct{})
	open := sync.OnceFunc(func() { close(release) })
	done := make(chan struct{})
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpTest {
			<-release
		}
		return nil
	}
	t.Cleanup(func() { open(); <-done })
	go func() {
		defer close(done)
		m.reconcile(ctx)
	}()
	r.eventually("the removed exit is out while the restore waits", func() bool {
		return !slices.ContainsFunc(r.locs().Configs, func(c sock.LocationConfig) bool { return bytes.Equal(c.ID, cid(2)) })
	})
}
