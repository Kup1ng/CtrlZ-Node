package xray

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// Changes whose exit does not answer, and removed exits that must leave the process
// (T-404 xray findings X1 to X3 of the P4b gate). Each test names the mutation it catches.

// statefulFrag is a config that rmo cannot take out of a process (an accepted unknown key).
func statefulFrag(host string) string { return strings.Replace(bogusFrag(), "198.51.100.7", host, 1) }

// badHost marks the fragment whose exit the fake prober is told to refuse.
const badHost = "198.51.100.88"

func fastRetry(tm *Timing) { tm.RetryEvery = 300 * time.Millisecond }

// within is eventually for a wait that spans several passes of a rebuild: each pass writes and
// syncs its files, and a loaded runner needs more than the rig's five seconds for them.
func (r *rig) within(what string, f func() bool) {
	r.t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if f() {
			return
		}
	}
	r.t.Fatalf("timed out waiting for: %s", what)
}

// reaches is waitState with that deadline.
func (r *rig) reaches(n byte, kind hubv1.XrayConfigStateKind) {
	r.t.Helper()
	r.within(fmt.Sprintf("config %d in state %v", n, kind), func() bool { k, _ := r.stateOf(n); return k == kind })
}

// noForcedRestart keeps the limit of a removal out of a test that is not about it: on a
// loaded machine 300 ticks can pass before a rebuild that is meant to do the work.
func noForcedRestart(tm *Timing) { tm.RemoveBy = time.Hour }

// failWhereSlotHolds fails a probe when the file of the slot it goes through holds text:
// the fake prober cannot see which fragment an inbound belongs to, so tests that use it
// keep one config in that slot.
func (r *rig) failWhereSlotHolds(text string) {
	r.pr.mu.Lock()
	defer r.pr.mu.Unlock()
	r.pr.onProbe = func(socks string) {
		slot := "a"
		if strings.HasPrefix(socks, slotBAddr) {
			slot = "b"
		}
		r.pr.setFail(r.pr.failProbe, socks, strings.Contains(r.slotJSON(slot), text))
	}
}

func (r *rig) hashOf(n byte) string {
	if rec := r.runningRec(hexID(n)); rec != nil {
		return rec.Hash
	}
	return ""
}

func (r *rig) leavingOf(n byte) []leavingRec {
	var out []leavingRec
	for _, l := range r.persisted().Leaving {
		if l.ID == hexID(n) {
			out = append(out, l)
		}
	}
	return out
}

// called reports whether an op was run on slot with a tag that holds text.
func (r *rig) called(op, slot, text string) bool {
	return slices.ContainsFunc(r.ctl.ops(op), func(c sock.CtlRun) bool {
		return c.Slot == slot && slices.ContainsFunc(c.Tags, func(tag string) bool { return strings.Contains(tag, text) })
	})
}

// Mutations: the abandoned pass writes no status (the edit stays pending with no reason);
// nothing asks again (no retryAt); the new generation takes the place of the old one.
func TestRejectedStatefulEditKeepsTheRunningExitAndIsTriedAgain(t *testing.T) {
	r := newRig(t, fastRetry)
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	old := r.hashOf(1)

	r.pr.setFail(r.pr.failProbe, slotBAddr, true) // the new credential is refused
	r.config(xc(1, 7, 1, statefulFrag(badHost), bogusPath))
	r.reaches(1, kLastGood)
	if _, e := r.stateOf(1); e != notAnsweringText {
		t.Errorf("the reason shown is %q", e)
	}
	if r.activeSlot() != "a" || r.hashOf(1) != old || r.healthyConfigs() != 1 {
		t.Errorf("the exit that worked was touched: slot %s, healthy %d", r.activeSlot(), r.healthyConfigs())
	}

	r.pr.setFail(r.pr.failProbe, slotBAddr, false) // the provider is ready; nothing is sent again
	r.within("a later try puts the edit in", func() bool { h := r.hashOf(1); return h != "" && h != old })
	r.reaches(1, kApplied)
}

// Mutation: a retry renders every config, so each back-off doubles the devices and
// sessions of the exits that did not change.
func TestRetryOfAHeldEditIsProbedAlone(t *testing.T) {
	r := newRig(t, fastRetry)
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 2 })

	r.pr.setFail(r.pr.failProbe, slotBAddr+":20001", true)
	r.config(xc(1, 7, 1, statefulFrag(badHost), bogusPath), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(1, kLastGood)

	var doubled atomic.Bool
	r.pr.mu.Lock()
	r.pr.onProbe = func(socks string) {
		if strings.HasPrefix(socks, slotBAddr) && strings.Contains(r.slotJSON("b"), hexID(2)) {
			doubled.Store(true)
		}
	}
	r.pr.mu.Unlock()
	before := u.startsB.Load()
	r.within("two more tries", func() bool { return u.startsB.Load() >= before+2 })
	if doubled.Load() {
		t.Error("a try of the held edit ran the other exit in the idle slot too")
	}
	if r.activeSlot() != "a" {
		t.Error("a try that did not answer switched the slots")
	}
}

// Mutations: timed tries of an edit that keeps the key (each one a second device beside the
// exit that works); no try when the running one dies.
func TestHeldWireguardEditWithOneKeyWaitsForTheRunningExitToDie(t *testing.T) {
	r := newRig(t, fastRetry)
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, wgFrag("198.51.100.7:51820")))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	old := r.hashOf(1)

	r.pr.setFail(r.pr.failProbe, slotBAddr, true)
	r.config(xc(1, 7, 1, wgFrag(badHost+":51820")))
	r.reaches(1, kLastGood)
	if _, e := r.stateOf(1); e != oneKeyText {
		t.Errorf("the reason shown is %q", e)
	}
	before := u.startsB.Load()
	time.Sleep(1500 * time.Millisecond) // the first waits are 300, 600 and 1200 ms
	if n := u.startsB.Load(); n != before {
		t.Fatalf("%d tries while the running exit answers", n-before)
	}

	r.pr.setFail(r.pr.failProbe, slotAAddr, true) // the old endpoint is gone
	r.within("a try when the running exit is down", func() bool { return u.startsB.Load() > before })
	r.pr.setFail(r.pr.failProbe, slotBAddr, false)
	r.within("the edit is in", func() bool { h := r.hashOf(1); return h != "" && h != old })
	r.reaches(1, kApplied)
}

// Mutation: the whole pass is abandoned for one edit that does not answer, so another
// exit's edit made with it is never applied.
func TestRejectedEditDoesNotHoldBackAnotherEdit(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath), xc(2, 8, 1, statefulFrag("198.51.100.8"), bogusPath))
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 2 })
	one, two := r.hashOf(1), r.hashOf(2)

	r.pr.setFail(r.pr.failProbe, slotBAddr+":20001", true) // config 1's port in the new slot
	r.config(xc(1, 7, 1, statefulFrag(badHost), bogusPath), xc(2, 8, 1, statefulFrag("198.51.100.9"), bogusPath))
	// The next pass carries config 1's running fragment on the same port, so it must answer there.
	r.reaches(1, kLastGood)
	r.pr.setFail(r.pr.failProbe, slotBAddr+":20001", false)
	r.within("the other edit goes in", func() bool { h := r.hashOf(2); return h != "" && h != two })
	r.reaches(2, kApplied)
	if r.hashOf(1) != one {
		t.Error("the edit that did not answer went in")
	}
	if k, e := r.stateOf(1); k != kLastGood || e != notAnsweringText {
		t.Errorf("config 1 is %v %q", k, e)
	}
}

// Mutation: a removal keeps the healthy comparison, so one exit that is short in the new
// slot leaves the removed credential in the process with nothing to ask again (finding X2).
func TestRemovalSwitchesThoughAnotherExitIsShortInTheNewSlot(t *testing.T) {
	r := newRig(t, noForcedRestart)
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 2 })

	r.pr.setFail(r.pr.failProbe, slotBAddr, true)
	r.config(xc(2, 8, 1, vless("198.51.100.8")))
	r.within("the slots switch and nothing is left to leave", func() bool {
		return r.activeSlot() == "b" && len(r.leavingOf(1)) == 0
	})
	if strings.Contains(r.slotJSON("b"), hexID(1)) || !strings.Contains(r.slotJSON("b"), hexID(2)) {
		t.Error("the new slot does not hold exactly what is left")
	}
}

// Mutations: a change beside a removal keeps the removed exit in the process; the change
// that was left out for it is never tried again.
func TestRemovalGoesThroughWithoutTheChangeThatIsShort(t *testing.T) {
	r := newRig(t, noForcedRestart)
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 2 })

	r.pr.setFail(r.pr.failProbe, slotBAddr, true)
	r.config(xc(2, 8, 1, vless("198.51.100.8")), xc(3, 9, 1, vless("198.51.100.9")))
	r.within("the removed exit is out", func() bool { return r.activeSlot() != "a" && len(r.leavingOf(1)) == 0 })
	r.within("the new config is added after it", func() bool { return r.runningRec(hexID(3)) != nil })
}

// Mutations: a removal whose rebuild gave up is forgotten; its generation counter is
// dropped; its route and port stay open while the rebuild does not come through; the
// record does not survive a restart of the agent.
func TestFailedRemovalIsKeptAndAskedForAgain(t *testing.T) {
	r := newRig(t, noForcedRestart)
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)

	u.startFail.Store(true)
	r.config(xc(2, 8, 1, vless("198.51.100.8")))
	r.within("the rebuild gave up", func() bool { return u.startsB.Load() >= 3 })
	if !r.called(sock.OpRmRules, "a", hexID(1)) || !r.called(sock.OpRmIn, "a", hexID(1)) {
		t.Error("the route and the inbound of the removed exit are still there")
	}
	if r.called(sock.OpRmOut, "a", hexID(1)) {
		t.Error("rmo was run for a stateful exit: its device would be left with no handle")
	}
	if l := r.leavingOf(1); len(l) != 1 || l[0].Port != 20001 || !l[0].Cut || r.persisted().Gens[hexID(1)] != 1 {
		t.Fatalf("the removal is not on record: %+v, gens %v", l, r.persisted().Gens)
	}
	r.restart()
	r.config(xc(2, 8, 1, vless("198.51.100.8"))) // the agent hands the stored NodeConfig over at its start
	u.startFail.Store(false)
	r.within("a later rebuild takes it out", func() bool {
		return r.activeSlot() == "b" && len(r.persisted().Leaving) == 0
	})
	if _, kept := r.persisted().Gens[hexID(1)]; kept {
		t.Error("the counter of a config that is gone for good was kept")
	}
}

// Mutation: no limit on a removal that can not be made: the credential stays for ever.
func TestRemovalPastItsLimitStartsTheSlotAgain(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.RemoveBy = 500 * time.Millisecond })
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)
	stops := r.units.get("a").stops

	u.startFail.Store(true) // no rebuild can start the idle slot
	r.config(xc(2, 8, 1, vless("198.51.100.8")))
	r.within("the active slot is started again", func() bool { return r.units.get("a").stops > stops && r.units.get("a").active })
	// The alert comes after the records, so both are waited for.
	r.within("nothing is left to leave", func() bool {
		return len(r.persisted().Leaving) == 0 && r.alerts.Count("xray_removal_forced") > 0
	})
	if r.alerts.Count("xray_removal_forced") != 1 {
		t.Errorf("%d alerts", r.alerts.Count("xray_removal_forced"))
	}
	if strings.Contains(r.slotJSON("a"), hexID(1)) || r.runningRec(hexID(2)) == nil {
		t.Error("the slot's file does not hold exactly what is left")
	}
}

// Mutation: the slot is started again although its file could not be written: the old file
// brings the removed exit back, and nothing is left that says it has to go.
func TestRemovalPastItsLimitDoesNotStartFromAStaleFile(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.RemoveBy = 500 * time.Millisecond })
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)
	stops := r.units.get("a").stops

	// A directory where the file goes: the write fails, as on a full disk.
	path := r.m.opt.Layout.SlotJSON("a")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	u.startFail.Store(true)
	r.config(xc(2, 8, 1, vless("198.51.100.8")))
	time.Sleep(1500 * time.Millisecond) // three limits
	if r.units.get("a").stops != stops || len(r.leavingOf(1)) == 0 {
		t.Fatalf("started again from a file that holds the removed exit: %d stops", r.units.get("a").stops-stops)
	}

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.within("started again once the file is written", func() bool { return r.units.get("a").stops > stops && len(r.leavingOf(1)) == 0 })
}

// Mutation: a removal whose calls did not reach ctl.sock is not remembered, so they are
// never made when it answers again.
func TestRemovalCallsThatDidNotReachAreMadeAgain(t *testing.T) {
	r := newRig(t, noForcedRestart)
	u := r.hooked()
	var down atomic.Bool
	var reached atomic.Int32
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op != sock.OpRmRules {
			return nil
		}
		if down.Load() {
			return errors.New("xray: ctl.sock does not answer")
		}
		reached.Add(1)
		return nil
	}
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)
	down.Store(true)
	u.startFail.Store(true) // the rebuild the API error asks for does not come through either
	r.config(xc(2, 8, 1, vless("198.51.100.8")))
	r.within("on record", func() bool { l := r.leavingOf(1); return len(l) == 1 && !l[0].Cut })
	down.Store(false)
	r.within("made again and done", func() bool { return reached.Load() >= 1 && len(r.leavingOf(1)) == 0 })
}

// Mutation: freePort ignores a port that may still be open; Xray's SO_REUSEPORT would let
// the new exit bind beside the removed one.
func TestPortOfALeavingExitIsNotGivenOut(t *testing.T) {
	m := newRig(t, nil).m
	m.st.Slot = "a"
	m.st.Leaving = []leavingRec{{ID: hexID(1), Gen: 1, Port: FirstPort, Slot: "a"}, {ID: hexID(2), Gen: 1, Port: FirstPort + 1, Slot: "b"}}
	if p := m.freePort(); p != FirstPort+1 {
		t.Errorf("port %d, want %d: the active slot's is kept and the other slot's is free", p, FirstPort+1)
	}
}

// Mutation: a live edit replaces the generation that works whatever its exit says.
func TestRejectedPlainEditKeepsTheRunningExit(t *testing.T) {
	r := newRig(t, fastRetry)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	old := r.hashOf(1)

	r.pr.setFail(r.pr.failProbe, slotAAddr+":20002", true)
	r.config(xc(1, 7, 1, vless(badHost)))
	r.reaches(1, kLastGood)
	if _, e := r.stateOf(1); e != notAnsweringText {
		t.Errorf("the reason shown is %q", e)
	}
	if r.hashOf(1) != old || strings.Contains(r.slotJSON("a"), badHost) {
		t.Error("the refused settings are in the slot")
	}
	if !r.called(sock.OpRmIn, "a", hexID(1)+".2") || r.called(sock.OpRmIn, "a", hexID(1)+".1") {
		t.Error("the new generation, and only it, was to be taken out")
	}
	r.pr.setFail(r.pr.failProbe, slotAAddr+":20002", false)
	r.within("a later try puts it in", func() bool { h := r.hashOf(1); return h != "" && h != old })
	r.reaches(1, kApplied)
}

// Mutation: a held edit waits out its back-off although the settings in use have stopped
// working, so the location stays down for up to an hour.
func TestHeldEditIsTriedAtOnceWhenTheOldExitDies(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour })
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	old := r.hashOf(1)
	r.pr.setFail(r.pr.failProbe, slotAAddr+":20002", true)
	r.config(xc(1, 7, 1, vless(badHost)))
	r.reaches(1, kLastGood)

	r.pr.setFail(r.pr.failProbe, slotAAddr+":20002", false) // the new credential is switched on
	r.pr.setFail(r.pr.failProbe, slotAAddr+":20001", true)  // and the old one off
	r.within("the new one goes in", func() bool { h := r.hashOf(1); return h != "" && h != old })
}

// Mutation: protection rests on a health that is known to be good, so a restart of the
// agent (health unknown) puts a held edit in over an exit that works.
func TestRestartOfTheAgentDoesNotPutARefusedEditIn(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	old := r.hashOf(1)
	r.pr.setFail(r.pr.failProbe, slotAAddr+":20002", true)
	r.config(xc(1, 7, 1, vless(badHost)))
	r.reaches(1, kLastGood)

	adds := len(r.ctl.ops(sock.OpAddIn))
	r.restart()
	r.config(xc(1, 7, 1, vless(badHost)))
	r.within("tried once more", func() bool { return len(r.ctl.ops(sock.OpAddIn)) > adds })
	r.reaches(1, kLastGood)
	if r.hashOf(1) != old {
		t.Error("the refused edit went in after the restart")
	}
}

// Mutation: every change is protected, so an edit can not replace settings that are known
// to be down.
func TestEditOfAnExitThatIsDownGoesInWithoutAnAnswer(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	old := r.hashOf(1)
	r.pr.setFail(r.pr.failProbe, slotAAddr, true)
	r.within("seen down", func() bool { return r.healthyConfigs() == 0 })
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.within("the edit goes in", func() bool { h := r.hashOf(1); return h != "" && h != old })
}

// Mutation: a held edit is rendered into a release upgrade and blocks it.
func TestUpgradeIsNotBlockedByAnEditThatDoesNotAnswer(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour })
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	old := r.hashOf(1)
	r.failWhereSlotHolds(badHost)
	r.config(xc(1, 7, 1, statefulFrag(badHost), bogusPath))
	r.reaches(1, kLastGood)

	r.writeAllow("v26.11.9", "v26.11.10")
	if err := writeFile(r.layout.Candidate(), []byte("v26.11.10 run-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.within("the upgrade switches with the running settings", func() bool { return r.persisted().Version == "v26.11.10" })
	if r.hashOf(1) != old || r.alerts.Count("xray_upgrade_blocked") != 0 {
		t.Errorf("the refused edit went in, or the upgrade was blocked (%d)", r.alerts.Count("xray_upgrade_blocked"))
	}
}

// Mutation: the greeting is skipped while a rebuild only waits (here: for a drain), so a
// hung Xray is not restarted for up to ten minutes (finding X3).
func TestHungSlotIsRestartedWhileARebuildWaits(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Drain = time.Hour })
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.9"), bogusPath))
	r.within("switched, the old slot drains", func() bool { return r.activeSlot() == "b" && r.persisted().Drain != nil })
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.10"), bogusPath))
	r.reaches(1, kPending) // the second edit waits for the drain

	stops := r.units.get("b").stops
	r.pr.setFail(r.pr.failGreet, slotBAddr+":20000", true)
	r.within("the hung slot is restarted", func() bool { return r.units.get("b").stops > stops })
	r.pr.setFail(r.pr.failGreet, slotBAddr+":20000", false)
}
