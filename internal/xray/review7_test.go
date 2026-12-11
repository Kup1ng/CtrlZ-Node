package xray

import (
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// owedRig leaves config 1 owed a test: its good file is on disk, the debt is in state.json
// and nothing runs, as after a third end with a silent ctl and a restart of the agent.
func owedRig(t *testing.T) *rig {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.stop()
	rec := r.runningRec(hexID(1))
	r.m.writeGood(*rec)
	// A third end writes the debt with the hash that failed (owe); a bare Restore entry is the
	// legacy shape that reconcile fills first (fillLegacyDebts), which a direct retestRestored
	// call here would skip.
	r.m.owe(hexID(1), rec.Hash, rec.Hash, accKey(rec.Accepted))
	r.m.dropRunning(hexID(1))
	return r
}

// B5-r2-1: a config removed while its restore debt is owed takes the good file with it. After
// a restart nothing else knows the id, and the file holds the credentials.
func TestRemovedConfigWithARestoreDebtLosesItsGoodFile(t *testing.T) {
	r := owedRig(t)
	if _, ok := r.good(hexID(1)); !ok {
		t.Fatal("the good file is not there to begin with")
	}
	delete(r.m.wanted, hexID(1))
	r.m.retestRestored(t.Context())
	if _, ok := r.good(hexID(1)); ok {
		t.Error("the good file of a removed config stayed on disk")
	}
	if len(r.m.st.Restore) != 0 {
		t.Error("the debt of a removed config stayed")
	}
}

// B5-r2-2: three stalls of the retest refuse the config but never cost the good file, since
// a stall of the whole node looks the same. The binary's own refusal still deletes it.
func TestStallRefusalOfARestoredFragmentKeepsTheGoodFile(t *testing.T) {
	r := owedRig(t)
	r.setTestAnswer(func() error { return &CtlError{Exit: xrayrun.CtlTimeout, Text: "timeout"} })
	for i := 0; i < stallsToVerdict; i++ {
		r.m.retestRestored(t.Context())
	}
	if s := r.m.status[hexID(1)]; s == nil || s.kind != kRefused {
		t.Errorf("status %v, want refused", s)
	}
	if _, ok := r.good(hexID(1)); !ok {
		t.Error("three stalls deleted the good file")
	}
}

// B5-r2-3: a new release whose binary hangs on -test is a release that did not start: the
// upgrade is blocked soon, and no config is refused for the release's fault.
func TestUpgradeToAHangingBinaryIsBlockedSoonAndRefusesNothing(t *testing.T) {
	r := newRig(t, nil)
	r.writeAllow("v26.11.9", "v26.11.10")
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	var stalls atomic.Int32
	r.ctl.mu.Lock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpTest && c.Version == "v26.11.10" {
			stalls.Add(1)
			return &CtlError{Exit: xrayrun.CtlTimeout, Text: "timed out"}
		}
		return nil
	}
	r.ctl.mu.Unlock()
	if err := os.WriteFile(r.layout.Candidate(), []byte("v26.11.10 run-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.eventually("the upgrade is blocked", func() bool { return r.alerts.Count("xray_upgrade_blocked") == 1 })
	if k, _ := r.stateOf(1); k == kRefused || k == kLastGood {
		t.Errorf("config 1 is %v for the new release's fault", k)
	}
	if r.activeSlot() != "a" {
		t.Error("the slot switched to a binary that hangs")
	}
}

// INTN5: the two lanes' changes meet in removeConfigKeeping. XD's debt (a good file and an owed
// restore verdict) and XLAB's order (the address leaves the list, from every slot, before any handler
// goes) must both hold when a config that runs with an old generation and an owed debt is removed:
// the list never names it at a removal call, and nothing of it, debt or good file, comes back.
func TestRemovalWithAnOwedDebtAndAnOldGenerationLeavesTheListFirstAndForgetsTheDebt(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Drain = time.Hour }) // the old generation stays retired
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.config(xc(1, 7, 1, vless("198.51.100.77")))
	r.eventually("the old generation is draining", func() bool {
		l := r.locs()
		return l != nil && len(l.Configs) == 1 && len(l.Draining) == 1
	})
	r.stop()
	rec := r.runningRec(hexID(1))
	r.m.writeGood(*rec)
	r.m.owe(hexID(1), rec.Hash, rec.Hash, accKey(rec.Accepted))

	var removals, stale atomic.Int32
	r.ctl.mu.Lock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpRmRules || c.Op == sock.OpRmIn || c.Op == sock.OpRmOut {
			removals.Add(1)
			if l := r.locs(); l == nil || len(l.Configs) != 0 || len(l.Draining) != 0 {
				stale.Add(1)
			}
		}
		return nil
	}
	r.ctl.mu.Unlock()

	r.m.removeConfig(t.Context(), hexID(1))

	if removals.Load() < 6 {
		t.Errorf("%d handler removals, want both generations' rule, inbound and outbound", removals.Load())
	}
	if stale.Load() != 0 {
		t.Errorf("%d handler removals ran while the list still named the config or its old generation", stale.Load())
	}
	if _, ok := r.good(hexID(1)); ok {
		t.Error("the good file of a removed config stayed on disk")
	}
	if len(r.m.st.Restore) != 0 || len(r.m.st.RestoreFailed) != 0 || len(r.m.st.RestoreFailedAcc) != 0 || len(r.m.st.RestoreStart) != 0 {
		t.Errorf("the debt of a removed config stayed: %v", r.m.st.Restore)
	}
	if len(r.m.st.Retired) != 0 {
		t.Error("an older generation of the removed config stayed in state")
	}
	// Nothing may bring it back: a later retest of owed fragments finds no debt and no file.
	r.m.retestRestored(t.Context())
	if r.m.running(hexID(1)) != nil {
		t.Error("the removed config runs again after a retest")
	}
}

// INTN5-r1-1: removeFromOld, the other caller of takeOutOfOld and finishOld, is the path of a config that
// is not wanted and does not run but is still held by an older generation. Its copy's address leaves
// draining[] before the handlers go, as on the active path (7.5).
func TestRemovalFromOldGenerationsLeavesDrainingBeforeTheHandlersGo(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Drain = time.Hour }) // the old generation stays retired
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.config(xc(1, 7, 1, vless("198.51.100.77")))
	r.eventually("the old generation is draining", func() bool {
		l := r.locs()
		return l != nil && len(l.Configs) == 1 && len(l.Draining) == 1
	})
	r.stop()
	// The active copy is gone (a search took it out); only the older generation still carries the config.
	r.m.dropRunning(hexID(1))
	r.m.publish()
	if l := r.locs(); l == nil || len(l.Configs) != 0 || len(l.Draining) != 1 {
		t.Fatalf("setup: the list is %+v, want no active config and one draining copy", l)
	}

	var removals, stale atomic.Int32
	r.ctl.mu.Lock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpRmRules || c.Op == sock.OpRmIn || c.Op == sock.OpRmOut {
			removals.Add(1)
			if l := r.locs(); l == nil || len(l.Draining) != 0 {
				stale.Add(1)
			}
		}
		return nil
	}
	r.ctl.mu.Unlock()

	r.m.removeFromOld(t.Context(), hexID(1))

	if removals.Load() < 3 {
		t.Errorf("%d handler removals, want the old generation's rule, inbound and outbound", removals.Load())
	}
	if stale.Load() != 0 {
		t.Errorf("%d handler removals ran while draining[] still named the copy", stale.Load())
	}
	if len(r.m.st.Retired) != 0 {
		t.Error("an older generation of the removed config stayed in state")
	}
}
