package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"
)

// Tests of round 1 of the review of package XD (the restore debt). Each names its finding.

// owedWithSilentCtl leaves config 1 with its good fragment (.7) owed a verdict, the failed
// edit (.8) wanted, and a ctl that gives no verdict for anything.
func owedWithSilentCtl(t *testing.T, r *rig) goodRec {
	t.Helper()
	editedConfigRunning(t, r)
	good, _ := r.good(hexID(1))
	r.setTestAnswer(func() error { return &CtlError{Exit: xrayrun.CtlNotJudged, Text: "no answer"} })
	for i := 0; i < 2; i++ {
		time.Sleep(60 * time.Millisecond)
		r.units.crashSeen("a", "exit-code", 23)
	}
	r.eventually("the good fragment is owed a test", func() bool {
		return r.runningRec(hexID(1)) == nil && r.persisted().Restore[hexID(1)] == good.Hash
	})
	return good
}

// XD r1-1: when the ctl then refuses the good fragment, the refusal belongs to the good
// fragment. An edit made while the debt was owed gets no status from it and is tried.
func TestRefusalOfTheGoodFragmentIsNotStampedOnAnUnjudgedEdit(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = 700 * time.Millisecond })
	owedWithSilentCtl(t, r)
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.waitState(1, kPending)
	// The binary refuses the good fragment (.7) and accepts the edit (.9).
	r.ctl.mu.Lock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpTest && bytes.Contains(c.Stdin, []byte("198.51.100.7")) {
			return &CtlError{Exit: 23, Text: "failed to load config: old spelling"}
		}
		return nil
	}
	r.ctl.mu.Unlock()
	r.eventually("the edit runs and the debt is gone", func() bool {
		x := r.runningRec(hexID(1))
		k, _ := r.stateOf(1)
		return x != nil && k == kApplied && len(r.persisted().Restore) == 0
	})
}

// XD r1-1, the exit of restoreGood: the table refuses the good fragment (a release bump), and
// an unjudged edit must still be tried.
func TestTableRefusalOfTheGoodFragmentIsNotStampedOnAnUnjudgedEdit(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = 700 * time.Millisecond })
	owedWithSilentCtl(t, r)
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.waitState(1, kPending)
	// A good file whose accepted list names a key the table refuses: restoreGood says no.
	g, _ := r.good(hexID(1))
	g.Frag = []byte(bogusFrag())
	g.Accepted = nil
	b, _ := json.Marshal(g)
	if err := os.WriteFile(r.m.goodPath(hexID(1)), b, 0o600); err != nil {
		t.Fatal(err)
	}

	r.setTestAnswer(nil)
	r.eventually("the edit runs and the debt is gone", func() bool {
		x := r.runningRec(hexID(1))
		k, _ := r.stateOf(1)
		return x != nil && k == kApplied && len(r.persisted().Restore) == 0
	})
}

// legacyDebt rewrites state.json as an older agent wrote it: restore, no restore_failed.
func legacyDebt(t *testing.T, r *rig) {
	t.Helper()
	r.stop()
	p := r.m.statePath("state.json")
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	if _, ok := raw["restore"]; !ok {
		t.Fatal("state.json holds no restore")
	}
	delete(raw, "restore_failed")
	b, _ = json.Marshal(raw)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	r.m = New(r.opts)
	r.start()
}

// XD r1-2, r1-5: a debt from an older state.json learns the hash that failed, so an edit made
// after the upgrade is tried instead of being stamped last_good "crashed".
func TestLegacyDebtDoesNotFreezeAnEditMadeAfterTheUpgrade(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = 700 * time.Millisecond })
	good := owedWithSilentCtl(t, r)
	legacyDebt(t, r)
	// The hub sends the fragment that failed first, as it does after a restart.
	r.config(xc(1, 7, 1, vless("198.51.100.8")))
	r.eventually("the debt knows the failed hash", func() bool {
		return r.persisted().RestoreFailed[hexID(1)] != "" && r.persisted().Restore[hexID(1)] == good.Hash
	})
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.waitState(1, kPending)
	r.setTestAnswer(nil)
	r.eventually("the edit runs and the debt is gone", func() bool {
		x := r.runningRec(hexID(1))
		k, _ := r.stateOf(1)
		return x != nil && x.Hash != good.Hash && k == kApplied && len(r.persisted().Restore) == 0
	})
}

// XD r1-5 with a crash mark: the mark names the failed fragment before the wanted one is
// looked at.
func TestLegacyDebtTakesTheFailedHashFromTheCrashMark(t *testing.T) {
	m := newRig(t, nil).m
	m.loadState()
	m.st.Restore["aa"] = "good"
	m.st.Crashed["aa"] = "marked"
	m.wanted["aa"] = &cfgRec{hex: "aa", hash: "other"}
	m.st.Restore["bb"] = "good"
	m.wanted["bb"] = &cfgRec{hex: "bb", hash: "wanted"}
	m.st.Restore["cc"] = "good" // not wanted: left for retestRestored to forgive
	m.fillLegacyDebts()
	if got := m.st.RestoreFailed["aa"]; got != "marked" {
		t.Errorf("aa failed %q, want the crash mark", got)
	}
	if got := m.st.RestoreFailed["bb"]; got != "wanted" {
		t.Errorf("bb failed %q, want the wanted hash", got)
	}
	if _, ok := m.st.RestoreFailed["cc"]; ok {
		t.Error("a debt of a config that is not wanted got a failed hash")
	}
}

// XD r1-4: a rebuild does not render the fragment that a restore debt holds out, so it cannot
// put that fragment in ahead of the good one; a config that runs is rendered as always.
func TestRebuildDoesNotRenderTheFragmentAHeldDebtKeepsOut(t *testing.T) {
	r := newRig(t, nil)
	m := r.m
	m.loadState()
	tbl, _ := xrayschema.For("v26.11.9")
	c := &cfgRec{hex: hexID(1), hash: "failed", Fragment: []byte(vless("198.51.100.8"))}
	m.wanted[c.hex] = c
	m.owe(c.hex, "good", "failed")
	rb := &rebuildReq{reason: rbBase}
	_, ok, fatal := m.renderForRebuild(context.Background(), rb, "v26.11.9", tbl, "b", c, FirstPort)
	if ok || fatal {
		t.Fatalf("the held fragment was rendered by a rebuild: ok=%v fatal=%v", ok, fatal)
	}
	if n := len(r.ctl.calls); n != 0 {
		t.Errorf("%d control calls for a fragment that stays out", n)
	}
	// An edit made while the debt is owed is not held, so a rebuild renders it.
	e := &cfgRec{hex: hexID(1), hash: "edit", Fragment: []byte(vless("198.51.100.9"))}
	m.wanted[e.hex] = e
	if _, ok, _ := m.renderForRebuild(context.Background(), rb, "v26.11.9", tbl, "b", e, FirstPort); !ok {
		t.Error("an edit that the debt does not hold was kept out of the rebuild")
	}
}

// Tests of round 2 of the review of package XD.

// editPendingThenThreeEnds leaves config 1 running an edit (.8) over its good fragment (.7),
// with a newer edit (.9) wanted that the ctl gave no verdict for, and then ends the process
// as many times as a third end needs. The ctl judges everything else.
func editPendingThenThreeEnds(t *testing.T, r *rig, goodAnswer error) goodRec {
	t.Helper()
	editedConfigRunning(t, r)
	good, _ := r.good(hexID(1))
	var silent, asked atomic.Bool
	silent.Store(true)
	r.ctl.mu.Lock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op != sock.OpTest {
			return nil
		}
		switch {
		case bytes.Contains(c.Stdin, []byte("198.51.100.9")) && silent.Load():
			asked.Store(true)
			return &CtlError{Exit: xrayrun.CtlNotJudged, Text: "no answer"}
		case bytes.Contains(c.Stdin, []byte("198.51.100.7")):
			return goodAnswer
		}
		return nil
	}
	r.ctl.mu.Unlock()
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.eventually("the ctl was asked about the edit and gave no verdict", asked.Load)
	// Three ends of a running process (not two failed starts, which another path handles).
	for i := 0; i < 3; i++ {
		time.Sleep(60 * time.Millisecond)
		r.units.crashSeen(r.activeSlot(), "signal", 0)
	}
	// From here the ctl judges the edit too, so what is left is what reconcile does with it.
	r.eventually("the third end was handled", func() bool {
		x := r.runningRec(hexID(1))
		return x == nil || x.Hash == good.Hash
	})
	silent.Store(false)
	return good
}

// XD r2-2, r2-3: a third end puts the good fragment back and stamps nothing on an edit that
// nothing judged, so reconcile then tries it. Stamped last_good, it was never tried.
func TestThirdEndDoesNotStampAnUnjudgedEdit(t *testing.T) {
	cases := map[string]error{
		"good fragment passes":    nil,
		"binary refuses the good": &CtlError{Exit: 23, Text: "failed to load config: old spelling"},
	}
	for name, goodAnswer := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(tm *Timing) { tm.QuietHour = 700 * time.Millisecond })
			good := editPendingThenThreeEnds(t, r, goodAnswer)
			r.eventually("the edit runs and is applied", func() bool {
				x := r.runningRec(hexID(1))
				k, _ := r.stateOf(1)
				return x != nil && x.Hash != good.Hash && k == kApplied
			})
		})
	}
}

// refusedEditOverAnOwedDebt leaves config 1 owed a test of its good fragment, with the wanted
// fragment an edit that was refused with a text of its own.
func refusedEditOverAnOwedDebt(t *testing.T) *rig {
	t.Helper()
	r := owedRig(t)
	c := r.m.wanted[hexID(1)]
	r.m.setStatus(hexID(1), kRefused, "its own error", c.hash)
	r.m.st.RestoreFailed[hexID(1)] = "another"
	return r
}

// XD r2-1: a refusal of the good fragment does not replace the text of an edit that was
// already refused, since that text is what the admin has to fix.
func TestRefusalOfTheGoodFragmentKeepsTheTextOfARefusedEdit(t *testing.T) {
	t.Run("binary", func(t *testing.T) {
		r := refusedEditOverAnOwedDebt(t)
		r.setTestAnswer(func() error { return &CtlError{Exit: 23, Text: "failed to load config: old spelling"} })
		r.m.retestRestored(t.Context())
		if s := r.m.status[hexID(1)]; s == nil || s.kind != kRefused || s.err != "its own error" {
			t.Errorf("status %+v, want the edit's own refusal", s)
		}
	})
	t.Run("table", func(t *testing.T) {
		r := refusedEditOverAnOwedDebt(t)
		g, _ := r.good(hexID(1))
		g.Frag = []byte(bogusFrag())
		g.Accepted = nil
		b, _ := json.Marshal(g)
		if err := os.WriteFile(r.m.goodPath(hexID(1)), b, 0o600); err != nil {
			t.Fatal(err)
		}
		r.m.retestRestored(t.Context())
		if s := r.m.status[hexID(1)]; s == nil || s.kind != kRefused || s.err != "its own error" {
			t.Errorf("status %+v, want the edit's own refusal", s)
		}
	})
}
