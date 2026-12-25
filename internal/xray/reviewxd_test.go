package xray

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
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
	r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
	owedWithSilentCtl(t, r)
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.waitOwed(1, vless("198.51.100.9"))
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
	r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
	owedWithSilentCtl(t, r)
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.waitOwed(1, vless("198.51.100.9"))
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
	delete(raw, "restore_start") // the flag is as new as restore_failed
	b, _ = json.Marshal(raw)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	r.m = r.newManager()
	r.start()
}

// XD r1-2, r1-5: a debt from an older state.json learns the hash that failed, so an edit made
// after the upgrade is tried instead of being stamped last_good "crashed".
func TestLegacyDebtDoesNotFreezeAnEditMadeAfterTheUpgrade(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
	good := owedWithSilentCtl(t, r)
	legacyDebt(t, r)
	// The hub sends the fragment that failed first, as it does after a restart.
	r.config(xc(1, 7, 1, vless("198.51.100.8")))
	r.eventually("the debt knows the failed hash", func() bool {
		return r.persisted().RestoreFailed[hexID(1)] != "" && r.persisted().Restore[hexID(1)] == good.Hash
	})
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.eventually("the edit says that it waits", func() bool {
		k, text := r.stateOf(1)
		return k == kRefused && text == owedText
	})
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
	if got := m.st.RestoreFailed["bb"]; got != unknownFailed {
		t.Errorf("bb failed %q, want the sentinel: no mark names a fragment (XD r1-3, r1-6)", got)
	}
	if _, ok := m.st.RestoreFailed["cc"]; ok {
		t.Error("a debt of a config that is not wanted got a failed hash")
	}
}

// XD r1-4: a rebuild does not render anything for a config whose good fragment is owed, so it
// cannot put another one in ahead of it. The one exception is the very fragment that the search
// took out, which comes back as a first add.
func TestRebuildDoesNotRenderTheFragmentAHeldDebtKeepsOut(t *testing.T) {
	r := newRig(t, nil)
	m := r.m
	m.loadState()
	tbl, _ := xrayschema.For("v26.11.9")
	c := &cfgRec{hex: hexID(1), hash: "failed", Fragment: []byte(vless("198.51.100.8"))}
	m.wanted[c.hex] = c
	m.owe(c.hex, "good", "failed", c.acc)
	rb := &rebuildReq{reason: rbBase}
	render := func(c *cfgRec) (ok, fatal bool) {
		_, ok, fatal = m.renderForRebuild(context.Background(), rb, "v26.11.9", tbl, "b", c, FirstPort)
		return ok, fatal
	}
	if ok, fatal := render(c); ok || fatal {
		t.Fatalf("the held fragment was rendered by a rebuild: ok=%v fatal=%v", ok, fatal)
	}
	e := &cfgRec{hex: hexID(1), hash: "edit", Fragment: []byte(vless("198.51.100.9"))}
	m.wanted[e.hex] = e
	if ok, _ := render(e); ok {
		t.Error("an edit was rendered ahead of the good fragment")
	}
	if n := len(r.ctl.calls); n != 0 {
		t.Errorf("%d control calls for fragments that stay out", n)
	}
	m.wanted[c.hex] = c
	m.st.RestoreSearch[c.hex] = true
	if ok, _ := render(c); !ok {
		t.Error("what the search took out was kept out of the rebuild")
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
			r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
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

// Tests of round 3 of the review of package XD.

// XD r3-1, r3-3: a verdict holds for the fragment together with its accepted list. An edit
// refused under one list and then changed only in its list is not judged by the old refusal:
// the restore of the good fragment stamps nothing on it and reconcile tries it.
func TestAcceptedListChangeWhileARestoreIsOwedIsNotJudgedByTheOldRefusal(t *testing.T) {
	for _, kind := range []hubv1.XrayConfigStateKind{kRefused, kLastGood} {
		for _, silentFirst := range []bool{false, true} {
			name := kind.String()
			if silentFirst {
				name += " after a pass with no verdict"
			}
			t.Run(name, func(t *testing.T) {
				r := owedRig(t)
				c := r.m.wanted[hexID(1)]
				r.m.setStatus(hexID(1), kind, "unknown field", c.hash)
				r.m.st.RestoreFailed[hexID(1)] = "another"
				c.acc = accKey([]string{"streamSettings.newKey"}) // the admin's remedy
				if silentFirst {
					r.setTestAnswer(func() error { return &CtlError{Exit: xrayrun.CtlNotJudged, Text: "no answer"} })
					r.m.retestRestored(t.Context())
				}
				r.setTestAnswer(nil)
				r.m.retestRestored(t.Context())
				if r.m.running(hexID(1)) == nil {
					t.Fatal("the good fragment was not put back")
				}
				if r.m.waitsForAdmin(c) {
					t.Errorf("the refusal given under the old accepted list stands on the new one: %+v", r.m.status[hexID(1)])
				}
			})
		}
	}
}

// XD r3-2: an edit refused while an older generation ran is stamped last_good. When a third
// end then leaves the config with nothing running, it shows refused with the edit's own text,
// not a last_good that is not in use.
func TestThirdEndShowsARefusedEditRefusedWhenNothingRuns(t *testing.T) {
	refuseEdit := func(c sock.CtlRun) error {
		if bytes.Contains(c.Stdin, []byte("198.51.100.9")) {
			return &CtlError{Exit: 23, Text: "unknown field in the edit"}
		}
		return nil
	}
	cases := map[string]func(c sock.CtlRun) error{
		"binary refuses the good": func(c sock.CtlRun) error {
			if bytes.Contains(c.Stdin, []byte("198.51.100.7")) {
				return &CtlError{Exit: 23, Text: "failed to load config: old spelling"}
			}
			return refuseEdit(c)
		},
		"ctl gives no verdict, then refuses the good": nil,
	}
	for name, goodAnswer := range cases {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
			editedConfigRunning(t, r)
			r.ctl.mu.Lock()
			r.ctl.onCall = func(c sock.CtlRun) error {
				if c.Op != sock.OpTest {
					return nil
				}
				if goodAnswer == nil && bytes.Contains(c.Stdin, []byte("198.51.100.7")) {
					return &CtlError{Exit: xrayrun.CtlNotJudged, Text: "no answer"}
				}
				if goodAnswer != nil {
					return goodAnswer(c)
				}
				return refuseEdit(c)
			}
			r.ctl.mu.Unlock()
			r.config(xc(1, 7, 1, vless("198.51.100.9")))
			r.waitState(1, kLastGood)
			for i := 0; i < 3; i++ {
				time.Sleep(60 * time.Millisecond)
				r.units.crashSeen(r.activeSlot(), "signal", 0)
			}
			r.eventually("nothing runs for the config", func() bool { return r.runningRec(hexID(1)) == nil })
			r.waitState(1, kRefused)
			if _, e := r.stateOf(1); !strings.Contains(e, "unknown field in the edit") {
				t.Errorf("error %q, want the edit's own refusal", e)
			}
			if goodAnswer == nil {
				// The ctl now judges the good fragment too, and refuses it.
				r.setTestAnswer(func() error { return &CtlError{Exit: 23, Text: "failed to load config: old spelling"} })
				r.eventually("the debt is gone", func() bool { return len(r.persisted().Restore) == 0 })
				if k, e := r.stateOf(1); k != kRefused || !strings.Contains(e, "unknown field in the edit") {
					t.Errorf("state %v error %q, want the edit's own refusal", k, e)
				}
			}
		})
	}
}

// Tests of round 4 of the review of package XD.

// XD r4-1: the fragment hash does not cover the accepted list, so the debt is against the hash
// and the list together. The fragment that failed, with only its list changed since, is an
// edit: the restore of the good fragment judges nothing on it (no last_good "crashed" for a
// list that never ran), and reconcile does not hold it out.
func TestListOnlyChangeOfTheFailedFragmentIsAnEditNotTheFailure(t *testing.T) {
	for _, silentFirst := range []bool{false, true} {
		name := "ctl answers"
		if silentFirst {
			name = "after a pass with no verdict"
		}
		t.Run(name, func(t *testing.T) {
			r := owedRig(t)
			c := r.m.wanted[hexID(1)]
			if r.m.st.RestoreFailed[hexID(1)] != c.hash {
				t.Fatal("the debt is not against the wanted hash: the case under test is not set up")
			}
			c.acc = accKey([]string{"streamSettings.newKey"}) // the admin narrows only the list
			if r.m.debtHolds(hexID(1), c) {
				t.Error("the debt holds out a fragment whose list is not the one that failed")
			}
			if silentFirst {
				r.setTestAnswer(func() error { return &CtlError{Exit: xrayrun.CtlNotJudged, Text: "no answer"} })
				r.m.retestRestored(t.Context())
			}
			r.setTestAnswer(nil)
			r.m.retestRestored(t.Context())
			if r.m.running(hexID(1)) == nil {
				t.Fatal("the good fragment was not put back")
			}
			if r.m.waitsForAdmin(c) {
				t.Errorf("the new list was stamped as judged: %+v", r.m.status[hexID(1)])
			}
		})
	}
}

// XD r4-1: the same list still means the fragment that failed, so the restore stamps it and
// the debt holds it out.
func TestSameListOfTheFailedFragmentStaysJudgedAndHeld(t *testing.T) {
	r := owedRig(t)
	c := r.m.wanted[hexID(1)]
	if !r.m.debtHolds(hexID(1), c) {
		t.Error("the fragment that failed was not held")
	}
	if !r.m.judgedWanted(hexID(1), c, r.m.st.RestoreFailed[hexID(1)], r.m.failedAccOf(hexID(1), c), true) {
		t.Error("the fragment that failed is not judged")
	}
}

// XD r4-1: a debt of an agent that did not keep the list learns it from the wanted config that
// is the failed fragment, and leaves the list of any other config unrecorded.
func TestLegacyDebtLearnsTheFailedList(t *testing.T) {
	m := newRig(t, nil).m
	m.loadState()
	acc := accKey([]string{"streamSettings.oldKey"})
	m.st.Restore["aa"], m.st.RestoreFailed["aa"] = "good", "wanted"
	m.wanted["aa"] = &cfgRec{hex: "aa", hash: "wanted", acc: acc}
	m.st.Restore["bb"], m.st.RestoreFailed["bb"] = "good", "failed"
	m.wanted["bb"] = &cfgRec{hex: "bb", hash: "edit", acc: acc}
	m.fillLegacyDebts()
	if got, has := m.st.RestoreFailedAcc["aa"]; !has || got != acc {
		t.Errorf("aa list %q (%v), want the wanted list", got, has)
	}
	if _, has := m.st.RestoreFailedAcc["bb"]; has {
		t.Error("bb got the list of an edit, not of the fragment that failed")
	}
}

// Tests of round 2 of the review of package XD (round 1 of the findings that follow).

// editedConfigStopped leaves config 1 running its edit (.8) with .7 as its good file, the agent
// stopped, so a test drives the manager's own steps one at a time.
func editedConfigStopped(t *testing.T) (*rig, *cfgRec) {
	t.Helper()
	r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
	editedConfigRunning(t, r)
	r.stop()
	c := r.m.wanted[hexID(1)]
	if c == nil || r.m.running(hexID(1)) == nil {
		t.Fatal("the edit does not run")
	}
	return r, c
}

// XD-r1-1: a third end that meets a list-only edit (the wanted fragment is the running one, the
// accepted list is another) stamps nothing, but the mark is by hash, so nothing renders the
// fragment any more. Reconcile must show the crash, not keep the earlier applied.
func TestThirdEndWithAListOnlyEditPendingDoesNotStayApplied(t *testing.T) {
	r, c := editedConfigStopped(t)
	m := r.m
	if s := m.status[hexID(1)]; s == nil || s.kind != kApplied {
		t.Fatalf("setup: the edit is not applied: %+v", s)
	}
	c.acc = accKey([]string{"streamSettings.newKey"}) // only the list changed
	if !m.putBack(t.Context()) {
		t.Fatal("the third end changed nothing")
	}
	m.reconcile(t.Context())
	s := m.status[hexID(1)]
	if s == nil || s.kind != kLastGood || s.err != "crashed" || s.acc != c.acc {
		t.Errorf("status after a third end over a list-only edit: %+v", s)
	}
}

// startFailOver makes the first of two failed starts already counted and runs the second.
func startFailOver(t *testing.T, m *Manager) {
	t.Helper()
	m.startFails = []time.Time{m.opt.Now()}
	m.onStartFail(t.Context())
}

// XD-r1-2, r1-5: a failed start judges no fragment. The good fragment's refusal (by the binary,
// or by the table) is not a verdict on the wanted one, also when only its accepted list was
// changed since it started: nothing may be stamped, and reconcile must try it.
func TestStartFailRefusalOfTheGoodFragmentStampsNoUnjudgedEdit(t *testing.T) {
	cases := map[string]func(r *rig){
		"binary refuses the good": func(r *rig) {
			r.setTestAnswer(func() error { return &CtlError{Exit: 23, Text: "failed to load config: old spelling"} })
		},
		"table refuses the good": func(r *rig) {
			g, _ := r.good(hexID(1))
			g.Frag = []byte(bogusFrag())
			g.Accepted = nil
			b, _ := json.Marshal(g)
			if err := os.WriteFile(r.m.goodPath(hexID(1)), b, 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			r, c := editedConfigStopped(t)
			setup(r)
			c.acc = accKey([]string{"streamSettings.newKey"})
			startFailOver(t, r.m)
			if r.m.running(hexID(1)) != nil {
				t.Fatal("a refused good fragment runs")
			}
			if r.m.waitsForAdmin(c) {
				t.Errorf("the good fragment's refusal froze the wanted one: %+v", r.m.status[hexID(1)])
			}
		})
	}
}

// XD-r1-2: an edit that already stands refused keeps its own text over the good fragment's.
func TestStartFailKeepsTheTextOfARefusedEdit(t *testing.T) {
	r, c := editedConfigStopped(t)
	r.m.setStatus(hexID(1), kRefused, "its own error", c.hash)
	r.setTestAnswer(func() error { return &CtlError{Exit: 23, Text: "failed to load config: old spelling"} })
	startFailOver(t, r.m)
	if s := r.m.status[hexID(1)]; s == nil || s.kind != kRefused || s.err != "its own error" {
		t.Errorf("status %+v, want the edit's own refusal", s)
	}
}

// XD-r1-4: the debt of a failed start holds the fragment that ran out until the good one is
// back, but judges nothing. When the ctl answers, the good fragment runs and the edit is then
// tried and runs, the same as when the ctl had answered at once; it is not stamped last_good
// "crashed" and frozen.
func TestStartFailDebtDoesNotFreezeTheRunningEditWhenTheCtlAnswers(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
	good := owedWithSilentCtl(t, r)
	if !r.persisted().RestoreStart[hexID(1)] {
		t.Error("the debt of a failed start is not marked as such in state.json")
	}
	r.setTestAnswer(nil)
	r.eventually("the edit runs and the debt is gone", func() bool {
		x := r.runningRec(hexID(1))
		k, _ := r.stateOf(1)
		return x != nil && x.Hash != good.Hash && k == kApplied && len(r.persisted().Restore) == 0
	})
}

// XD-r1-3, r1-6: a debt of an older agent with no crash mark names no failed fragment, whatever
// is wanted: that agent did not hold the wanted fragment, so it may be an edit that was pending.
func TestLegacyDebtWithNoMarkJudgesAndHoldsNothing(t *testing.T) {
	m := newRig(t, nil).m
	m.loadState()
	m.st.Restore["aa"] = "good"
	c := &cfgRec{hex: "aa", hash: "edit", acc: accKey(nil)}
	m.wanted["aa"] = c
	m.fillLegacyDebts()
	failed := m.st.RestoreFailed["aa"]
	if failed == "" || failed == c.hash {
		t.Fatalf("failed %q: it names the wanted fragment or none", failed)
	}
	if m.debtHolds("aa", c) {
		t.Error("the wanted fragment is held out")
	}
	if m.judgedWanted("aa", c, failed, m.failedAccOf("aa", c), true) {
		t.Error("the wanted fragment counts as judged")
	}
}

// XD-r1-3, r1-6 end to end: after the upgrade the ctl answers, the good fragment is put back and
// the wanted edit is tried and runs.
func TestLegacyDebtWithNoMarkLeavesThePendingEditToBeTried(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
	good := owedWithSilentCtl(t, r)
	legacyDebt(t, r)
	r.config(xc(1, 7, 1, vless("198.51.100.8")))
	r.eventually("the fragment says that it waits", func() bool {
		k, text := r.stateOf(1)
		return k == kRefused && text == owedText
	})
	r.setTestAnswer(nil)
	r.eventually("the edit runs and the debt is gone", func() bool {
		x := r.runningRec(hexID(1))
		k, _ := r.stateOf(1)
		return x != nil && x.Hash != good.Hash && k == kApplied && len(r.persisted().Restore) == 0
	})
}

// XD-r2-2: a third end writes a debt that judged its failed fragment, so a mark that an
// earlier failed-start debt left in state.json must not survive into it.
func TestOweClearsTheFailedStartMark(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.stop()
	m := r.m
	m.oweAfterStart(hexID(1), "good", "failed", "acc")
	if !m.st.RestoreStart[hexID(1)] {
		t.Fatal("oweAfterStart does not mark the debt")
	}
	m.owe(hexID(1), "good", "failed2", "acc")
	if m.st.RestoreStart[hexID(1)] {
		t.Error("a debt written by a third end inherited the failed-start mark")
	}
}

// XD-r2-1: the pending status that putBack stamps while the good fragment awaits a verdict
// is not restamped refused by the reconcile that its own wake queues.
func TestReconcileKeepsPendingOfACrashMarkedDebt(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
	editedConfigRunning(t, r)
	r.setTestAnswer(func() error { return errors.New("xray: ctl.sock does not answer") })
	for i := 0; i < 3; i++ {
		time.Sleep(60 * time.Millisecond)
		r.units.crashSeen("a", "signal", 0)
	}
	// The panel reads why on refused (waiting); a restamp would show the crash instead.
	r.eventually("owed a test, and saying so", func() bool {
		k, e := r.stateOf(1)
		return len(r.persisted().Restore) == 1 && k == kRefused && e == owedText
	})
	time.Sleep(300 * time.Millisecond) // several reconcile wakes
	if k, e := r.stateOf(1); k != kRefused || e != owedText {
		t.Errorf("status %v %q after reconcile, want the owed text", k, e)
	}
}

// Tests of round 3 of the review of package XD.

// XD-r3-1: a pending status on a crash-marked hash is kept only while a restore verdict is owed.
// With no debt nothing renders the hash and nothing would ever judge it, so reconcile shows the
// crash like it does for any other status on a marked hash.
func TestReconcileRestampsPendingOfACrashMarkedHashWithNoDebt(t *testing.T) {
	r, c := editedConfigStopped(t)
	m := r.m
	id := hexID(1)
	m.st.Crashed[id] = c.hash
	m.setStatus(id, kPending, "", c.hash)
	m.reconcile(t.Context())
	if s := m.status[id]; s == nil || s.kind != kLastGood || s.err != "crashed" {
		t.Errorf("status %+v with no debt, want last_good crashed", s)
	}
	// The pending kept while a debt is owed is TestReconcileKeepsPendingOfACrashMarkedDebt.
}

// XD-r3-2: a rebuild that fails for good refuses the configs that wait for it, but not one whose
// fragment is crash-marked or whose good fragment is owed a verdict: that one keeps its own
// pending (the crash) and waits for retestRestored.
func TestRebuildFailureLeavesAMarkedOrOwedConfigAlone(t *testing.T) {
	r, c := editedConfigStopped(t)
	m := r.m
	id := hexID(1)
	fail := func() {
		m.queueRebuild(rbBase, "")
		rb := m.rb
		rb.tries = 2
		m.rbFail(rb, "ctl")
	}
	m.st.Crashed[id] = c.hash
	m.owe(id, "good", c.hash, c.acc)
	m.setStatus(id, kPending, "", c.hash)
	fail()
	if s := m.status[id]; s == nil || s.kind != kPending || !s.retryAt.IsZero() {
		t.Errorf("a marked and owed config was refused by the rebuild: %+v", s)
	}
	// A config with no mark and no debt still gets the node's text.
	delete(m.st.Crashed, id)
	m.forgive(id)
	m.setStatus(id, kPending, "", c.hash)
	m.dropRebuild()
	fail()
	if s := m.status[id]; s == nil || s.kind == kPending || s.retryAt.IsZero() {
		t.Errorf("a plain pending config was not refused: %+v", s)
	}
}
