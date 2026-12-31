package xray

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// ctlNoVerdict are the answers of a ctl that judged nothing about a fragment: no answer at
// all, a release its allow file does not name and a binary that did not run (B5 r2-4). A
// timeout and a signal are left out: they count towards a verdict when they repeat, and have
// their own tests (review6_test.go).
var ctlNoVerdict = map[string]error{
	"no answer":   errors.New("xray: ctl.sock does not answer"),
	"not allowed": &CtlError{Exit: xrayrun.CtlNotJudged, Text: "release is not allowed"},
	"not run":     &CtlError{Exit: xrayrun.CtlNoRun, Text: "the binary did not run"},
}

func (r *rig) setTestAnswer(f func() error) {
	r.ctl.mu.Lock()
	defer r.ctl.mu.Unlock()
	if f == nil {
		r.ctl.onCall = nil
		return
	}
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpTest {
			return f()
		}
		return nil
	}
}

// editedConfigRunning leaves config 1 running an edit whose good file is the older one.
func editedConfigRunning(t *testing.T, r *rig) {
	t.Helper()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.eventually("A has a good file", func() bool { _, ok := r.good(hexID(1)); return ok })
	r.config(xc(1, 7, 1, vless("198.51.100.8")))
	r.eventually("the edit runs", func() bool {
		g, ok := r.good(hexID(1))
		x := r.runningRec(hexID(1))
		return ok && x != nil && x.Hash != g.Hash
	})
}

// B5-r2-2: two failed starts in 10 s write the config again from good/, each fragment
// tested alone first: a refusal takes it out, no verdict keeps it and the good file.
func TestStartFailRestoreIsTested(t *testing.T) {
	failTwice := func(r *rig) {
		for i := 0; i < 2; i++ {
			time.Sleep(60 * time.Millisecond)
			r.units.crashSeen("a", "exit-code", 23)
		}
	}
	t.Run("refused", func(t *testing.T) {
		r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
		editedConfigRunning(t, r)
		r.setTestAnswer(func() error { return &CtlError{Exit: 23, Text: "failed to load config: old spelling"} })
		failTwice(r)
		r.waitState(1, kRefused)
		r.eventually("good file gone, config out", func() bool {
			_, ok := r.good(hexID(1))
			return !ok && r.runningRec(hexID(1)) == nil
		})
	})
	for name, noVerdict := range ctlNoVerdict {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
			editedConfigRunning(t, r)
			good, _ := r.good(hexID(1))
			r.setTestAnswer(func() error { return noVerdict })
			failTwice(r)
			r.eventually("the config is out of the slot and owed a test", func() bool {
				return r.runningRec(hexID(1)) == nil && r.persisted().Restore[hexID(1)] == good.Hash
			})
			if _, ok := r.good(hexID(1)); !ok {
				t.Error("the good file was deleted without a verdict")
			}
			if strings.Contains(r.slotJSON("a"), hexID(1)) {
				t.Error("the slot file holds a fragment that no test judged")
			}
			r.setTestAnswer(nil)
			r.eventually("the tested good fragment runs", func() bool {
				x := r.runningRec(hexID(1))
				return x != nil && x.Hash == good.Hash
			})
		})
	}
}

// B5-r2-4, the same class in applyOne: a timeout of the test is no refusal of the
// fragment; the config stays pending and is applied once the ctl answers.
func TestTimeoutOfTheTestIsNotARefusal(t *testing.T) {
	r := newRig(t, nil)
	r.setTestAnswer(func() error { return &CtlError{Exit: xrayrun.CtlNotJudged, Text: "cancelled"} })
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kPending)
	r.setTestAnswer(nil)
	r.waitState(1, kApplied)
}

// B5-r2-7: a refusal that is about the agent build (no allow list for the release) never
// costs the good file, and the running set is not left up on trust.
func TestNoAllowListKeepsTheGoodFiles(t *testing.T) {
	r := newRig(t, nil)
	rec := runRec{ID: hexID(1), Hash: "h", Port: 20001, Frag: []byte(vless("198.51.100.7"))}
	r.m.writeGood(rec)
	r.m.dropRefusedGood(rec.ID, noTableRefusal)
	if _, ok := r.good(rec.ID); !ok {
		t.Fatal("the good file went with a refusal about the agent build")
	}
	r.m.dropRefusedGood(rec.ID, "the last good fragment is refused by the allow list now: x")
	if _, ok := r.good(rec.ID); ok {
		t.Fatal("a refusal by the table kept the good file")
	}
	r.m.writeGood(rec)
	r.m.version = "v1.2.3" // a release the agent has no table for
	r.m.st.Slot = "a"      // as loadState leaves it: a removal is written down against a slot
	r.m.st.Running = []runRec{rec}
	r.m.recheckRunning(context.Background())
	if r.m.running(rec.ID) != nil {
		t.Error("a fragment stays up with no allow list to judge it")
	}
	if _, ok := r.good(rec.ID); !ok {
		t.Error("the good file went with the running fragment")
	}
	if s := r.m.status[rec.ID]; s == nil || s.kind != kRefused {
		t.Errorf("status %+v, want refused", s)
	}
}

// A good fragment that is owed a verdict is not overtaken by the edit that stopped the
// start: the ctl judges the edit (it answers for it) but not the good fragment, as a ctl
// that comes back in the middle of a pass would. The edit must stay out until the good
// fragment has been tested and put back, whichever of the two the ctl answers first.
func TestOwedGoodFragmentIsNotOvertakenByTheEdit(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
	editedConfigRunning(t, r)
	good, _ := r.good(hexID(1))
	// The good fragment goes to 198.51.100.7, the edit to 198.51.100.8.
	var goodAnswers atomic.Bool
	var seenMu sync.Mutex
	var order []string // the fragments the ctl was asked about once it answers for the good one
	r.ctl.mu.Lock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op != sock.OpTest {
			return nil
		}
		isGood := bytes.Contains(c.Stdin, []byte("198.51.100.7"))
		if isGood && !goodAnswers.Load() {
			return ctlNoVerdict["no answer"]
		}
		if goodAnswers.Load() {
			seenMu.Lock()
			order = append(order, map[bool]string{true: "good", false: "edit"}[isGood])
			seenMu.Unlock()
		}
		return nil
	}
	r.ctl.mu.Unlock()
	for i := 0; i < 2; i++ {
		time.Sleep(60 * time.Millisecond)
		r.units.crashSeen("a", "exit-code", 23)
	}
	r.eventually("the good fragment is owed a test", func() bool {
		return r.runningRec(hexID(1)) == nil && r.persisted().Restore[hexID(1)] == good.Hash
	})
	// Several retries pass, each asking the ctl about the edit as well if the loop let it.
	time.Sleep(500 * time.Millisecond)
	if x := r.runningRec(hexID(1)); x != nil {
		t.Fatalf("a fragment runs while the good one is owed a verdict (good: %v)", x.Hash == good.Hash)
	}
	goodAnswers.Store(true)
	// The good fragment is only seen running for a moment: the edit follows within a tick or
	// two, so a poll can miss it. The ctl's order below proves it was tested first (the
	// debt is held until then), and the debt must be gone once the edit runs.
	r.eventually("the good fragment is asked about", func() bool {
		seenMu.Lock()
		defer seenMu.Unlock()
		return len(order) > 0
	})
	// The edit is no longer held once the good fragment is back, and it is then tried like any
	// edit (a failed start judged it no more than any other config): it runs, after the good
	// fragment was asked about and put back, never ahead of it (XD r1-4).
	r.eventually("the edit runs after the good fragment", func() bool {
		x := r.runningRec(hexID(1))
		return x != nil && x.Hash != good.Hash && len(r.persisted().Restore) == 0
	})
	seenMu.Lock()
	defer seenMu.Unlock()
	if len(order) == 0 || order[0] != "good" {
		t.Errorf("the ctl was asked in the order %v, want the good fragment first", order)
	}
}

// O11N r4-3: the debt is against the fragment that failed. An admin who pastes another
// fragment while the good one is owed a verdict gets that fragment judged and run once the good
// one is back, against it: it says that it waits meanwhile, and it is not reported against the
// good fragment's later verdict.
func TestEditWhileARestoreIsOwedIsJudgedItself(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
	editedConfigRunning(t, r)
	good, _ := r.good(hexID(1))
	// The good fragment (.7) and the failed edit (.8) get no verdict; the next edit (.9) does.
	r.ctl.mu.Lock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpTest && !bytes.Contains(c.Stdin, []byte("198.51.100.9")) {
			return ctlNoVerdict["no answer"]
		}
		return nil
	}
	r.ctl.mu.Unlock()
	for i := 0; i < 2; i++ {
		time.Sleep(60 * time.Millisecond)
		r.units.crashSeen("a", "exit-code", 23)
	}
	r.eventually("the good fragment is owed a test", func() bool {
		return r.runningRec(hexID(1)) == nil && r.persisted().Restore[hexID(1)] == good.Hash
	})
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.eventually("the edit says that it waits", func() bool {
		k, text := r.stateOf(1)
		return k == kRefused && text == owedText
	})
	if x := r.runningRec(hexID(1)); x != nil {
		t.Fatalf("the edit went in over nothing: %+v", x)
	}
	r.setTestAnswer(nil)
	r.waitState(1, kApplied)
	r.eventually("the third fragment runs and the debt is gone", func() bool {
		x := r.runningRec(hexID(1))
		return x != nil && x.Hash != good.Hash && len(r.persisted().Restore) == 0
	})
	// Nothing brings the old good fragment back after that.
	time.Sleep(400 * time.Millisecond)
	if x := r.runningRec(hexID(1)); x == nil || x.Hash == good.Hash {
		t.Error("the good fragment replaced the admin's edit")
	}
}

// O11N r5-1: an edit made while a restore is owed must not end the debt. An edit that the
// allow list refuses is judged against the good fragment once the ctl answers, so the
// location shows last_good and keeps serving, instead of staying dark with a good file on
// disk and nothing that restores it.
func TestRefusedEditWhileARestoreIsOwedStillRestoresTheGoodFragment(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
	editedConfigRunning(t, r)
	good, _ := r.good(hexID(1))
	// The ctl gives no verdict at all until it is told to: neither for the good fragment
	// nor for the failed edit.
	r.setTestAnswer(func() error { return &CtlError{Exit: xrayrun.CtlNotJudged, Text: "no answer"} })
	for i := 0; i < 2; i++ {
		time.Sleep(60 * time.Millisecond)
		r.units.crashSeen("a", "exit-code", 23)
	}
	r.eventually("the good fragment is owed a test", func() bool {
		return r.runningRec(hexID(1)) == nil && r.persisted().Restore[hexID(1)] == good.Hash
	})
	// The schema refuses this one without asking the ctl, as a typo in a pasted edit would be.
	// It waits behind the owed fragment like any edit, and the loop has to have read it before
	// the ctl answers, or the earlier edit is tried after the restore.
	bad := `{"outbounds":[{"protocol":"loopback","settings":{"inboundTag":"x"}}]}`
	r.config(xc(1, 7, 1, bad))
	r.waitOwed(1, bad)
	if r.persisted().Restore[hexID(1)] != good.Hash {
		t.Fatal("the edit ended the debt of the good fragment")
	}
	r.setTestAnswer(nil)
	r.eventually("the good fragment runs and the edit is shown as refused with it", func() bool {
		x := r.runningRec(hexID(1))
		k, _ := r.stateOf(1)
		return x != nil && x.Hash == good.Hash && k == kLastGood && len(r.persisted().Restore) == 0
	})
}

// O11N r6-1: a valid edit made while a restore is owed and the ctl is silent is tried once
// the ctl answers. The good fragment is put back first, and the edit must not be stamped as
// judged (last_good "crashed") by that restore: it ends running and the debt is gone.
func TestValidEditWhileARestoreIsOwedIsTriedAfterTheRestore(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = editQuiet })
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
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.waitOwed(1, vless("198.51.100.9"))
	r.setTestAnswer(nil)
	r.eventually("the edit runs and the debt is gone", func() bool {
		x := r.runningRec(hexID(1))
		k, _ := r.stateOf(1)
		return x != nil && x.Hash != good.Hash && k == kApplied && len(r.persisted().Restore) == 0
	})
}

// editQuiet is the quiet period of the tests that need a good file older than the edit that
// runs: the good file is written by the first quiet pass, and a second pass would promote the
// edit to good before the third end comes. 700 ms left no room for a slow runner (the
// first edit and the three ends must all fit between two passes), so a third end sometimes
// found the edit already good and the search took the config out instead (XD red-1, flake).
const editQuiet = 2 * time.Second
