package xray

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// What a restart of the agent, a unit that cannot be read, a silent API and a blocked upgrade
// must not lose. Each test names the mutation it catches.

// removalOp reports whether a ctl call takes a handler out.
func removalOp(op string) bool {
	return op == sock.OpRmRules || op == sock.OpRmIn || op == sock.OpRmOut
}

// silentRemovals makes every removal call end as one the slot's API did not take, while on.
func (r *rig) silentRemovals(on *atomic.Bool) {
	r.ctl.mu.Lock()
	defer r.ctl.mu.Unlock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if on.Load() && removalOp(c.Op) {
			return &CtlError{Exit: 1, Text: dialFailed}
		}
		return nil
	}
}

// Mutations: holds live in memory only, or come back without their status. After a restart
// during a cut nothing says that the change was held, the running exit is seen down before the
// hub's NodeConfig arrives, and the change goes in with no answer over an exit that works again
// when the path is back.
func TestHeldChangeIsStillHeldAfterARestartDuringACut(t *testing.T) {
	for name, frag := range map[string]func(host string) (string, []string){
		"live":             func(h string) (string, []string) { return vless(h), nil },
		"in the idle slot": func(h string) (string, []string) { return statefulFrag(h), []string{bogusPath} },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(tm *Timing) { tm.RetryEvery = 300 * time.Millisecond; tm.Drain = 100 * time.Millisecond })
			u := r.hooked()
			r.start()
			f1, acc1 := frag("198.51.100.7")
			r.config(xc(1, 7, 1, f1, acc1...))
			r.reaches(1, kApplied)
			r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
			old := r.hashOf(1)

			// cut: nothing answers. Without it, only the running exit does.
			var cut atomic.Bool
			var running atomic.Int64 // probes of the running exit
			r.pr.mu.Lock()
			r.pr.onProbe = func(socks string) {
				mine := socks == slotAAddr+":20001"
				if mine {
					running.Add(1)
				}
				r.pr.setFail(r.pr.failProbe, socks, cut.Load() || !mine)
			}
			r.pr.mu.Unlock()
			f2, acc2 := frag(badHost)
			r.config(xc(1, 7, 1, f2, acc2...))
			r.reaches(1, kLastGood)

			cut.Store(true)
			r.restart()
			// Before any NodeConfig: the hold is there with what the admin was told.
			r.within("the held change shows again", func() bool {
				k, e := r.stateOf(1)
				return k == kLastGood && e == notAnsweringText
			})
			seen := running.Load()
			r.within("the running exit is seen down", func() bool { return running.Load() >= seen+5 })
			if r.healthyConfigs() != 0 {
				t.Fatal("the running exit answers during the cut")
			}

			tries := func() int64 { return int64(len(r.ctl.ops(sock.OpAddIn))) + u.startsB.Load() }
			before := tries()
			r.config(xc(1, 7, 1, f2, acc2...)) // the hub's resend
			r.within("tried again, more than once", func() bool { return tries() >= before+3 })
			if r.hashOf(1) != old {
				t.Fatal("the held change went in with no answer after the restart")
			}
			cut.Store(false)
			r.within("the old exit is back", func() bool { return r.healthyConfigs() == 1 })
			if k, _ := r.stateOf(1); k != kLastGood || r.hashOf(1) != old {
				t.Fatalf("after the cut the location does not have its working settings: %v", k)
			}
			b, err := os.ReadFile(r.m.statePath("state.json"))
			if err != nil || !strings.Contains(string(b), `"held"`) {
				t.Fatalf("no hold on record: %v", err)
			}
			if strings.Contains(string(b), badHost) {
				t.Error("state.json holds a part of the held fragment")
			}
		})
	}
}

// Mutations: a status that judges nothing (a pending one, a failure of the node, a word about the
// fragment that runs) ends the hold, and the change then needs no answer any more.
func TestOnlyAVerdictOnTheHeldFragmentEndsItsHold(t *testing.T) {
	m := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour }).m
	m.loadState()
	c := &cfgRec{hex: hexID(1), hash: "h1", Fragment: []byte(vless("198.51.100.9"))}
	m.wanted[c.hex], m.order = c, []string{c.hex}
	m.st.Running = []runRec{{ID: c.hex, Hash: "h0", Frag: []byte(vless("198.51.100.7"))}}
	m.hold(c, kLastGood, notAnsweringText)

	for name, f := range map[string]func(){
		"a pending status":           func() { m.setStatus(c.hex, kPending, "crashed", c.hash) },
		"a word on the running one":  func() { m.setStatus(c.hex, kLastGood, "crashed", "h0") },
		"a ctl that does not answer": func() { delete(m.status, c.hex); m.pendingAgain(c) },
		"a missing socket count":     func() { delete(m.status, c.hex); m.refuseNoSockets() },
		"a rebuild that failed for good": func() {
			m.showStatus(c.hex, kPending, "", c.hash)
			m.rbFail(&rebuildReq{reason: rbAdd, tries: 2}, "ctl")
		},
	} {
		f()
		if m.held(c) == nil {
			t.Fatalf("%s ended the hold", name)
		}
	}
	m.setStatus(c.hex, kLastGood, "the binary's own words", c.hash)
	if m.held(c) != nil {
		t.Error("a verdict on the held fragment left the hold")
	}
}

// Mutation: a hold outlives an edit, so an admin who goes back to the held settings later waits
// for the old hold's next try although this is a new edit.
func TestAnEditBackToTheHeldSettingsIsTriedAtOnce(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour })
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	var refuse atomic.Bool
	r.pr.mu.Lock()
	r.pr.onProbe = func(socks string) {
		rec := r.runningRec(hexID(1))
		r.pr.setFail(r.pr.failProbe, socks, refuse.Load() && rec != nil && socks != socksAddr("a", rec.Port))
	}
	r.pr.mu.Unlock()

	refuse.Store(true)
	r.config(xc(1, 7, 1, vless(badHost)))
	r.reaches(1, kLastGood)
	refuse.Store(false)
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.reaches(1, kApplied)
	refuse.Store(true)
	r.config(xc(1, 7, 1, vless(badHost)))
	r.reaches(1, kLastGood)
}

// Mutation: a wireguard edit that keeps the key stays on the timer it got while the running exit
// was down, so once that one answers again the next try takes its server session.
func TestHeldWireguardEditLeavesTheTimerWhenTheRunningExitIsBack(t *testing.T) {
	// Long enough for the exit to be seen answering again before the timer of the hold ends.
	r := newRig(t, func(tm *Timing) { tm.RetryEvery = 3 * time.Second })
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, wgFrag("198.51.100.7:51820")))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })

	r.pr.setFail(r.pr.failProbe, slotBAddr, true)
	r.config(xc(1, 7, 1, wgFrag(badHost+":51820")))
	r.reaches(1, kLastGood)
	r.pr.setFail(r.pr.failProbe, slotAAddr, true)
	r.within("tried while it is down, and held on the timer", func() bool { _, e := r.stateOf(1); return e == notAnsweringText })
	before := u.startsB.Load()
	r.pr.setFail(r.pr.failProbe, slotAAddr, false)
	time.Sleep(5 * time.Second) // past the timer
	if n := u.startsB.Load(); n != before {
		t.Errorf("%d tries while the running exit answers", n-before)
	}
	if _, e := r.stateOf(1); e != oneKeyText {
		t.Errorf("the reason shown is %q", e)
	}
}

// Mutation: a hold that waits for the running generation to die stays one when nothing runs for
// the config: no probe will ever ask, and the location is dark until the admin edits.
func TestAHoldWithNothingRunningDoesNotWaitForADeath(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.m, context.Background()
	m.loadState()
	if err := r.units.Start(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	m.guardOn, m.slotUp, m.version, m.st.Version = true, true, "v26.11.9", "v26.11.9"
	m.guardNow.Store(true)
	m.stuck.countOK.Store(true)
	m.cur = &snapshot{}
	m.rewatch(ctx)
	frag := []byte(vless("198.51.100.9"))
	sum := sha256.Sum256(frag)
	c := &cfgRec{ID: cid(1), hex: hexID(1), Location: 7, Fragment: frag, hash: hex.EncodeToString(sum[:])}
	m.wanted[c.hex], m.order = c, []string{c.hex}
	held := &holdRec{hash: c.hash, tries: 1, onDeath: true, until: time.Now().Add(time.Hour)}
	m.holds[c.hex] = held

	m.st.Running = []runRec{{ID: c.hex, Frag: []byte(vless("198.51.100.7"))}}
	m.rearmHolds(nil)
	if !m.waitsForAdmin(c) {
		t.Fatal("with a running generation the hold waits for its death")
	}
	m.st.Running = nil
	m.reconcile(ctx)
	if m.running(c.hex) == nil {
		t.Errorf("the change was not tried: %+v", m.status[c.hex])
	}
}

// Mutation: every hold that is due when a rebuild ends is put off, also one the rebuild never
// tried.
func TestARebuildPutsOffOnlyTheHoldsItTried(t *testing.T) {
	m := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Minute }).m
	m.loadState()
	c := &cfgRec{hex: hexID(1), hash: "h1"}
	m.wanted[c.hex] = c
	due := time.Now().Add(-time.Second)
	m.holds[c.hex] = &holdRec{hash: "h1", tries: 1, until: due}

	m.rbDone(&rebuildReq{reason: rbAdd}, false)
	if !m.holds[c.hex].until.Equal(due) || m.retryAt.IsZero() || m.retryAt.After(time.Now()) {
		t.Errorf("a hold the rebuild did not try: until %v, look again at %v", m.holds[c.hex].until.Sub(due), m.retryAt)
	}
	m.retryAt = time.Time{}
	m.rbDone(&rebuildReq{reason: rbAdd, due: map[string]bool{c.hex: true}}, false)
	if d := time.Until(m.holds[c.hex].until); d < 30*time.Second {
		t.Errorf("a hold the rebuild tried is due again in %v", d)
	}
}

// Mutation: an edit that had joined a blocked upgrade is not looked at again: it stays pending
// with no reason until some other event wakes the loop.
func TestEditThatJoinedABlockedUpgradeIsStillApplied(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Drain = 2 * time.Second; tm.RetryEvery = time.Hour })
	r.writeAllow("v26.11.9", "v26.11.10")
	r.start()
	two := xc(2, 8, 1, vless("198.51.100.8"))
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath), two)
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 2 })
	first := r.hashOf(1)
	// Leaves slot a draining, which the upgrade has to wait for.
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.9"), bogusPath), two)
	r.within("the first edit is in", func() bool { h := r.hashOf(1); return h != "" && h != first })
	second := r.hashOf(1)
	// The second exit does not answer under the new release only.
	r.pr.mu.Lock()
	r.pr.onProbe = func(socks string) {
		slot := "a"
		if strings.HasPrefix(socks, slotBAddr) {
			slot = "b"
		}
		v, _ := os.ReadFile(r.layout.SlotVersion(slot))
		r.pr.setFail(r.pr.failProbe, socks, strings.HasSuffix(socks, ":20002") && strings.Contains(string(v), "v26.11.10"))
	}
	r.pr.mu.Unlock()
	if err := writeFile(r.layout.Candidate(), []byte("v26.11.10 run-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.within("the upgrade is queued", func() bool { return r.persisted().CandidateRun == "run-1" })
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.10"), bogusPath), two)

	r.within("the upgrade is blocked", func() bool { return r.alerts.Count("xray_upgrade_blocked") > 0 })
	r.within("the edit is in", func() bool { h := r.hashOf(1); return h != "" && h != second })
	r.reaches(1, kApplied)
	if v := r.persisted().Version; v != "v26.11.9" {
		t.Errorf("the release is %s", v)
	}
}

// Mutations: a unit that cannot be read at the start is taken for one that is not active: the
// replaced generations are forgotten while their process runs on, and their ports are given out.
func TestUnreadableUnitAtStartKeepsTheReplacedGenerationsOnRecord(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Drain = time.Hour; tm.RemoveBy = time.Hour })
	u := r.hooked()
	var silent atomic.Bool
	r.silentRemovals(&silent)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	first := r.hashOf(1)
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.within("replaced", func() bool { h := r.hashOf(1); return h != "" && h != first })
	r.stop()
	retired := r.persisted().Retired
	if len(retired) != 1 {
		t.Fatalf("setup: %d retired generations", len(retired))
	}
	port := retired[0].Rec.Port

	silent.Store(true)
	u.statusFails.Store(1) // the read that recover makes
	r.m = r.newManager()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.9")), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(2, kApplied)
	if l := r.leavingOf(1); len(l) != 1 || l[0].Port != port {
		t.Fatalf("the replaced generation is not on record: %+v", l)
	}
	if rec := r.runningRec(hexID(2)); rec == nil || rec.Port == port {
		t.Fatalf("the port of a generation that may be live was given out: %+v", rec)
	}
	silent.Store(false)
	r.within("taken out once the API answers", func() bool { return len(r.leavingOf(1)) == 0 })
}

// Mutation: a trial whose slot cannot be read at the start is judged to have ended its process,
// and its hash is marked as crashed.
func TestUnreadableUnitAtStartMarksNoTrialAsCrashed(t *testing.T) {
	r := newRig(t, nil)
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	r.stop()
	r.m.st.Trial = &trialRec{Boot: "boot-1", PID: r.units.get("a").pid,
		Rec: runRec{ID: hexID(2), Gen: 1, Port: FirstPort + 1, Outs: 1, Hash: "h2", Frag: []byte(vless("198.51.100.8"))}}
	if err := r.m.saveState(); err != nil {
		t.Fatal(err)
	}
	u.statusFails.Store(1)
	r.m = r.newManager()
	r.start()
	r.within("the cut trial is taken out", func() bool { return r.called(sock.OpRmIn, "a", hexID(2)) })
	if p := r.persisted(); len(p.Crashed) != 0 {
		t.Errorf("marked with no end seen: %v", p.Crashed)
	}
}

// Mutation: a hold that came back with its status hides the crash mark of the trial that ended
// the process: the admin reads that the exit did not answer.
func TestATrialThatEndedTheProcessEndsTheHoldOfItsChange(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour })
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	r.pr.setFail(r.pr.failProbe, slotAAddr+":20002", true)
	r.config(xc(1, 7, 1, vless(badHost)))
	r.reaches(1, kLastGood)
	r.stop()
	sum := sha256.Sum256([]byte(vless(badHost)))
	r.m.st.Trial = &trialRec{Boot: "boot-1", PID: r.units.get("a").pid + 1000,
		Rec: runRec{ID: hexID(1), Gen: 2, Port: FirstPort + 1, Outs: 1, Hash: hex.EncodeToString(sum[:]), Frag: []byte(vless(badHost))}}
	if err := r.m.saveState(); err != nil {
		t.Fatal(err)
	}
	r.m = r.newManager()
	r.start()
	r.config(xc(1, 7, 1, vless(badHost)))
	r.within("the crash is told", func() bool { k, e := r.stateOf(1); return k == kLastGood && e == "crashed" })
}

// Mutation: a read of the new slot that fails after the probes counts as the end of its process,
// and the edit is marked as the cause.
func TestUnreadableNewSlotAfterTheProbesMarksNothing(t *testing.T) {
	r := newRig(t, nil)
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	old := r.hashOf(1)
	var once atomic.Bool
	r.pr.mu.Lock()
	r.pr.onProbe = func(socks string) {
		if strings.HasPrefix(socks, slotBAddr) && once.CompareAndSwap(false, true) {
			u.statusFails.Store(1)
		}
	}
	r.pr.mu.Unlock()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.9"), bogusPath))
	r.within("the edit is in", func() bool { h := r.hashOf(1); return h != "" && h != old })
	r.reaches(1, kApplied)
	if p := r.persisted(); len(p.Crashed) != 0 || !once.Load() {
		t.Errorf("marks %v, read failed %v", p.Crashed, once.Load())
	}
}

// Mutation: exits disabled together are removed one after another, each with its calls, so that
// with a silent API the later ones stay in the list dns reads for 5 s a call of the earlier ones.
func TestExitsDisabledTogetherAllLeaveTheListBeforeTheFirstCall(t *testing.T) {
	r := newRig(t, noForcedRestart)
	r.start()
	four := xc(4, 10, 1, vless("198.51.100.4"))
	r.config(xc(1, 7, 1, vless("198.51.100.1")), xc(2, 8, 1, vless("198.51.100.2")), xc(3, 9, 1, vless("198.51.100.3")), four)
	for n := byte(1); n <= 4; n++ {
		r.reaches(n, kApplied)
	}
	var silent atomic.Bool
	silent.Store(true)
	var listed atomic.Int64 // configs in the list at the first removal call
	listed.Store(-1)
	r.ctl.mu.Lock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if !removalOp(c.Op) {
			return nil
		}
		if l := r.locs(); l != nil {
			listed.CompareAndSwap(-1, int64(len(l.Configs)))
		}
		if silent.Load() {
			return &CtlError{Exit: 1, Text: dialFailed}
		}
		return nil
	}
	r.ctl.mu.Unlock()
	r.config(four)
	r.within("a removal call", func() bool { return listed.Load() >= 0 })
	if n := listed.Load(); n != 1 {
		t.Errorf("%d configs in the list at the first call, want the one that stays", n)
	}
	silent.Store(false)
	r.within("all are taken out", func() bool {
		return !slices.ContainsFunc([]byte{1, 2, 3}, func(n byte) bool { return len(r.leavingOf(n)) > 0 })
	})
}

// Mutation: the calls for one generation go on after one that got no answer, each held for the
// client's whole time.
func TestASilentCallEndsTheCallsForAGeneration(t *testing.T) {
	r := newRig(t, nil)
	var silent atomic.Bool
	silent.Store(true)
	r.silentRemovals(&silent)
	notReached, mute := r.m.removeHandlers(context.Background(), "a", "v26.11.9", runRec{ID: hexID(1), Gen: 1, Outs: 2})
	if !notReached || !mute || len(r.ctl.opNames()) != 1 {
		t.Errorf("not reached %v, silent %v, calls %v", notReached, mute, r.ctl.opNames())
	}
}
