package xray

import (
	"context"
	"errors"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// Removed exits that must really leave, and held changes that must get in, where the node around
// them fails: an API that does not answer, a stop or a start that is refused, a disk that takes no
// write. Each test names the mutation it catches.

// The words of the pinned `xray api` for a call the slot's API did not take; it exits 1 for them.
const (
	dialFailed   = "failed to dial unix:///run/ctrlz-xray-a/api.sock"
	lateAnswer   = "failed to remove inbound: rpc error: code = DeadlineExceeded desc = context deadline exceeded"
	brokenAnswer = "failed to remove outbound: rpc error: code = Unavailable desc = transport is closing"
)

func (r *rig) rmiCalls(slot, text string) int {
	n := 0
	for _, c := range r.ctl.ops(sock.OpRmIn) {
		if c.Slot == slot && slices.ContainsFunc(c.Tags, func(tag string) bool { return strings.Contains(tag, text) }) {
			n++
		}
	}
	return n
}

// Mutation: any exit status above 0 is taken for "the tag is gone already".
func TestOnlyATagThatIsNotThereIsADoneRemovalBesideSuccess(t *testing.T) {
	noClue := "failed to remove inbound: rpc error: code = Unknown desc = not enough information for making a decision"
	for _, c := range []struct {
		op   string
		err  error
		done bool
	}{
		{sock.OpRmIn, nil, true},
		{sock.OpRmIn, &CtlError{Exit: 1, Text: noClue}, true},
		{sock.OpRmOut, &CtlError{Exit: 1, Text: noClue}, false},
		{sock.OpRmIn, &CtlError{Exit: 1, Text: dialFailed}, false},
		{sock.OpRmIn, &CtlError{Exit: 1, Text: lateAnswer}, false},
		{sock.OpRmOut, &CtlError{Exit: 1, Text: brokenAnswer}, false},
		{sock.OpRmRules, &CtlError{Exit: 1, Text: "something this agent does not know"}, false},
		{sock.OpRmIn, &CtlError{Exit: -2, Text: noClue}, false},
		{sock.OpRmIn, errors.New("xray: ctl.sock does not answer"), false},
	} {
		if got := removalDone(c.op, c.err); got != c.done {
			t.Errorf("%s after %v (%q): done %v", c.op, c.err, ctlText(c.err), got)
		}
	}
}

// Mutation: a removal call that exit 1 ended is recorded as done: the record goes, no rebuild is
// asked for, and the exit stays in the process with its key and its open port.
func TestRemovalCallTheAPIDidNotAnswerIsNotDone(t *testing.T) {
	for op, text := range map[string]string{sock.OpRmRules: dialFailed, sock.OpRmIn: lateAnswer, sock.OpRmOut: brokenAnswer} {
		t.Run(op, func(t *testing.T) {
			r := newRig(t, noForcedRestart)
			u := r.hooked()
			var down atomic.Bool
			r.ctl.onCall = func(c sock.CtlRun) error {
				if down.Load() && c.Op == op {
					return &CtlError{Exit: 1, Text: text}
				}
				return nil
			}
			r.start()
			r.config(xc(1, 7, 1, vless("198.51.100.7")), xc(2, 8, 1, vless("198.51.100.8")))
			r.reaches(1, kApplied)
			r.reaches(2, kApplied)

			down.Store(true)
			u.startFail.Store(true) // the rebuild that the failure asks for does not come through
			r.config(xc(2, 8, 1, vless("198.51.100.8")))
			r.within("a rebuild is asked for", func() bool { return u.startsB.Load() >= 1 })
			if l := r.leavingOf(1); len(l) != 1 || l[0].Cut || l[0].Port != FirstPort {
				t.Fatalf("the exit that may still be open is not on record with its port: %+v", l)
			}
			down.Store(false)
			r.within("made again and done", func() bool { return len(r.leavingOf(1)) == 0 })
		})
	}
}

// Mutations: an add the slot's API did not answer is read as the binary refusing the fragment, so
// the config waits for an edit that the admin has no reason to make; it is not added again.
func TestAddTheAPIDidNotAnswerIsTriedAgain(t *testing.T) {
	r := newRig(t, nil)
	var once atomic.Bool
	once.Store(true)
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpAddOut && once.CompareAndSwap(true, false) {
			return &CtlError{Exit: 1, Text: dialFailed}
		}
		return nil
	}
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	if n := len(r.ctl.ops(sock.OpAddOut)); n != 2 || r.activeSlot() != "a" {
		t.Errorf("one unanswered add: %d ado calls, slot %s", n, r.activeSlot())
	}
}

// Mutation: a call that reaches the API and is never answered is not counted, so a fragment that
// hangs the add stays pending for good with no reason.
func TestAddTheAPINeverAnswersEndsInARefusal(t *testing.T) {
	r := newRig(t, nil)
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpAddRules {
			return &CtlError{Exit: 1, Text: lateAnswer}
		}
		return nil
	}
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kRefused)
	if _, e := r.stateOf(1); !strings.Contains(e, "three times") {
		t.Errorf("the reason shown is %q", e)
	}
}

// Mutation: a discarded stateful generation is taken for a stateless one: `rmo` drops the only
// handle on its device, its record goes, and nothing ever replaces the process.
func TestStatefulAddThatIsNotKeptStaysOnRecord(t *testing.T) {
	for name, failure := range map[string]func(r *rig, u *hookUnits){
		"the inbound is not added": func(r *rig, _ *hookUnits) {
			var once atomic.Bool
			r.ctl.onCall = func(c sock.CtlRun) error {
				if c.Op == sock.OpAddIn && once.CompareAndSwap(false, true) {
					return errors.New("xray: ctl.sock does not answer")
				}
				return nil
			}
		},
		"the unit cannot be read after the trial": func(r *rig, u *hookUnits) {
			var once atomic.Bool
			r.pr.onProbe = func(socks string) {
				if socks == slotAAddr+":20001" && once.CompareAndSwap(false, true) {
					u.statusFail.Store(true)
				}
			}
			r.ctl.onCall = func(c sock.CtlRun) error {
				if c.Op == sock.OpRmRules {
					u.statusFail.Store(false)
				}
				return nil
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, noForcedRestart)
			u := r.hooked()
			failure(r, u)
			u.startFail.Store(true) // the next try cannot switch yet
			r.start()
			r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath), xc(2, 8, 1, vless("198.51.100.8")))
			r.within("tried again through the idle slot", func() bool { return u.startsB.Load() >= 1 })
			if l := r.leavingOf(1); len(l) != 1 || !l[0].Stateful || !l[0].Unused || !l[0].Cut {
				t.Fatalf("the device that stays in the process is not on record: %+v", l)
			}
			if r.called(sock.OpRmOut, "a", hexID(1)) {
				t.Error("rmo was run for a stateful exit: its device is left with no handle")
			}

			r.config(xc(2, 8, 1, vless("198.51.100.8"))) // the admin disables it
			u.startFail.Store(false)
			r.within("the process with the device is replaced", func() bool {
				return r.activeSlot() == "b" && len(r.leavingOf(1)) == 0 && !r.units.get("a").active
			})
		})
	}
}

// Mutation: the stop of the slot that was left is taken to have worked: it runs on with the removed
// exit and its key, and nothing stops it again or says so.
func TestSlotThatCouldNotBeStoppedAtASwitchIsStoppedLater(t *testing.T) {
	r := newRig(t, noForcedRestart)
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, wgFrag("198.51.100.7:51820")), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)

	u.stopFail.Store(true)
	r.config(xc(2, 8, 1, vless("198.51.100.8")))
	r.within("switched", func() bool { return r.activeSlot() == "b" })
	r.within("the slot that stays up is told", func() bool { return r.alerts.Count("xray_slot_stop_failed") >= 1 })
	if !r.units.get("a").active {
		t.Fatal("the fake stopped the slot although the stop failed")
	}
	u.stopFail.Store(false)
	r.within("stopped", func() bool { return !r.units.get("a").active })
	r.within("nothing is left to leave", func() bool { return len(r.persisted().Leaving) == 0 })
	if n := r.alerts.Count("xray_slot_stop_failed"); n != 1 {
		t.Errorf("%d alerts for one stretch", n)
	}
}

// Mutation: the stateful copy in a draining slot gets no record, so a stop of that slot that
// fails leaves no trace of the removed exit.
func TestRemovedStatefulCopyInADrainingSlotIsOnRecordUntilTheSlotStops(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Drain = time.Hour; tm.RemoveBy = time.Hour })
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.9"), bogusPath))
	r.within("switched, slot a drains", func() bool { return r.activeSlot() == "b" && r.persisted().Drain != nil })

	u.stopFail.Store(true)
	r.config()
	r.within("the drain is given up", func() bool { return r.persisted().Drain == nil })
	r.within("the copy in slot a is on record", func() bool {
		return slices.ContainsFunc(r.leavingOf(1), func(l leavingRec) bool { return l.Slot == "a" && l.Stateful })
	})
	u.stopFail.Store(false)
	r.within("slot a is stopped and its record ends", func() bool {
		return !slices.ContainsFunc(r.leavingOf(1), func(l leavingRec) bool { return l.Slot == "a" })
	})
}

// Mutation: an older generation leaves its list before it is noted as leaving, and the state is
// saved in between: a stop of the agent there forgets a credential that is still in the process.
func TestOldGenerationOfARemovedConfigIsNamedInTheStateBeforeAnyCall(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Drain = time.Hour })
	var removing, seen, missing atomic.Bool
	r.ctl.onCall = func(c sock.CtlRun) error {
		if removing.Load() && c.Op == sock.OpRmRules && seen.CompareAndSwap(false, true) {
			p := r.persisted()
			named := slices.ContainsFunc(p.Leaving, func(l leavingRec) bool { return l.Gen == 1 }) ||
				slices.ContainsFunc(p.Retired, func(rt retiredRec) bool { return rt.Rec.Gen == 1 })
			missing.Store(!named)
		}
		return nil
	}
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	old := r.hashOf(1)
	r.config(xc(1, 7, 1, vless("198.51.100.9")))
	r.within("the old generation is retired", func() bool { return r.hashOf(1) != old && len(r.persisted().Retired) == 1 })
	removing.Store(true)
	r.config()
	r.within("removed", func() bool { return seen.Load() && len(r.persisted().Leaving) == 0 })
	if missing.Load() {
		t.Error("the saved state named generation 1 nowhere while its handlers were in the process")
	}
}

// Mutations: a failed write of the slot file is ignored; the record of a removal ends with the API
// call although the file still names the exit, or with a process that started from that file; the
// file is never written again; once it is written, nothing asks the process that runs on.
func TestRemovalIsKeptWhileTheSlotFileCannotBeWritten(t *testing.T) {
	for name, ends := range map[string]bool{"the process ends meanwhile": true, "the process runs on": false} {
		t.Run(name, func(t *testing.T) { removalWithABlockedFile(t, ends) })
	}
}

func removalWithABlockedFile(t *testing.T, ends bool) {
	r := newRig(t, noForcedRestart)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)

	// A directory where the file goes: the write fails, as on a full disk.
	path := r.m.opt.Layout.SlotJSON("a")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	r.config(xc(2, 8, 1, vless("198.51.100.8")))
	r.within("told", func() bool { return r.alerts.Count("xray_slot_file_failed") >= 1 })
	r.within("the calls were made", func() bool { l := r.leavingOf(1); return len(l) == 1 && l[0].Cut })
	asked := r.rmiCalls("a", hexID(1))

	if ends {
		r.units.crash("a", "signal", 9) // systemd starts it from the older file
		r.within("asked again of the new process", func() bool { return r.rmiCalls("a", hexID(1)) > asked })
		if l := r.leavingOf(1); len(l) != 1 {
			t.Fatalf("the record ended while the file still names the exit: %+v", l)
		}
		asked = r.rmiCalls("a", hexID(1))
	}
	stops := r.units.get("a").stops

	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if ends {
		// The restart that is owed takes it out: the new process never had it.
		r.within("written, started again, and done", func() bool {
			return r.units.get("a").stops == stops+1 && !r.persisted().RestartOwed && len(r.leavingOf(1)) == 0
		})
	} else {
		r.within("written, asked once more, and done", func() bool {
			return r.rmiCalls("a", hexID(1)) > asked && len(r.leavingOf(1)) == 0
		})
		if r.units.get("a").stops != stops {
			t.Error("started again for a write alone")
		}
	}
	if f := r.slotJSON("a"); strings.Contains(f, hexID(1)) || !strings.Contains(f, hexID(2)) {
		t.Error("the file does not hold exactly what is left")
	}
}

// Mutation: a start that fails after the agent's own stop is ignored: Restart=always does not start
// a unit that was stopped, and nothing else asks again.
func TestRestartWhoseStartFailsIsStartedAgain(t *testing.T) {
	r := newRig(t, nil)
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)

	u.startAFail.Store(1)
	r.pr.setFail(r.pr.failGreet, slotAAddr+":20000", true)
	r.within("the hung slot is stopped and its start fails", func() bool { return u.startAFail.Load() == 0 })
	r.pr.setFail(r.pr.failGreet, slotAAddr+":20000", false)
	r.within("started with no new NodeConfig", func() bool { return r.units.get("a").active })
}

// Mutation: a held change is let in once the running generation is seen down (guarded or protect
// rest on knownDown alone). A cut of the node's own path, or of the probe URL, fails every exit,
// so it would put every held change in for good, over exits that come back with the path.
func TestHeldChangeNeedsItsOwnAnswerAlsoWhileTheRunningExitIsDown(t *testing.T) {
	for name, frag := range map[string]func(host string) (string, []string){
		"live":             func(h string) (string, []string) { return vless(h), nil },
		"in the idle slot": func(h string) (string, []string) { return statefulFrag(h), []string{bogusPath} },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, func(tm *Timing) { tm.RetryEvery = 300 * time.Millisecond; tm.Drain = 100 * time.Millisecond })
			u := r.hooked()
			r.start()
			f1, acc := frag("198.51.100.7")
			r.config(xc(1, 7, 1, f1, acc...))
			r.reaches(1, kApplied)
			r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
			old := r.hashOf(1)

			// cut: nothing answers. ready: the new settings work. oldOff: the old ones do not.
			var cut, ready, oldOff atomic.Bool
			r.pr.mu.Lock()
			r.pr.onProbe = func(socks string) {
				running := socks == slotAAddr+":20001"
				r.pr.setFail(r.pr.failProbe, socks, cut.Load() || running && oldOff.Load() || !running && !ready.Load())
			}
			r.pr.mu.Unlock()
			f2, acc := frag(badHost)
			r.config(xc(1, 7, 1, f2, acc...))
			r.reaches(1, kLastGood)

			tries := func() int64 { return int64(len(r.ctl.ops(sock.OpAddIn))) + u.startsB.Load() }
			cut.Store(true)
			r.within("the running exit is seen down", func() bool { return r.healthyConfigs() == 0 })
			before := tries()
			r.within("tried again while it is down", func() bool { return tries() >= before+3 })
			if r.hashOf(1) != old {
				t.Fatal("the held change went in with no answer while nothing answered")
			}
			cut.Store(false)
			r.within("the old exit is back", func() bool { return r.healthyConfigs() == 1 })
			if k, _ := r.stateOf(1); k != kLastGood || r.hashOf(1) != old {
				t.Fatalf("after the cut the location does not have its working settings: %v", k)
			}

			oldOff.Store(true)
			ready.Store(true) // the provider switches from the old credential to the new one
			r.within("the saved settings go in", func() bool { h := r.hashOf(1); return h != "" && h != old })
			r.reaches(1, kApplied)
		})
	}
}

// Mutation: guarded rests on knownDown alone. A release upgrade renders every held change, so
// one that runs while the old exit is down puts the change in with no answer.
func TestUpgradeDoesNotPutAHeldChangeInWhileTheRunningExitIsDown(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour })
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	old := r.hashOf(1)
	var cut atomic.Bool
	r.pr.mu.Lock()
	r.pr.onProbe = func(socks string) {
		slot := "a"
		if strings.HasPrefix(socks, slotBAddr) {
			slot = "b"
		}
		r.pr.setFail(r.pr.failProbe, socks, cut.Load() || strings.Contains(r.slotJSON(slot), badHost))
	}
	r.pr.mu.Unlock()
	r.config(xc(1, 7, 1, statefulFrag(badHost), bogusPath))
	r.reaches(1, kLastGood)

	cut.Store(true)
	r.within("the running exit is seen down", func() bool { return r.healthyConfigs() == 0 })
	r.writeAllow("v26.11.9", "v26.11.10")
	if err := writeFile(r.layout.Candidate(), []byte("v26.11.10 run-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.within("the upgrade switches", func() bool { return r.persisted().Version == "v26.11.10" })
	if r.hashOf(1) != old {
		t.Error("the upgrade put the held change in with no answer")
	}
}

// Mutations: a try made while the running exit is down doubles the wait, so a credential that the
// provider switches on later is picked up after an hour; the doubling is lost altogether.
func TestHoldWaitStaysShortWhileTheRunningExitIsDown(t *testing.T) {
	m := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Minute }).m
	m.st.Running = []runRec{{ID: hexID(1), Frag: []byte(vless("198.51.100.7"))}}
	c := &cfgRec{hex: hexID(1), hash: "h1", Fragment: []byte(vless("198.51.100.9"))}
	m.hl[c.hex] = &health{misses: healthFlip}
	for range 6 {
		m.hold(c, kLastGood, notAnsweringText)
	}
	if h := m.held(c); h == nil || h.tries != 1 || time.Until(h.until) > time.Minute {
		t.Fatalf("while the running exit is down: %+v", h)
	}
	if !m.mustAnswer(c) {
		t.Error("a held change may go in with no answer")
	}
	m.hl[c.hex] = &health{healthy: true}
	m.hold(c, kLastGood, notAnsweringText)
	if h := m.held(c); h.tries != 2 || time.Until(h.until) < 110*time.Second {
		t.Errorf("while it answers: %+v", h)
	}
}

// Mutations: the location and the priority follow only a config whose wanted fragment runs, so a
// move made while an edit is held is dropped with nothing to say so; the good file is left behind.
func TestMoveOfAConfigWithAHeldEditIsApplied(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour; tm.QuietHour = 200 * time.Millisecond })
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	r.within("a good file", func() bool { _, ok := r.good(hexID(1)); return ok })
	old := r.hashOf(1)
	r.pr.setFail(r.pr.failProbe, slotAAddr+":20002", true)
	r.config(xc(1, 7, 1, vless(badHost)))
	r.reaches(1, kLastGood)

	r.config(xc(1, 9, 3, vless(badHost)))
	r.within("the list names the new location", func() bool {
		l := r.locs()
		return l != nil && len(l.Configs) == 1 && l.Configs[0].Location == 9 && l.Configs[0].Priority == 3
	})
	r.within("the heartbeat reports the new location alone, healthy", func() bool {
		l := r.hb().Locations
		return len(l) == 1 && l[0].Location == 9 && l[0].Healthy
	})
	if g, _ := r.good(hexID(1)); g.Location != 9 || g.Priority != 3 || g.Hash != old {
		t.Errorf("the good file: location %d, priority %d", g.Location, g.Priority)
	}
	if k, e := r.stateOf(1); k != kLastGood || e != notAnsweringText || r.hashOf(1) != old {
		t.Errorf("the hold did not stay: %v %q", k, e)
	}
}

// Mutation: the generation counter is raised only when a call did not get through: while the slot
// file cannot be written the record of a try that was not kept stays, the next try takes the same
// tags, and the calls that follow a written file take the working exit out of Xray.
func TestTagsOnRecordAreNotGivenToTheNextTry(t *testing.T) {
	r := newRig(t, noForcedRestart)
	var failNext atomic.Bool
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpAddOut && failNext.CompareAndSwap(true, false) {
			return &CtlError{Exit: 1, Text: dialFailed}
		}
		return nil
	}
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")), xc(2, 8, 1, vless("198.51.100.8")))
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)

	// A directory where the file goes: the write fails, as on a full disk.
	path := r.m.opt.Layout.SlotJSON("a")
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(path, 0o700); err != nil {
		t.Fatal(err)
	}
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.within("told", func() bool { return r.alerts.Count("xray_slot_file_failed") >= 1 })

	failNext.Store(true)
	r.config(xc(1, 7, 1, vless("198.51.100.7")), xc(3, 9, 1, vless("198.51.100.9")))
	r.reaches(3, kApplied)
	if rec := r.runningRec(hexID(3)); rec == nil || rec.Gen != 2 {
		t.Fatalf("the second try has the tags of the first: %+v", rec)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	r.within("written, and nothing is left to leave", func() bool {
		return strings.Contains(r.slotJSON("a"), hexID(3)) && len(r.persisted().Leaving) == 0
	})
	if r.called(sock.OpRmIn, "a", hexID(3)+".2") {
		t.Error("a removal call was made for the exit that serves")
	}
}

// Mutation: a record with the tags of the running generation is called for like any other.
func TestNoRemovalCallIsMadeForTheRunningGeneration(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.m, context.Background()
	if err := r.units.Start(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	m.st.Slot = "a"
	m.st.Running = []runRec{{ID: hexID(1), Gen: 1, Port: FirstPort, Outs: 1}}
	rec := leavingRec{ID: hexID(1), Gen: 1, Port: FirstPort + 1, Outs: 1, Slot: "a", Boot: "boot-1"}
	m.st.Leaving = []leavingRec{rec}
	if done, _ := m.takeOut(ctx, "a", "v26.11.9", rec.ID, rec.Gen); !done || len(m.st.Leaving) != 0 {
		t.Errorf("takeOut kept the record: %+v", m.st.Leaving)
	}
	m.st.Leaving = []leavingRec{rec}
	m.sweepLeaving(ctx)
	if len(m.st.Leaving) != 0 {
		t.Errorf("the look of a tick kept the record: %+v", m.st.Leaving)
	}
	if calls := r.ctl.opNames(); len(calls) != 0 {
		t.Errorf("calls for the running generation: %v", calls)
	}
}

// Mutations: the record of an add that was not kept asks for a rebuild again and again, so a
// switch that is refused starts the idle slot for ever; the config's removal then does not switch.
func TestRefusedStatefulAddAsksForOneRebuild(t *testing.T) {
	r := newRig(t, noForcedRestart)
	u := r.hooked()
	r.start()
	other := xc(2, 8, 1, vless("198.51.100.8"))
	r.config(other)
	r.reaches(2, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })

	r.pr.setFail(r.pr.failProbe, slotBAddr, true) // the other exit does not answer a second process
	refused := strings.Replace(bogusFrag(), "5783a3e7-e373-51cd-8642-c83782b807c5", "APIFAIL", 1)
	r.config(xc(1, 7, 1, refused, bogusPath), other)
	r.reaches(1, kRefused)
	r.within("the rebuild of the API error", func() bool { return u.startsB.Load() >= 1 })
	time.Sleep(2 * time.Second) // three periods of the calls for what has not left, and a pass
	if n := u.startsB.Load(); n != 1 {
		t.Fatalf("the idle slot was started %d times for one add that failed", n)
	}
	if l := r.leavingOf(1); len(l) != 1 || !l[0].Unused {
		t.Fatalf("the device that stays in the process is not on record: %+v", l)
	}

	r.config(other) // the admin disables it: now it is a removal, and that one switches
	r.within("the process with the device is replaced", func() bool {
		return r.activeSlot() == "b" && len(r.leavingOf(1)) == 0
	})
}

// Mutation: the record keeps the time of the add, so a config disabled later than RemoveBy has the
// slot started again at once, before a rebuild was tried.
func TestDiscardedAddBecomesARemovalFromThenOn(t *testing.T) {
	m := newRig(t, nil).m
	before := time.Now().Add(-time.Hour).UnixNano()
	m.st.Slot = "a"
	m.wanted = map[string]*cfgRec{hexID(2): {hex: hexID(2)}}
	m.st.Leaving = []leavingRec{
		{ID: hexID(1), Gen: 1, Slot: "a", Unused: true, Stateful: true, Since: before},
		{ID: hexID(2), Gen: 1, Slot: "a", Unused: true, Stateful: true, Since: before},
	}
	m.becomeRemovals()
	if l := m.st.Leaving[0]; l.Unused || l.Since <= before || !m.removal(l) {
		t.Errorf("the record of the config that is gone: %+v", l)
	}
	if l := m.st.Leaving[1]; !l.Unused || l.Since != before {
		t.Errorf("the record of the config that is still wanted: %+v", l)
	}
	if m.rb == nil || m.rb.reason != rbRemove {
		t.Errorf("no rebuild is asked for the removal: %+v", m.rb)
	}
}

// Mutations: unanswered adds never ask for a new process, so a dead API beside a live proxy takes
// no change for ever; the config shows no reason meanwhile; it is refused for what nothing judged.
func TestDeadAPIBesideALiveProxyIsReplaced(t *testing.T) {
	r := newRig(t, noForcedRestart)
	u := r.hooked()
	var down atomic.Bool
	r.ctl.onCall = func(c sock.CtlRun) error {
		if down.Load() && c.Slot == "a" {
			return &CtlError{Exit: 1, Text: dialFailed}
		}
		return nil
	}
	r.start()
	one := xc(1, 7, 1, vless("198.51.100.7"))
	r.config(one)
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })

	down.Store(true)
	u.startFail.Store(true) // the new process does not come at once
	r.config(one, xc(2, 8, 1, vless("198.51.100.8")))
	r.within("the pending config says why", func() bool {
		k, e := r.stateOf(2)
		return k == kPending && e == apiSilentText
	})
	if n := len(r.leavingOf(2)); n > stallsToVerdict {
		t.Errorf("%d records for one config", n)
	}
	u.startFail.Store(false)
	r.within("a new process takes it", func() bool { return r.activeSlot() == "b" && r.runningRec(hexID(2)) != nil })
	r.reaches(2, kApplied)
}

// Mutation: every record, or every expired generation, is called for although the API answers
// none, and the loop waits the calls' whole time for each.
func TestSilentAPIIsAskedOnceAPass(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.m, context.Background()
	r.ctl.onCall = func(sock.CtlRun) error { return &CtlError{Exit: 1, Text: dialFailed} }
	if err := r.units.Start(ctx, "a"); err != nil {
		t.Fatal(err)
	}
	m.st.Slot, m.st.Gens, m.cur = "a", map[string]int{}, &snapshot{}
	m.guardOn = true
	m.guardNow.Store(true)
	m.stuck.countOK.Store(true)
	for n := byte(1); n <= 3; n++ {
		m.st.Leaving = append(m.st.Leaving, leavingRec{ID: hexID(n), Gen: 1, Outs: 1, Slot: "a", Boot: "boot-1", Since: time.Now().UnixNano()})
	}
	m.settleLeaving(ctx)
	if n := len(r.ctl.ops(sock.OpRmRules)); n != 1 || len(m.st.Leaving) != 3 {
		t.Errorf("%d records asked for in one pass, %d kept", n, len(m.st.Leaving))
	}
	m.st.Leaving = nil
	for n := byte(1); n <= 3; n++ {
		m.st.Retired = append(m.st.Retired, retiredRec{Rec: runRec{ID: hexID(n), Gen: 1, Outs: 1}})
	}
	m.expireRetired(ctx, time.Now())
	if n := len(r.ctl.ops(sock.OpRmRules)); n != 2 || len(m.st.Leaving) != 3 {
		t.Errorf("%d calls in all once the generations expired, %d on record", n, len(m.st.Leaving))
	}
}

// Mutation: the changed exit is judged by the first round of probes because a new exit beside it
// makes up the count, so one slow first answer holds a valid edit.
func TestChangedExitIsProbedAgainBesideANewOneThatAnswers(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour })
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath))
	r.reaches(1, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })
	old := r.hashOf(1)

	var probes atomic.Int32
	r.pr.mu.Lock()
	r.pr.onProbe = func(socks string) {
		if socks == slotBAddr+":20001" {
			r.pr.setFail(r.pr.failProbe, socks, probes.Add(1) == 1)
		}
	}
	r.pr.mu.Unlock()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.9"), bogusPath), xc(2, 8, 1, vless("198.51.100.8")))
	r.within("the edit is in", func() bool { h := r.hashOf(1); return h != "" && h != old })
	r.reaches(1, kApplied)
}

// Mutation: a new config that is held because another exit is short stays pending, and the Panel
// shows no reason for a pending config.
func TestNewConfigHeldInTheNewSlotShowsItsReason(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Hour })
	r.start()
	one := xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath)
	two := xc(2, 8, 1, vless("198.51.100.8"))
	r.config(one, two)
	r.reaches(1, kApplied)
	r.reaches(2, kApplied)
	r.within("healthy", func() bool { return r.healthyConfigs() == 2 })

	r.pr.setFail(r.pr.failProbe, slotBAddr+":20002", true)
	r.pr.setFail(r.pr.failProbe, slotBAddr+":20003", true)
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.9"), bogusPath), two, xc(3, 9, 1, vless("198.51.100.10")))
	r.reaches(3, kRefused)
	if _, e := r.stateOf(3); e != blockedText {
		t.Errorf("the reason shown is %q", e)
	}
}

// Mutations: a change that another exit blocked is tried every few minutes although each try takes
// the running wireguard session; a config with nothing running is told that previous settings stay.
func TestHoldTextsAndWaits(t *testing.T) {
	m := newRig(t, func(tm *Timing) { tm.RetryEvery = time.Minute }).m
	m.st.Running = []runRec{{ID: hexID(1), Frag: []byte(wgFrag("198.51.100.7:51820"))}}
	wg := &cfgRec{hex: hexID(1), hash: "h1", Fragment: []byte(wgFrag("198.51.100.9:51820"))}
	plain := &cfgRec{hex: hexID(2), hash: "h2", Fragment: []byte(vless("198.51.100.8"))}

	m.hold(wg, kLastGood, blockedText)
	if h := m.held(wg); h == nil || h.onDeath || time.Until(h.until) < 11*time.Minute {
		t.Errorf("a blocked wireguard edit with one key: %+v", h)
	}
	m.hold(plain, m.holdKind(plain.hex), notAnsweringText)
	if h := m.held(plain); h == nil || time.Until(h.until) > 2*time.Minute {
		t.Errorf("a plain hold waits %+v", h)
	}
	if s := m.status[plain.hex]; s.kind != kRefused || s.err != newSilentText {
		t.Errorf("a config with nothing running shows %v %q", s.kind, s.err)
	}
}
