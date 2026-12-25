package xray

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// Tests of round 1 of the review of NX2. Each names the finding it closes.

// failFirst is a count that fails its first n calls and then works.
type failFirst struct {
	mu    sync.Mutex
	left  int
	calls int
}

func (f *failFirst) Count(context.Context) (SockCounts, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls++
	if f.left > 0 {
		f.left--
		return SockCounts{}, errors.New("netlink refused")
	}
	return SockCounts{}, nil
}

// cutTrial plays an agent that stopped in the 5 s trial of config 1 on the slot that is
// running now: state.json holds the trial with the slot's live process.
func cutTrial(t *testing.T, r *rig) {
	t.Helper()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.stop()
	rec := r.runningRec(hexID(1))
	if rec == nil {
		t.Fatal("no running record")
	}
	st, _ := r.units.Status(context.Background(), r.activeSlot())
	p := r.persisted()
	p.Trial = &trialRec{Rec: *rec, Boot: "boot-1", PID: st.PID}
	b, err := json.Marshal(&p)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.m.statePath("state.json"), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// NX2-r1-1: the manager that stops the slots itself for a missing count must not read
// the end of the process as the death of a trial, or a healthy config stays refused
// "crashed" for good. Case 1: a first count that fails stops nothing (NX2-r1-2) and
// marks nothing. Case 2: no count wired at all, the stop is Run's own.
func TestTrialCutByTheRestartIsNotCrashedWhenTheFirstCountFails(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	cutTrial(t, r)
	r.opts.Sockets = &failFirst{left: 1}
	r.m = r.newManager()
	r.start()
	r.eventually("recover ran", func() bool { return r.persisted().Trial == nil })
	r.eventually("the count works and the config is healthy", func() bool { return r.healthyConfigs() == 1 })
	if c := r.persisted().Crashed; len(c) != 0 {
		t.Fatalf("a trial that was cut short is marked crashed: %v", c)
	}
}

func TestTrialCutByTheRestartIsNotCrashedWhenRunStopsTheSlots(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	cutTrial(t, r)
	r.opts.Sockets = nil
	r.m = r.newManager()
	r.start()
	r.eventually("the slot is stopped", func() bool { return !r.units.get("a").active && !r.units.get("b").active })
	r.eventually("recover ran", func() bool { return r.persisted().Trial == nil })
	if c := r.persisted().Crashed; len(c) != 0 {
		t.Fatalf("a trial cut short by the manager's own stop is marked crashed: %v", c)
	}
}

// NX2-r1-2: one failed count at the start of the agent does not cut the connections of
// the slots that outlived the earlier agent. They are not adopted meanwhile, and the
// next count that works takes them over; after countFailLimit failures they stop.
func TestOneFailedFirstCountKeepsTheSlotsThatOutlivedTheAgent(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.eventually("healthy", func() bool { return r.healthyConfigs() == 1 })
	slot := r.activeSlot()
	r.stop()
	r.pub.mu.Lock()
	r.pub.last = nil
	r.pub.mu.Unlock()

	r.opts.Sockets = &failFirst{left: 2}
	r.m = r.newManager()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.eventually("healthy again", func() bool { return r.healthyConfigs() == 1 })
	if s := r.units.get(slot); s.stops != 0 || !s.active {
		t.Fatalf("the slot was stopped by a count that failed twice: %+v", s)
	}
}

func TestSlotsStopAfterTheFailureLimitAtStart(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.stop()
	r.opts.Sockets = &failFirst{left: 1000}
	r.m = r.newManager()
	r.start()
	r.eventually("the slot is stopped", func() bool { return !r.units.get("a").active && !r.units.get("b").active })
}

// NX2-r1-3: a refusal that waits for the admin survives an outage of the count, so the
// configs are not tested again when the count is back.
func TestCountOutageKeepsTheRefusalThatWaitsForTheAdmin(t *testing.T) {
	r := newRig(t, nil)
	var failing atomic.Bool
	r.ctl.mu.Lock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpTest && failing.Load() {
			return &CtlError{Exit: 23, Text: "failed to load config"}
		}
		return nil
	}
	r.ctl.mu.Unlock()
	failing.Store(true)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kRefused)
	_, why := r.stateOf(1)
	if why == noSocketsText {
		t.Fatal("the refusal is the outage's already")
	}
	// Once the test is no longer failing, a retest of config 1 would apply it: the
	// outage must not give it that chance.
	failing.Store(false)

	r.sockets.fail(errors.New("netlink refused"))
	r.eventually("the alert", func() bool { return r.alerts.Count("xray_sockets_unbounded") >= 1 })
	r.config(xc(1, 7, 1, vless("198.51.100.7")), xc(2, 8, 1, vless("198.51.100.8")))
	r.waitState(2, kRefused)
	if _, e := r.stateOf(1); e != why {
		t.Fatalf("the refusal of config 1 was replaced by %q", e)
	}
	r.sockets.fail(nil)
	r.waitState(2, kApplied)
	if k, e := r.stateOf(1); k != kRefused || e != why {
		t.Fatalf("config 1 is %v %q after the outage", k, e)
	}
}
