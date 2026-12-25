package xray

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Tests of round 3 of the review of NX. Each names the finding it closes.

// NX-r3-1, case 1: the count fails under running slots. The slots stop, and the configs
// that still have a running record say why, as the ones with none do.
func TestRunningConfigsAreRefusedWhenTheCountStopsTheSlots(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)

	r.sockets.fail(errors.New("netlink refused"))
	r.waitState(1, kRefused)
	if _, e := r.stateOf(1); e != noSocketsText {
		t.Fatalf("the error is %q", e)
	}
	if r.units.get("a").active || r.units.get("b").active {
		t.Fatal("a slot is up with no count")
	}

	r.sockets.fail(nil)
	r.waitState(1, kApplied) // the refusal ended with the count
	r.eventually("healthy again", func() bool { return r.healthyConfigs() == 1 })
}

// NX-r3-1, case 2: an agent that restarts with a failing count and a populated running
// set shows the refusal for those configs (the heartbeat used to omit them).
func TestRestartWithAFailingCountRefusesTheRunningConfigs(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.stop()

	r.sockets.fail(errors.New("netlink refused"))
	r.m = r.newManager()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kRefused)
	if _, e := r.stateOf(1); e != noSocketsText {
		t.Fatalf("the error is %q", e)
	}
}

// NX-r3-2: a queued rebuild waits for the count and spends no try on it, so no refusal
// and no five-minute retry is left behind when the count heals.
func TestRebuildWaitsForTheCountAndSpendsNoTry(t *testing.T) {
	r := newRig(t, nil)
	m := r.m
	m.loadState()
	m.guardOn = true
	m.guardNow.Store(true)
	m.cur = &snapshot{}
	m.queueRebuild(rbAdd, "")
	rb := m.rb
	for i := 0; i < 5; i++ {
		m.runRebuild(context.Background()) // the count has not worked: countOK is false
	}
	if m.rb != rb || rb.tries != 0 || !rb.retryAt.IsZero() {
		t.Fatalf("the rebuild spent tries on a missing count: kept=%v tries=%d retryAt=%v", m.rb == rb, rb.tries, rb.retryAt)
	}
}

// NX-r3-3, restart: a slot that outlived the agent and whose stop fails is not adopted
// as up. Nothing publishes it as healthy, the stop alert shows, and the next tick that
// can stop it does.
func TestFailedStopWithAMissingCountIsNeverPublishedAsUp(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.eventually("healthy", func() bool { return r.healthyConfigs() == 1 })
	r.stop()
	slot := r.activeSlot()
	r.pub.mu.Lock()
	r.pub.last = nil // what the first agent published says nothing about the second
	r.pub.mu.Unlock()

	r.sockets.fail(errors.New("netlink refused"))
	u := r.hooked()
	u.stopFail.Store(true)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.eventually("the stop alert", func() bool { return r.alertSeen("xray_slot_stop_failed") })
	deadline := time.Now().Add(400 * time.Millisecond) // many ticks and probes
	for time.Now().Before(deadline) {
		if l := r.locs(); l != nil && (l.Guard || r.healthyConfigs() != 0) {
			t.Fatalf("a slot whose stop failed is published as up: guard=%v healthy=%d", l.Guard, r.healthyConfigs())
		}
		time.Sleep(5 * time.Millisecond)
	}
	if !r.units.get(slot).active {
		t.Fatal("the fake did not keep the slot up")
	}

	u.stopFail.Store(false)
	r.eventually("the later tick stops it", func() bool { return !r.units.get("a").active && !r.units.get("b").active })
}

// NX-r3-3, loop: the count stops working, the stop of the slots fails once, and the
// slot is stopped by a later tick, not left serving with the bound off.
func TestFailedStopWhenTheCountBreaksIsRetried(t *testing.T) {
	r := newRig(t, nil)
	u := r.hooked()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.eventually("healthy", func() bool { return r.healthyConfigs() == 1 })

	u.stopFail.Store(true)
	r.sockets.fail(errors.New("netlink refused"))
	r.eventually("the stop alert", func() bool { return r.alertSeen("xray_slot_stop_failed") })
	r.eventually("nothing is published as healthy", func() bool {
		l := r.locs()
		return l != nil && !l.Guard && r.healthyConfigs() == 0
	})
	if !r.units.get(r.activeSlot()).active {
		t.Fatal("the fake did not keep the slot up")
	}
	// Still down in the loop's picture for as long as the stop fails.
	time.Sleep(200 * time.Millisecond)
	if l := r.locs(); l.Guard || r.healthyConfigs() != 0 {
		t.Fatal("the slot was adopted as up by a later tick")
	}

	u.stopFail.Store(false)
	r.eventually("the stop is retried", func() bool { return !r.units.get("a").active && !r.units.get("b").active })
}
