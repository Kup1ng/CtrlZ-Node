package xray

import (
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// 5.5 rule 2 is the only bound on the sockets of a silent TLS or REALITY handshake: a
// manager built without the count starts no slot and tells the admin why, in the field
// every failed slot reports through. A test or lab build says AllowNoSockets and runs.
func TestNoSlotStartsWithoutTheSocketCount(t *testing.T) {
	r := newRig(t, nil)
	r.opts.Sockets = nil
	r.m = r.newManager()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kRefused)
	if _, e := r.stateOf(1); e != noSocketsText {
		t.Fatalf("the error is %q", e)
	}
	time.Sleep(300 * time.Millisecond) // several ticks and a retry: nothing may start
	if r.units.get("a").active || r.units.get("b").active {
		t.Fatal("a slot started with no socket count")
	}
	if n := len(r.ctl.ops(sock.OpAddOut)); n != 0 {
		t.Fatalf("%d control calls with no slot", n)
	}
}

// The same manager with the lab or test exemption applies the config.
func TestAllowNoSocketsStartsTheSlot(t *testing.T) {
	r := newRig(t, nil)
	r.opts.Sockets = nil
	r.opts.AllowNoSockets = true
	r.m = r.newManager()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
}

// A slot that outlived an earlier agent is stopped when this agent has no count.
func TestSlotLeftRunningIsStoppedWithoutTheSocketCount(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.stop()
	if !r.units.get(r.activeSlot()).active {
		t.Fatal("the slot does not outlive the agent")
	}
	r.opts.Sockets = nil
	r.m = r.newManager()
	r.start()
	r.eventually("the slot is stopped", func() bool { return !r.units.get("a").active && !r.units.get("b").active })
}

// A count that is wired but keeps failing is no better than a missing one (NX-r1-1): after
// three failures in a row no further config gets a slot place and the admin sees why, and
// when the count works again the refusal ends and the config applies.
func TestBrokenSocketCountIsAsGoodAsMissing(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)

	r.sockets.fail(errors.New("netlink refused"))
	r.eventually("the alert", func() bool { return r.alerts.Count("xray_sockets_unbounded") >= 1 })
	r.config(xc(1, 7, 1, vless("198.51.100.7")), xc(2, 8, 1, vless("198.51.100.8")))
	r.waitState(2, kRefused)
	if _, e := r.stateOf(2); e != noSocketsText {
		t.Fatalf("the error is %q", e)
	}

	r.sockets.fail(nil)
	r.waitState(2, kApplied)
}

// NX-r2-1: a count that has never worked starts no slot. The first slot used to start
// while the count was still "fine" and ran with the bound off for as long as it lived.
func TestNoSlotStartsWhenTheCountNeverWorks(t *testing.T) {
	r := newRig(t, nil)
	r.sockets.fail(errors.New("netlink refused"))
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kRefused)
	r.eventually("the alert", func() bool { return r.alerts.Count("xray_sockets_unbounded") >= 1 })
	time.Sleep(300 * time.Millisecond) // many counts and ticks: nothing may start
	if r.units.get("a").active || r.units.get("b").active {
		t.Fatal("a slot started although no count ever worked")
	}
	if n := len(r.ctl.ops(sock.OpAddOut)); n != 0 {
		t.Fatalf("%d control calls with no slot", n)
	}
	// The first count that works starts it.
	r.sockets.fail(nil)
	r.waitState(1, kApplied)
}

// NX-r2-4 and NX-r2-5: a count that stops working stops the slots, so a config that is
// removed meanwhile does not keep its credential in a running process nor stay published
// as healthy. It is gone once the count works and the slot starts again.
func TestBrokenCountStopsTheSlotsAndARemovedConfigDoesNotSurvive(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")), xc(2, 8, 1, vless("198.51.100.8")))
	r.waitState(1, kApplied)
	r.waitState(2, kApplied)
	r.eventually("healthy", func() bool { return r.healthyConfigs() == 2 })

	r.sockets.fail(errors.New("netlink refused"))
	r.eventually("the slots are stopped", func() bool { return !r.units.get("a").active && !r.units.get("b").active })
	r.eventually("nothing is published as healthy", func() bool {
		l := r.locs()
		return l != nil && !l.Guard && r.healthyConfigs() == 0
	})

	r.config(xc(2, 8, 1, vless("198.51.100.8"))) // config 1 is removed meanwhile
	r.sockets.fail(nil)
	r.eventually("config 2 runs again", func() bool { return r.healthyConfigs() == 1 })
	if r.runningRec(hex.EncodeToString(cid(1))) != nil {
		t.Fatal("the removed config is still in the running set")
	}
	if l := r.locs(); len(l.Configs) != 1 {
		t.Fatalf("published configs: %d", len(l.Configs))
	}
}

// A slot that outlived an earlier agent is stopped when the count of this agent does not
// work, though it is wired.
func TestSlotLeftRunningIsStoppedWhenTheCountFailsAtStart(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.stop()
	r.sockets.fail(errors.New("netlink refused"))
	r.m = r.newManager()
	r.start()
	r.eventually("the slot is stopped", func() bool { return !r.units.get("a").active && !r.units.get("b").active })
}

// NX-r2-3: a lab or test build that is wired with a count that fails still runs its
// slots, as AllowNoSockets says.
func TestAllowNoSocketsHoldsWithAFailingCount(t *testing.T) {
	r := newRig(t, nil)
	r.opts.AllowNoSockets = true
	r.sockets.fail(errors.New("account ctrlz-xray: unknown"))
	r.m = r.newManager()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	time.Sleep(200 * time.Millisecond) // past three failed counts
	if k, _ := r.stateOf(1); k != kApplied {
		t.Fatalf("state %v after the count failed", k)
	}
	if !r.units.get(r.activeSlot()).active {
		t.Fatal("the slot was stopped")
	}
}
