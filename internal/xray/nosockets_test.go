package xray

import (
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
	r.m = New(r.opts)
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
	r.m = New(r.opts)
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
	r.m = New(r.opts)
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
