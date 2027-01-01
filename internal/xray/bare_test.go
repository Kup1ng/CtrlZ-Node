package xray

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// When a switch may stop the old slot with no drain (7.5 step 5), and what the journal says of a
// stop that failed.

// switchedNow is the journal line of a switch that stopped the old slot at once.
const switchedNow = "xray: switched to slot a for a changed base; slot b stopped at once: it never carried an exit\n"

// "No exit at the moment of the switch" is not "never had one". Beside a node's only exit the
// tenants hold connections through `direct` of the same process, and disabling that exit must not
// end them: its removal rebuilds, and the old slot drains as before. The slot that this switch
// starts has no exit either, but the tenants go on through its `direct`, so the next change of
// the base drains it too.
//
// Mutations caught: a slot with no running exit is taken for one that never carried any; the
// record of an exit leaves the slot bare; a slot with no exit that a slot with one was switched
// to is taken for bare.
func TestASlotWhoseOnlyExitWasDisabledStillDrains(t *testing.T) {
	// Long enough that a slow runner cannot reach its end before the look.
	r := newRig(t, func(tm *Timing) { tm.Drain = 3 * time.Second })
	var j journal
	r.opts.Logf = j.logf
	applied := r.lateTable()
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath))
	r.reaches(1, kApplied)

	r.config()
	r.within("the switch", func() bool { return r.activeSlot() == "b" })
	r.eventually("direct of the old slot is in draining[]", func() bool {
		l := r.locs()
		return l != nil && slices.Contains(l.Draining, socksAddr("a", DirectPort))
	})
	if a, d := r.units.get("a"), r.persisted().Drain; !a.active || d == nil || d.Slot != "a" {
		t.Fatalf("the slot that carried the exit does not drain: running %v, drain %+v", a.active, d)
	}
	r.within("the drain is over", func() bool { return r.persisted().Drain == nil })

	applied.Store(true)
	r.config()
	r.within("the next switch", func() bool { return r.activeSlot() == "a" })
	r.eventually("direct of the slot with no exit is in draining[]", func() bool {
		l := r.locs()
		return l != nil && slices.Contains(l.Draining, socksAddr("b", DirectPort))
	})
	if b, d := r.units.get("b"), r.persisted().Drain; !b.active || d == nil || d.Slot != "b" {
		t.Errorf("the slot the removal started does not drain: running %v, drain %+v", b.active, d)
	}
}

// A node with no exit starts no second process to drain, however often its base changes: the mark
// is passed on from a bare slot to the empty one it is switched to.
//
// Mutation caught: a switch that starts no exit leaves the slot not bare.
func TestASlotThatNeverCarriedAnExitStaysBareOverASwitch(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Drain = time.Hour })
	var j journal
	r.opts.Logf = j.logf
	var learnt atomic.Int32 // how many of the addresses the table holds
	r.opts.NodeAddrs = func() []netip.Addr {
		all := []netip.Addr{netip.MustParseAddr(peerAddr), netip.MustParseAddr("9.9.9.71")}
		return all[:learnt.Load()]
	}
	r.m = r.newManager()
	r.start()
	r.eventually("slot a is up", func() bool { l := r.locs(); return l != nil && l.Direct != "" })

	learnt.Store(1)
	r.config()
	r.within("the first switch", func() bool { return r.activeSlot() == "b" })
	learnt.Store(2)
	r.config()
	r.within("slot b stops at once", func() bool { return strings.Contains(j.text(), switchedNow) })
	if b, d := r.units.get("b"), r.persisted().Drain; b.active || d != nil {
		t.Errorf("slot b never carried an exit: running %v, drain %+v", b.active, d)
	}
}

// A state that an agent from before the field wrote says nothing of what its slot carried, so the
// upgraded agent drains it.
//
// Mutation caught: a state with no word of it is read as bare when its running set is empty.
func TestASlotFromAnOlderStateIsDrained(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Drain = time.Hour })
	if err := os.MkdirAll(r.opts.StateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	old, err := json.Marshal(map[string]any{"slot": "a", "version": "v26.11.9", "running": []any{}, "base_sig": "of an earlier base"})
	if err == nil {
		err = os.WriteFile(r.m.statePath("state.json"), old, 0o600)
	}
	if err == nil {
		err = r.units.Start(context.Background(), "a") // the slot outlived the earlier agent
	}
	if err != nil {
		t.Fatal(err)
	}
	r.start()
	r.config()
	r.within("the switch", func() bool { return r.activeSlot() == "b" })
	if a, d := r.units.get("a"), r.persisted().Drain; !a.active || d == nil || d.Slot != "a" {
		t.Fatalf("the slot of the older state is not drained: running %v, drain %+v", a.active, d)
	}
}

// failStops refuses the stop of the slots that fail names, with an error whose words must reach no
// journal.
type failStops struct {
	*fakeUnits
	fail *sync.Map
}

const stopWords = "unit of 203.0.113.9 refused"

func (u failStops) Stop(ctx context.Context, slot string) error {
	if _, ok := u.fail.Load(slot); ok {
		return errors.New(stopWords)
	}
	return u.fakeUnits.Stop(ctx, slot)
}

// The guard that turns off ends a drain too, on a path of its own.
//
// Mutations caught: the journal calls a drain over whose stop failed when the guard turned off;
// the line holds the error's words.
func TestADrainThatTheGuardEndsSaysThatItsStopFailed(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Drain = time.Hour })
	var j journal
	r.opts.Logf = j.logf
	var fail sync.Map
	r.opts.Units = failStops{fakeUnits: r.units, fail: &fail}
	r.m = r.newManager()
	r.start()
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath))
	r.reaches(1, kApplied)
	old := r.hashOf(1)
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.9"), bogusPath))
	r.within("the edit is applied", func() bool { return r.hashOf(1) != old && r.activeSlot() == "b" })

	fail.Store("a", true)
	r.guard.set(false)
	r.within("the line of the stop that failed", func() bool {
		return strings.Contains(j.text(), "xray: the drain of slot a ended: the guard is off; the stop of its process failed\n")
	})
	said := j.text()
	for _, not := range []string{stopWords, "ended: the guard is off\n"} {
		if strings.Contains(said, not) {
			t.Errorf("the journal says %q:\n%s", not, said)
		}
	}
}

// Mutations caught: the journal calls a slot stopped, or a drain over, whose stop failed, on either
// path; the line holds the error's words.
func TestAStopThatFailsIsNotJournalledAsDone(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Drain = time.Hour })
	var j journal
	r.opts.Logf = j.logf
	var fail sync.Map
	r.opts.Units = failStops{fakeUnits: r.units, fail: &fail}
	applied := r.lateTable()
	r.start()
	r.eventually("slot a is up", func() bool { l := r.locs(); return l != nil && l.Direct != "" })
	fail.Store("a", true)
	applied.Store(true)
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath))
	r.within("the line of the stop that failed at the switch", func() bool {
		return strings.Contains(j.text(), "xray: switched to slot b for a changed base; slot a was to stop at once (it never carried an exit) and the stop failed\n")
	})
	r.eventually("the alert of the slot that runs on", func() bool { return r.alerts.Count("xray_slot_stop_failed") > 0 })
	fail.Delete("a")
	r.within("slot a is stopped after all", func() bool { return !r.units.get("a").active })

	old := r.hashOf(1)
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.9"), bogusPath))
	r.within("the edit is applied", func() bool { return r.hashOf(1) != old && r.activeSlot() == "a" })
	fail.Store("b", true)
	r.config() // the removal ends the drain of slot b
	r.within("the line of the stop that failed at the end of the drain", func() bool {
		return strings.Contains(j.text(), "xray: the drain of slot b ended: a removal; the stop of its process failed\n")
	})
	said := j.text()
	for _, not := range []string{stopWords, "slot a stopped at once", "ended: a removal\n"} {
		if strings.Contains(said, not) {
			t.Errorf("the journal says %q:\n%s", not, said)
		}
	}
}

// bindOnly and the late table make two bases that differ in the peer alone.
func bindOnly(nc *hubv1.NodeConfig) { nc.DnsBindIp = netip.MustParseAddr("9.9.9.50").AsSlice() }

// waitingBase brings the rig to a change of the base (the peer) that waits for a drain.
func waitingBase(t *testing.T, drain time.Duration) (r *rig, applied *atomic.Bool, cfg *hubv1.XrayConfig) {
	r = newRig(t, func(tm *Timing) { tm.Drain = drain })
	j := &journal{}
	r.opts.Logf = j.logf
	applied = r.lateTable()
	r.start()
	cfg = xc(1, 7, 1, vless("198.51.100.7"))
	r.config(cfg)
	r.waitState(1, kApplied)
	r.eventually("healthy", func() bool { return r.healthyConfigs() == 1 })
	r.configWith(bindOnly, cfg)
	r.within("slot b is in charge, slot a drains", func() bool { return r.activeSlot() == "b" })
	applied.Store(true)
	r.configWith(bindOnly, cfg)
	r.within("the second change waits", func() bool { return strings.Contains(j.text(), "waits for the drain of slot a\n") })
	return r, applied, cfg
}

func (r *rig) peerRefused(slot string) bool {
	return r.activeSlot() == slot && strings.Contains(r.slotJSON(slot), `"`+peerAddr+`/32"`)
}

// The table takes an address back while the change for it waits, and no pass sees that before the
// rebuild has run without it. The address that then comes again is a new change.
//
// Mutation caught: the base that was asked for is kept over a switch to another one.
func TestABaseTakenBackWhileItWaitsIsAskedForAgain(t *testing.T) {
	r, applied, cfg := waitingBase(t, 2500*time.Millisecond)
	applied.Store(false) // no NodeConfig with it, as for a table of the pair
	r.within("the request ran with the base that was taken back", func() bool { return r.activeSlot() == "a" })
	applied.Store(true)
	r.configWith(bindOnly, cfg)
	r.within("the address is refused by the slot in charge", func() bool { return r.peerRefused("b") })
}

// The same where the request never switches: the guard drops it with the drain.
//
// Mutation caught: a base that runs again does not end what was asked for.
func TestABaseTakenBackWhoseRebuildWasDroppedIsAskedForAgain(t *testing.T) {
	r, applied, cfg := waitingBase(t, time.Hour)
	applied.Store(false)
	r.guard.set(false)
	r.within("the guard drops the drain and the request", func() bool { return r.persisted().Drain == nil && r.locs().Direct == "" })
	r.guard.set(true)
	r.within("the slot is back", func() bool { return r.locs().Direct == socksAddr("b", DirectPort) })
	applied.Store(true)
	r.configWith(bindOnly, cfg)
	r.within("the address is refused by the slot in charge", func() bool { return r.peerRefused("a") })
}
