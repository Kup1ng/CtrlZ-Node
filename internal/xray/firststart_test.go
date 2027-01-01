package xray

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A new node hears the other nodes' addresses from the panel, so its first slot can be up before its
// base has them: the table is applied after that start, or while it runs. The first list of configs
// then meets a changed base and goes into the other slot (7.5 step 5).

const peerAddr = "9.9.9.70"

// lateTable gives the rig a NodeAddrs that holds the peer once the returned flag is set.
func (r *rig) lateTable() *atomic.Bool {
	applied := &atomic.Bool{}
	r.opts.NodeAddrs = func() []netip.Addr {
		if applied.Load() {
			return []netip.Addr{netip.MustParseAddr(peerAddr)}
		}
		return nil
	}
	r.m = r.newManager()
	return applied
}

// journal keeps the lines of Options.Logf.
type journal struct {
	mu    sync.Mutex
	lines []string
}

func (j *journal) logf(format string, args ...any) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.lines = append(j.lines, fmt.Sprintf(format, args...))
}

func (j *journal) text() string {
	j.mu.Lock()
	defer j.mu.Unlock()
	return strings.Join(j.lines, "\n") + "\n"
}

// The slot that such a switch leaves holds no exit. Drained for 10 min, it was a second process of
// Xray, and every later change that needs the idle slot waited behind it, an edit of a stateful exit
// among them. The list that no longer names it goes out first, or dns dials a process on its way
// down.
//
// Mutations caught: a slot that never carried an exit is drained; a slot with an exit is stopped at
// the switch; the stopped slot keeps its file; it is stopped before the list of the new slot is sent;
// a journal line is missing or names an address, a port or an exit.
func TestASlotWithNoExitIsNotDrained(t *testing.T) {
	// A drain that is made never ends inside the test.
	r := newRig(t, func(tm *Timing) { tm.Drain = time.Hour })
	var j journal
	r.opts.Logf = j.logf
	var listed atomic.Value // the `direct` of the list that stood at the stop of slot a
	r.opts.Units = atStop{fakeUnits: r.units, stop: func(slot string) {
		if l := r.locs(); slot == "a" && l != nil {
			listed.CompareAndSwap(nil, l.Direct)
		}
	}}
	applied := r.lateTable()
	r.start()
	// The start ends with the first list, after the base of slot a is on record.
	r.eventually("slot a is up", func() bool { l := r.locs(); return l != nil && l.Direct != "" })
	applied.Store(true)

	r.config(xc(1, 7, 1, statefulFrag("198.51.100.7"), bogusPath))
	r.reaches(1, kApplied)
	if s := r.activeSlot(); s != "b" {
		t.Fatalf("slot %s is in charge: the first list did not meet a changed base", s)
	}
	r.within("the switch is in the journal", func() bool { return strings.Contains(j.text(), "slot a stopped at once") })
	if a, d := r.units.get("a"), r.persisted().Drain; a.active || d != nil {
		t.Fatalf("slot a, which never carried an exit, is drained: running %v, drain %+v", a.active, d)
	}
	if got := listed.Load(); got != socksAddr("b", DirectPort) {
		t.Errorf("slot a was stopped while the list named %v", got)
	}
	if _, err := os.Stat(r.layout.SlotJSON("a")); err == nil {
		t.Error("the stopped slot's file is still there")
	}
	r.within("healthy", func() bool { return r.healthyConfigs() == 1 })

	old := r.hashOf(1)
	r.config(xc(1, 7, 1, statefulFrag("198.51.100.9"), bogusPath))
	r.within("the edit of the stateful exit is applied", func() bool { return r.hashOf(1) != old && r.activeSlot() == "a" })
	// The slot that this switch leaves holds an exit, so it drains as before.
	if d := r.persisted().Drain; d == nil || d.Slot != "b" {
		t.Errorf("the drain of the slot that held the exit: %+v", d)
	}
	// The removal of the exit ends that drain.
	r.config()
	r.within("the drain ended", func() bool { return strings.Contains(j.text(), "slot b ended") })

	said := j.text()
	for _, want := range []string{
		"xray: rebuild in slot b for a changed base\n",
		"xray: switched to slot b for a changed base; slot a stopped at once: it never carried an exit\n",
		"xray: rebuild in slot a for an add or edit\n",
		"xray: switched to slot a for an add or edit; slot b drains\n",
		"xray: the drain of slot b ended: a removal\n",
	} {
		if !strings.Contains(said, want) {
			t.Errorf("no journal line %q in:\n%s", want, said)
		}
	}
	for _, secret := range []string{peerAddr, "198.51.100.", "127.0.0.", "20001", hexID(1), "c1"} {
		if strings.Contains(said, secret) {
			t.Errorf("the journal says %q:\n%s", secret, said)
		}
	}
}

// atStop runs a hook inside every stop.
type atStop struct {
	*fakeUnits
	stop func(slot string)
}

func (u atStop) Stop(ctx context.Context, slot string) error {
	u.stop(slot)
	return u.fakeUnits.Stop(ctx, slot)
}

// startReads remembers the file that each slot's process read at its last start, and runs a hook
// inside the start.
type startReads struct {
	*fakeUnits
	read   *sync.Map
	file   func(slot string) string
	during func()
}

func (u startReads) Start(ctx context.Context, slot string) error {
	u.read.Store(slot, u.file(slot))
	u.during()
	return u.fakeUnits.Start(ctx, slot)
}

// The table can be applied while a slot starts, when its file is written already. The base on record
// has to be the one that file holds, or nothing asks for a rebuild and the process runs on without
// the address in its finalRules.
//
// Mutation caught: the signature of the base taken after the start.
func TestATableAppliedDuringAStartReachesTheSlotInCharge(t *testing.T) {
	r := newRig(t, nil)
	applied := r.lateTable()
	var read sync.Map
	r.opts.Units = startReads{fakeUnits: r.units, read: &read, file: r.slotJSON, during: func() { applied.Store(true) }}
	r.m = r.newManager()
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.eventually("the process in charge was started with the address refused", func() bool {
		b, ok := read.Load(r.activeSlot())
		return ok && strings.Contains(b.(string), `"`+peerAddr+`/32"`)
	})
}
