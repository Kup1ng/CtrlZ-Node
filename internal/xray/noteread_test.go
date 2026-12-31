package xray

import (
	"context"
	"errors"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
)

// An ordinary stop of the agent kills the `systemctl show` that runs, which is no fault of
// the slot. One unread look, and any number under an ended ctx, say nothing; the second in
// a row says it once. Nothing goes in from the first one on (unread).
//
// Mutations: the first unread look is told; a look under an ended ctx is counted or told;
// a good look does not start the count again; every later unread look is told again; the
// gate waits for the second look.
func TestAStopOfTheAgentIsNotAnUnreadSlot(t *testing.T) {
	said := &alert.Memory{}
	m := &Manager{opt: Options{Alert: said}}
	live := context.Background()
	over, cancel := context.WithCancel(live)
	cancel()
	killed := errors.New("signal: terminated")
	want := func(step string, n int) {
		t.Helper()
		if got := said.Count("xray_slot_stop_failed"); got != n {
			t.Fatalf("%s: told %d times, want %d", step, got, n)
		}
	}

	m.noteRead(live, killed) // the child died a moment before the ctx said so
	want("one look", 0)
	if !m.unread || !m.gated {
		t.Fatal("the gate is open over a unit that was not read")
	}
	m.noteRead(over, killed)
	m.noteRead(over, killed)
	want("looks after the stop", 0)

	m.noteRead(live, nil)
	m.noteRead(live, killed)
	want("one look after a good one", 0)
	m.noteRead(live, killed)
	want("two in a row", 1)
	m.noteRead(live, killed)
	want("the same stretch", 1)

	m.noteRead(live, nil)
	m.noteRead(live, killed)
	m.noteRead(live, killed)
	want("the next stretch", 2)
}
