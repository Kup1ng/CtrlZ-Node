package xray

import (
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// look waits until the manager has read the unit twice more, so the change made before it
// has been judged. A look that never comes fails the test: a test that asserts that
// nothing was counted must not pass because nothing was read.
func (u *fakeUnits) look(t *testing.T) {
	t.Helper()
	u.mu.Lock()
	want := u.polls + 2
	u.mu.Unlock()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		u.mu.Lock()
		seen := u.polls >= want
		u.mu.Unlock()
		if seen {
			return
		}
	}
	t.Fatal("the manager stopped reading the unit")
}

// change applies f to a slot in one step, so no look of the manager falls inside it.
func (u *fakeUnits) change(t *testing.T, slot string, f func(*fakeSlot, *int)) {
	t.Helper()
	u.mu.Lock()
	f(u.slots[slot], &u.pids)
	u.mu.Unlock()
	u.look(t)
}

// restartUnread is a kill and a restart that no look saw: a new process, NRestarts moved,
// and nothing left of how the old one ended.
func (u *fakeUnits) restartUnread(t *testing.T, slot string) {
	t.Helper()
	u.change(t, slot, func(s *fakeSlot, pids *int) {
		*pids++
		s.pid, s.restarts, s.result, s.exit, s.active, s.window = *pids, s.restarts+1, "success", 0, true, false
	})
}

// within is rig.eventually with room for a slow disk: the manager saves its state between
// two looks, and a busy machine takes seconds over a few of them.
func within(t *testing.T, what string, f func() bool) {
	t.Helper()
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if f() {
			return
		}
	}
	t.Fatalf("timed out waiting for: %s", what)
}

func steadyRig(t *testing.T) *rig {
	t.Helper()
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	within(t, "config 1 applied and healthy", func() bool {
		k, _ := r.stateOf(1)
		return k == kApplied && r.healthyConfigs() == 1
	})
	r.units.look(t)
	return r
}

func (r *rig) xrayDown() bool { return r.faults.Has(hubv1.NodeFault_NODE_FAULT_XRAY_DOWN) }

// T-072: the wait before a restart is 2 s and the loop can be busy longer than that. A
// restart that nobody read still counts as an end, and the third one acts.
// Mutation: classifying such a restart by the Result it left (success) calls it a failed
// start, which counts no end.
func TestUnreadRestartsCountAsEnds(t *testing.T) {
	r := steadyRig(t)
	r.units.restartUnread(t, "a")
	r.units.restartUnread(t, "a")
	if r.xrayDown() {
		t.Fatal("two ends already set xray_down")
	}
	r.units.restartUnread(t, "a")
	within(t, "the third unread end sets xray_down", r.xrayDown)
}

// A unit that fails at every start is in its wait at almost every look, so each failure is
// read with the count of the one before already moved. Two of them must still rewrite the
// file and start the slot again.
// Mutation: leaving supervise on every look that finds the wait judges none of them.
func TestFailuresReadOnlyInTheWaitAreJudged(t *testing.T) {
	r := steadyRig(t)
	before := r.units.get("a").stops
	for i := 0; i < 4 && r.units.get("a").stops == before; i++ {
		r.units.change(t, "a", func(s *fakeSlot, _ *int) {
			if s.window {
				s.restarts++ // the wait ended and the next start failed before anyone looked
			}
			s.pid, s.result, s.exit, s.active, s.window = 0, "exit-code", 23, true, true
		})
	}
	within(t, "two failed starts rewrite the file and start the slot again", func() bool { return r.units.get("a").stops > before })
	if r.xrayDown() {
		t.Fatal("a failed start counted as an end")
	}
}

// A stop and a start by hand moves the pid and resets NRestarts: nothing ended on its own.
// Mutation: counting every new pid whose Result is success as an end.
func TestRestartByHandIsNoEnd(t *testing.T) {
	r := steadyRig(t)
	for i := 0; i < 3; i++ {
		r.units.change(t, "a", func(s *fakeSlot, pids *int) {
			*pids++
			s.pid, s.restarts, s.result, s.exit = *pids, 0, "success", 0
		})
	}
	if r.xrayDown() {
		t.Fatal("restarts by hand counted as ends")
	}
}

// One end that is read in the wait, then with its restart already counted
// (auto-restart-queued), then running, is one end.
// Mutation: judging an end without moving the count it was judged at, so that the running
// process is judged for the same restart again and two ends reach three.
func TestOneEndIsCountedOnceThroughTheQueuedState(t *testing.T) {
	r := steadyRig(t)
	one := func() {
		r.units.change(t, "a", func(s *fakeSlot, _ *int) { s.pid, s.result, s.exit, s.window = 0, "signal", 9, true })
		r.units.change(t, "a", func(s *fakeSlot, _ *int) { s.restarts, s.window = s.restarts+1, false })
		r.units.change(t, "a", func(s *fakeSlot, pids *int) {
			*pids++
			s.pid, s.result, s.exit = *pids, "success", 0
		})
	}
	one()
	one()
	if r.xrayDown() {
		t.Fatal("two ends counted as three")
	}
	one()
	within(t, "the third end sets xray_down", r.xrayDown)
}
