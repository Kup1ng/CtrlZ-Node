package agent

import (
	"testing"
	"time"
)

// NODE-STATE-2. Catches: an age of the agent read from Now (the node's wall clock)
// where elapsed time is meant: the two control clocks and the seconds that
// push.Writer times "table in use" with. The two clocks are separate here, as they
// are when the node clock is set.
func TestAgentAgesIgnoreTheNodeClock(t *testing.T) {
	start := time.Unix(1_000_000, 0)
	wall := start
	var run time.Duration
	a := &Agent{now: func() time.Time { return wall }, started: start, cfg: Config{Elapsed: func() time.Duration { return run }}}

	a.lastST.Store(a.stamp()) // a ServerTime, then the stream drops
	a.streamUp.Store(true)
	a.onStream(false)

	for _, step := range []time.Duration{3 * time.Hour, -3 * time.Hour} {
		wall = start.Add(step)
		if down, since := a.controlClocks(); down != 0 || since != 0 {
			t.Fatalf("node clock %v: down %v, since ServerTime %v, with no time passed", step, down, since)
		}
		if got := a.steadyUnix(); got != start.Unix() {
			t.Fatalf("node clock %v: steady seconds %d, want %d", step, got, start.Unix())
		}
	}
	run = time.Minute
	if down, since := a.controlClocks(); down != time.Minute || since != time.Minute {
		t.Fatalf("a minute on: down %v, since ServerTime %v", down, since)
	}
	if got := a.steadyUnix(); got != start.Unix()+60 {
		t.Fatalf("a minute on: steady seconds %d", got)
	}
}

// Catches: the first-set gate timed by the node clock, which after a step back keeps a
// new node on no image, and so refusing every name, for the length of the step.
func TestTheFirstSetWaitIgnoresTheNodeClock(t *testing.T) {
	start := time.Unix(1_000_000, 0)
	wall := start
	var run time.Duration
	a := gateAgent(t, &wall)
	a.cfg.Elapsed = func() time.Duration { return run }
	a.catWantedAt.Store(a.stamp())

	wall = start.Add(-24 * time.Hour)
	run = firstSetWait
	if !a.imageGateOpen() {
		t.Fatal("still held after the wait, with the node clock set back")
	}
}
