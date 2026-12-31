package dnsrole

import "testing"

// NODE-STATE-2. Catches: the start of an outage of the agent socket kept as Unix
// nanoseconds, so that a node clock set back hides the outage for the length of the
// step. See control's test of the same name for why the monotonic reading is what a
// test can assert.
func TestAgentOutageIsTimedWithTheMonotonicReading(t *testing.T) {
	e := newEnv()
	check := func(label string) {
		t.Helper()
		at := e.downSince.Load()
		if at == nil || *at == at.Round(0) {
			t.Fatalf("%s: %v", label, at)
		}
	}
	check("at start")
	e.setLink(true)
	if e.downSince.Load() != nil {
		t.Fatal("up, and still timed as down")
	}
	e.setLink(false)
	check("after the link dropped")
	first := *e.downSince.Load()
	e.setLink(false)
	if *e.downSince.Load() != first {
		t.Fatal("a second report moved the start of the outage")
	}
}
