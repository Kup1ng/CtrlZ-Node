package upgrade

import "testing"

func up() Sample { return Sample{DNSNew: true, UnboundsUp: true, AgentNew: true} }

func run(n int, s Sample) []Sample {
	out := make([]Sample, n)
	for i := range out {
		out[i] = s
	}
	return out
}

func TestJudge(t *testing.T) {
	late := run(60, up())
	for i := 0; i < 50; i++ {
		late[i] = Sample{AgentNew: true} // down for 50 s, up for the last 10
	}
	early := run(60, up())
	for i := 55; i < 60; i++ {
		early[i] = Sample{AgentNew: true} // up, then down for the last 5 s: the tail still holds an up second
	}
	downAtEnd := run(60, Sample{AgentNew: true})
	for i := 0; i < 49; i++ {
		downAtEnd[i] = up() // up only before the last ten seconds
	}
	failedOnce := run(60, up())
	failedOnce[7].Failed = []string{"ctrlz-unbound"}
	agentOnce := run(60, up())
	agentOnce[30].AgentBad = true
	oldAgent := run(60, up())
	oldAgent[59].AgentNew = false
	both := run(60, up())
	both[3].Failed = []string{"ctrlz-dns"}
	both[4].AgentBad = true
	neverUp := run(60, Sample{AgentNew: true})
	agentAndDown := run(60, Sample{AgentBad: true})

	cases := []struct {
		name string
		in   []Sample
		want Verdict
	}{
		{"all up", run(60, up()), VerdictOK},
		{"up for the last ten seconds only", late, VerdictOK},
		{"an up second in the tail, down after it", early, VerdictOK},
		{"up before the tail only", downAtEnd, VerdictNotServing},
		{"never up", neverUp, VerdictNotServing},
		{"no samples", nil, VerdictNotServing},
		{"a unit failed once, then all well", failedOnce, VerdictUnitFailed},
		{"failure by itself beats the agent", both, VerdictUnitFailed},
		{"DNS down and the agent bad: DNS comes first", agentAndDown, VerdictNotServing},
		{"the agent failed once", agentOnce, VerdictAgent},
		{"the agent still the old process", oldAgent, VerdictAgent},
	}
	for _, c := range cases {
		if got := Judge(c.in, 10); got != c.want {
			t.Errorf("%s: got %d, want %d", c.name, got, c.want)
		}
	}
}

func TestUnitStateWords(t *testing.T) {
	good := UnitState{Active: "active", Sub: "running", Result: "success"}
	if good.failedByItself() || !good.running() {
		t.Fatal("a healthy unit")
	}
	// A stop and a start that somebody asked for leave Result at success and NRestarts at 0.
	stopped := UnitState{Active: "inactive", Sub: "dead", Result: "success"}
	if stopped.failedByItself() || stopped.running() {
		t.Fatal("a unit that was stopped on purpose")
	}
	for _, s := range []UnitState{
		{Active: "failed", Sub: "failed", Result: "exit-code"}, {Active: "active", Sub: "running", Result: "signal"},
		{Active: "active", Sub: "running", Result: "success", NRestarts: 1}, {Active: "failed"},
	} {
		if !s.failedByItself() {
			t.Errorf("%+v is a failure", s)
		}
	}
}
