package upgrade

// The judgement of a new node build (p7-admin-ops 10.3 step 3), as a function of what was seen each
// second, with no clock and no systemd in it, so every case is a table row.

// Sample is what one look at the units said.
type Sample struct {
	// Failed names the units of dns and the Unbounds that failed by themselves: their own Result is
	// not success, or they are in the failed state, or systemd restarted them (NRestarts above 0).
	// A stop or a start that the agent asked for is none of these, so it counts for nothing.
	Failed []string
	// DNSNew says dns is active and its main process runs the binary on disk now.
	DNSNew bool
	// UnboundsUp says each Unbound this node needs is active and running. The agent alone starts them
	// (p4-nodes 7.3), so a node whose agent cannot start them has them down, and that is judged as
	// DNS being down: DNS comes first.
	UnboundsUp bool
	// AgentBad says the agent failed by itself or was restarted by systemd during the watch.
	AgentBad bool
	// AgentNew says the agent runs the binary on disk now. An agent that was not restarted onto the new
	// build still runs the old one, and the new build is not what the node is judged on.
	AgentNew bool
}

// Verdict is the outcome of the watch.
type Verdict uint8

const (
	// VerdictOK keeps the new build, subject to the SOA probe that follows.
	VerdictOK Verdict = iota + 1
	// VerdictUnitFailed rolls back, and the version goes to node.failed: dns or an Unbound failed by
	// itself on this build.
	VerdictUnitFailed
	// VerdictNotServing rolls back without listing the version: dns or an Unbound was merely not
	// running on the new binary at the end, which is the agent's fault as much as the build's, so the
	// version may be asked for again once its target was cleared.
	VerdictNotServing
	// VerdictAgent keeps the new build and reports FAILED: DNS runs, and the agent crashed or was not
	// restarted. Taking back a build that serves DNS because its agent is unwell would cut service
	// to repair the part that can be repaired in place.
	VerdictAgent
)

// Judge decides from the samples, one a second for the whole watch. last is how many of the final
// samples must show DNS up (10 in the spec). The order is the spec's: a unit that failed by itself at
// any second decides first; then DNS up in one of the last seconds; only then the agent. Nothing a
// network decides is in here.
func Judge(samples []Sample, last int) Verdict {
	for _, s := range samples {
		if len(s.Failed) > 0 {
			return VerdictUnitFailed
		}
	}
	from := max(len(samples)-last, 0)
	served := false
	for _, s := range samples[from:] {
		if s.DNSNew && s.UnboundsUp {
			served = true
			break
		}
	}
	if !served {
		return VerdictNotServing
	}
	for _, s := range samples {
		if s.AgentBad {
			return VerdictAgent
		}
	}
	if !samples[len(samples)-1].AgentNew {
		return VerdictAgent
	}
	return VerdictOK
}
