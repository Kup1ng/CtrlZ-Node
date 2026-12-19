package rootzone

import "time"

// State is the state of a node's local root (8.3). The agent renders both Unbound configurations from it.
type State string

const (
	// StateNone: no zone yet. The block is off and validation is as before.
	StateNone State = "none"
	// StateFresh: the earliest expiration is more than FreshMargin away. Block on, validation on.
	StateFresh State = "fresh"
	// StateStaleOnline: past that, and the live roots answer. Block off, validation on, so the real roots
	// give signatures that are in date.
	StateStaleOnline State = "stale_online"
	// StateStaleIsolated: past that, and the live roots do not answer. Block on, signature dates ignored,
	// because turning validation off would accept any forged answer.
	StateStaleIsolated State = "stale_isolated"
)

// FreshMargin is how long before the earliest expiration a zone stops being fresh.
const FreshMargin = 24 * time.Hour

// LiveRun is how many equal results of the live-root test, in a row, move a node between the two stale
// states. One lost packet must not turn the block on, and one lucky answer must not turn it off.
const LiveRun = 3

// StateInput is what Decide reads.
type StateInput struct {
	// Have: a verified zone is installed. Expires is its Result.Expires.
	Have    bool
	Expires time.Time
	Now     time.Time
	// Current is the state the node is in. Empty counts as StateNone.
	Current State
	// Live holds the results of the live-root test since the node entered the stale spell it is in,
	// oldest first (true: a live root answered and its signature verified). The caller clears it when the
	// node is not stale, and keeps the newest few.
	Live []bool
}

// Decide is the state machine of 8.3 as a function. The second result is true when the node has just gone
// past FreshMargin and has no live-root result to decide on yet: the agent runs the test first and calls
// Decide again, and nothing changes meanwhile (the state returned is Current).
func Decide(in StateInput) (State, bool) {
	if !in.Have {
		return StateNone, false
	}
	if in.Expires.Sub(in.Now) > FreshMargin {
		return StateFresh, false
	}
	n := len(in.Live)
	stale := in.Current == StateStaleOnline || in.Current == StateStaleIsolated
	if !stale {
		// Entry: the first result decides, there is nothing yet to hold the node back.
		if n == 0 {
			if in.Current == "" {
				return StateNone, true
			}
			return in.Current, true
		}
		if in.Live[n-1] {
			return StateStaleOnline, false
		}
		return StateStaleIsolated, false
	}
	if n >= LiveRun {
		last := in.Live[n-LiveRun:]
		if last[0] == last[1] && last[1] == last[2] {
			if last[0] {
				return StateStaleOnline, false
			}
			return StateStaleIsolated, false
		}
	}
	return in.Current, false
}
