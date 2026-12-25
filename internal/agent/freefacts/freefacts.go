// Package freefacts holds the facts of the agent's current run that decide the
// free DNS path (SC 5.2a (a) and (c), SC 5.2b, Plan T-555 and T-556): the first
// ServerTime of the run and the off floor.
//
// They live in memory only, on purpose. Every start of the agent clears them,
// and that is the safety: a node that starts while the hub cannot be reached, or
// whose off entry is held back, may not know that free DNS was switched off, so
// it refuses free queries until it has heard the hub again. D82 dropped
// caught_up_once and the lag rule: they kept the free path off until the node held
// current claims, and the free path reads no claim now.
package freefacts

import "sync"

// State is what the agent hands to dns.
type State struct {
	// ServerTimeSeen: a Control stream has delivered its first ServerTime this run.
	ServerTimeSeen bool
	// OffFloor is the highest FreeDnsOff version of this run, 0 when none came.
	OffFloor uint64
}

// Ready is (c): the first ServerTime of the run has come.
func (s State) Ready() bool { return s.ServerTimeSeen }

// Facts is the fact keeper. The zero value is ready to use.
type Facts struct {
	mu         sync.Mutex
	serverTime bool
	floor      uint64
}

// New returns an empty Facts.
func New() *Facts { return &Facts{} }

// ServerTime records that a Control stream delivered a ServerTime. Only the first
// matters; later calls change nothing.
func (f *Facts) ServerTime() {
	f.mu.Lock()
	f.serverTime = true
	f.mu.Unlock()
}

// FreeDNSOff raises the off floor (FreeDnsOff). A version of 0 is refused, as
// the contract says; nothing else lowers the floor during the run.
func (f *Facts) FreeDNSOff(version uint64) bool {
	if version == 0 {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if version > f.floor {
		f.floor = version
	}
	return true
}

// State returns the facts now.
func (f *Facts) State() State {
	f.mu.Lock()
	defer f.mu.Unlock()
	return State{ServerTimeSeen: f.serverTime, OffFloor: f.floor}
}
