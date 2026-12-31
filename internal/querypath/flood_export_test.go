//go:build unboundlab && linux

package querypath

import "github.com/Kup1ng/CtrlZ-Node/internal/resolve"

// What the flood lab reads of the free path, which no production caller needs.

// LabFreeHealth is the health of the free Router's members, nil with no Router.
func (j *Join) LabFreeHealth() []resolve.Health {
	if r := j.freeBe.r.Load(); r != nil {
		return r.Health()
	}
	return nil
}

// LabFreeMisses is the number of free misses in flight.
func (j *Join) LabFreeMisses() int { return j.Free.MissesInFlight() }
