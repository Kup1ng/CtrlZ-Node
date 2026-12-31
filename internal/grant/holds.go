package grant

import (
	"container/heap"
	"time"
)

// The holds of 5.5: a kind 1 connection that closes, or moves on, with no byte from its target
// leaves its place counted until dial_hold after the dial began.
//
// There are up to as many as the node pool has places, and every admission, refused ones too, has
// to give back the due ones first. All of it runs under the one lock that DNS answers with a Grant
// and every verdict share, so the holds are a heap by their end and only the due ones are looked
// at (T404-SEC-1: a walk of all of them let one tenant delay every other by seconds). No hold is
// ended early or changed, only a rebuild clears them all, so the heap needs no index into it.

type hold struct {
	pl place
	// made is when the hold was taken: a clock that reads earlier than that has gone
	// back, and until would be as far off as the step.
	made, until time.Time
}

// holdQueue is a heap by the time a hold ends. That is not the order they are taken in: a
// connection may close long after the dial it leaves behind began.
type holdQueue []*hold

func (q holdQueue) Len() int           { return len(q) }
func (q holdQueue) Less(i, j int) bool { return q[i].until.Before(q[j].until) }
func (q holdQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i] }
func (q *holdQueue) Push(x any)        { *q = append(*q, x.(*hold)) }
func (q *holdQueue) Pop() any {
	old := *q
	n := len(old) - 1
	h := old[n]
	old[n] = nil
	*q = old[:n]
	return h
}

// holdLocked keeps a place that is already charged. Callers hold c.mu.
func (c *Conns) holdLocked(pl place, now, until time.Time) {
	if now.After(c.holdClock) {
		c.holdClock = now
	}
	heap.Push(&c.holds, &hold{pl: pl, made: now, until: until})
}

// overLocked says that a hold gives its place back, and counts that it was looked at.
func (c *Conns) overLocked(h *hold, now time.Time) bool {
	c.holdsLooked++
	return !h.until.After(now) || now.Before(h.made)
}

// dropHoldsLocked gives back the holds that have ended. Callers hold c.mu.
//
// A clock that reads earlier than at the last look or the last hold has gone back, and the order
// by end says nothing about which holds are dated after now: that one time all are looked at.
// Elapsed time never goes back (clock.go), so in production this pass is never made.
func (c *Conns) dropHoldsLocked(now time.Time) {
	if now.Before(c.holdClock) {
		kept := c.holds[:0]
		for _, h := range c.holds {
			if c.overLocked(h, now) {
				c.release(&h.pl, false)
				continue
			}
			kept = append(kept, h)
		}
		clear(c.holds[len(kept):])
		c.holds = kept
		heap.Init(&c.holds)
	} else {
		for len(c.holds) > 0 && c.overLocked(c.holds[0], now) {
			c.release(&heap.Pop(&c.holds).(*hold).pl, false)
		}
	}
	c.holdClock = now
}
