package listen

// Tests of the listener byte cap under concurrency (p4n-W6-r3-3): the caps are
// checked and counted in one step, for DoQ, DoH and DoH3 (held) and for TCP and
// DoT (the reply queue of stream.go).

import (
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
)

const (
	raceReply   = 60 << 10
	raceConns   = 8
	raceRepeats = 50_000
)

// replyHolder is one connection of either accounting path: take holds a large
// first reply and says whether it was kept whole, then give returns it.
type replyHolder func(node *atomic.Int64, nodeCap int) (take func() bool, give func())

func raceHolders() map[string]replyHolder {
	alt := func() []byte { return make([]byte, 20) }
	const connCap = 256 << 10
	return map[string]replyHolder{
		"held": func(node *atomic.Int64, nodeCap int) (func() bool, func()) {
			h := newHeld(node)
			b := make([]byte, raceReply)
			var n int
			return func() bool {
					n = len(h.hold(b, connCap, nodeCap, alt))
					return n == raceReply
				}, func() {
					h.release(n)
				}
		},
		"stream": func(node *atomic.Int64, nodeCap int) (func() bool, func()) {
			c := newSconn(nil, node)
			b := make([]byte, raceReply)
			return func() bool {
					c.push(outFrame{id: 1, b: b}, connCap, nodeCap, alt)
					f, _ := c.pop()
					return len(f.b) == raceReply
				}, func() {
					c.wrote()
				}
		},
	}
}

// hammer runs raceConns connections that take and give a large reply as fast as
// they can, and returns the most large replies held at one moment and how many
// were refused. The count of replies held goes up after a reply is counted on
// the listener and down before it is given back, so it never says more than is
// really held.
func hammer(mk replyHolder, nodeCap int) (most, refused int64) {
	var node, kept, peak, no atomic.Int64
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range raceConns {
		take, give := mk(&node, nodeCap)
		wg.Go(func() {
			<-start
			for range raceRepeats {
				if take() {
					n := kept.Add(1)
					for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
					}
					runtime.Gosched() // let the others meet the cap, on one CPU too
					kept.Add(-1)
				} else {
					no.Add(1)
				}
				give()
			}
		})
	}
	close(start)
	wg.Wait()
	if left := node.Load(); left != 0 {
		return -left, no.Load()
	}
	return peak.Load(), no.Load()
}

// Connections that hold large replies at the same moment do not pass the
// listener cap together. Mutation caught: the cap is read and the bytes added in
// two steps.
func TestConcurrentRepliesDoNotPassTheListenerCap(t *testing.T) {
	for name, mk := range raceHolders() {
		t.Run(name, func(t *testing.T) {
			most, refused := hammer(mk, raceReply) // room for one large reply
			if most != 1 {
				t.Fatalf("%d large replies held at once (a negative number is bytes left counted), the cap holds 1", most)
			}
			if refused == 0 {
				t.Fatal("no reply met the cap: the connections never overlapped and nothing was measured")
			}
		})
	}
}

// A listener with room for every connection refuses none, however they collide.
// Mutation caught: a reservation that gives up when another connection changed
// the count, instead of checking again.
func TestConcurrentRepliesThatFitAreNeverRefused(t *testing.T) {
	for name, mk := range raceHolders() {
		t.Run(name, func(t *testing.T) {
			if most, refused := hammer(mk, raceConns*raceReply); refused != 0 || most < 0 {
				t.Fatalf("%d replies refused with room for all (most held %d)", refused, most)
			}
		})
	}
}
