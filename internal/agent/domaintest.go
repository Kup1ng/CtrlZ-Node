package agent

import (
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// Domain Test on the node (p5-analytics 10.1, 10.2 steps 3 to 5). The hub sends a DomainTest,
// the agent hands it to dns on agent.sock, dns decides it with its own image and cache, and
// the agent sends dns's DomainTestResult back in the third queue of its sender (SC 8a.11 L10).
//
// What the agent adds is the bound: a test is cheap for whoever asks for it and costs the
// node a full evaluation and maybe an upstream lookup, and a tenant causes it, so the node
// takes at most domainTestRate a second and domainTestWaiting at a time and answers the rest
// `busy`. The bound is here and not in dns because the agent is the one that can answer a
// refused test at once, and because dns never sees a test it was not given.
const (
	domainTestRate    = 10
	domainTestWaiting = 32
	// domainTestLife is how long a test is waited for: the hub ends it itself after 10 s
	// (10.2 step 6), so an answer later than that has no reader and its slot is free again.
	domainTestLife = 10 * time.Second
)

// domainTests is the rate and the set of the tests handed to dns and not yet answered.
type domainTests struct {
	mu sync.Mutex
	// starts are the times of the last domainTestRate admitted tests, a ring. A test is
	// admitted when fewer than domainTestRate were admitted in the last second, which is
	// "at most 10 a second" exactly and not a burst allowance on top of a refill rate.
	starts  []time.Time
	next    int
	pending map[[16]byte]time.Time
}

// admit decides whether the test id may start now and, when it may, records it.
// dup is true for an id that is already being waited for: it is dropped with no answer, as
// the first one will have one.
func (d *domainTests) admit(now time.Time, id [16]byte) (ok, dup bool) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for k, at := range d.pending {
		if now.Sub(at) >= domainTestLife {
			delete(d.pending, k)
		}
	}
	if _, ok := d.pending[id]; ok {
		return false, true
	}
	if len(d.pending) >= domainTestWaiting {
		return false, false
	}
	if len(d.starts) == domainTestRate && now.Sub(d.starts[d.next]) < time.Second {
		return false, false
	}
	if len(d.starts) < domainTestRate {
		d.starts = append(d.starts, now)
	} else {
		d.starts[d.next] = now
		d.next = (d.next + 1) % domainTestRate
	}
	if d.pending == nil {
		d.pending = map[[16]byte]time.Time{}
	}
	d.pending[id] = now
	return true, false
}

// take removes a test that is being waited for and reports whether it was one: a result for
// a test the agent did not hand to dns, or one it already gave up on, is dropped.
func (d *domainTests) take(id [16]byte) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, ok := d.pending[id]; !ok {
		return false
	}
	delete(d.pending, id)
	return true
}

// clear forgets every waiting test: a dns that went away answers none of them.
func (d *domainTests) clear() {
	d.mu.Lock()
	d.pending = nil
	d.mu.Unlock()
}

func (d *domainTests) waiting() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.pending)
}

// busyResult is the answer to a test the node does not run.
func busyResult(id []byte) *hubv1.NodeMessage {
	return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_DomainTestResult{DomainTestResult: &hubv1.DomainTestResult{TestId: id, Error: "busy"}}}
}

// onDomainTest runs on the receive loop of Control, so it waits for nothing: a lock held for
// a few instructions, a send that never blocks, and a queue that never blocks. The message
// has passed wire.ValidateDomainTest in the control package.
func (a *Agent) onDomainTest(t *hubv1.DomainTest) {
	var id [16]byte
	copy(id[:], t.TestId)
	ok, dup := a.dtest.admit(a.now(), id)
	if dup {
		return
	}
	if !ok {
		a.ctl.DomainResult(busyResult(t.TestId))
		return
	}
	b, err := proto.Marshal(t)
	// No dns to run it (not connected, or not reading) is "busy": the page asks the owner to
	// try again, and the hub's own `timeout` would only say so 10 s later.
	if err != nil || !a.toDNS(&sock.Msg{Type: sock.TypeDomainTest, DomainTest: &sock.DomainTest{Test: b}}) {
		a.dtest.take(id)
		a.ctl.DomainResult(busyResult(t.TestId))
	}
}

// toDNS hands an event to the connected dns. dtestSend replaces the socket in a test.
func (a *Agent) toDNS(m *sock.Msg) bool {
	if a.dtestSend != nil {
		return a.dtestSend(m)
	}
	return a.srv != nil && a.srv.Send(m)
}

// onDomainTestResult takes dns's answer on the socket's reader. dns is not trusted to have
// built a message the hub accepts, so the result is checked with the hub's own validator
// here, and only an answer to a test this agent handed over goes on.
func (a *Agent) onDomainTestResult(b []byte) {
	if len(b) == 0 || len(b) > sock.MaxDomainTestResultWire {
		return
	}
	r := &hubv1.DomainTestResult{}
	if proto.Unmarshal(b, r) != nil || wire.ValidateDomainTestResult(r) != nil {
		return
	}
	var id [16]byte
	copy(id[:], r.TestId)
	if !a.dtest.take(id) {
		return
	}
	a.ctl.DomainResult(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_DomainTestResult{DomainTestResult: r}})
}
