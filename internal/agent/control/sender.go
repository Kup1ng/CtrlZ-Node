package control

import (
	"sync"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// Outbound limits (p4-nodes 5.7, SC 8a.11 L10, D31).
const (
	// OutsideQueueMax is the queue of messages an outside party can cause:
	// LearnedIP and BlockUnblockRequest.
	OutsideQueueMax = 256
	// OutsideMinGap paces them to at most 20 a second.
	OutsideMinGap = 50 * time.Millisecond
	// OutsideDedupe is the window in which a repeat of the same (label or
	// endpoint, source, protocol) is dropped.
	OutsideDedupe = 60 * time.Second
	// OutsideMaxAge is how long a queued outside message may wait: a message that waited
	// out a long outage is of no use.
	OutsideMaxAge = 5 * time.Minute
	// TestQueueMax is the third queue of SC 8a.11 L10: the results of Domain Tests, which a
	// tenant causes. A full queue drops the new result.
	TestQueueMax = 32
	// TestMinGap paces them to at most 10 a second, beside the outside queue's own pace
	// (p5-analytics 10.2 step 5).
	TestMinGap = 100 * time.Millisecond
	// TestMaxAge is how long a result may wait: the hub ends a test 10 s after it made it
	// (p5-analytics 10.2 step 6), so an older result has no reader. Without it a stream outage
	// leaves up to 32 dead results that go out ahead of the fresh ones.
	TestMaxAge = 10 * time.Second
	// testBusyRoom is how full the test queue may be before it stops taking a `busy` answer.
	// The node answers every test over its 10 a second `busy`, so under load the busy answers
	// would fill the queue and the result of a test that did run would be the one dropped.
	// A busy answer that is dropped costs its test a `timeout` instead of `busy` at the hub; a
	// real result dropped costs the answer dns computed.
	testBusyRoom = TestQueueMax / 2
	// ReportQueueMax is the queue of the node's own answers to the hub
	// (ApplyResult, QuarantineReport, RevocationAck, AcmeAck).
	ReportQueueMax = 1024
	maxDedupeKeys  = 4096
)

type outsideItem struct {
	m  *hubv1.NodeMessage
	at time.Time
}

// testItem is a queued Domain Test result with the time it was queued, for TestMaxAge.
type testItem struct {
	m  *hubv1.NodeMessage
	at time.Time
}

// sender is the node's outbound side of one Control stream, kept across
// streams so what is queued survives a reconnect. It holds no Heartbeat: that is
// built when it is due and goes before everything else (L10).
type sender struct {
	now func() time.Time

	reports *queue[*hubv1.NodeMessage]
	outside *queue[outsideItem]
	// tests holds the DomainTestResults. It is a queue of its own and shares nothing with the
	// outside one, so a flood of either never takes the other's room (L10).
	tests *queue[testItem]
	wake  chan struct{}

	mu         sync.Mutex
	seen       map[string]time.Time
	nextOut    time.Time
	nextTestAt time.Time
	repeats    uint64
	tooOld     uint64
	fullSeen   uint64
}

func newSender(now func() time.Time) *sender {
	return &sender{
		now:     now,
		reports: newQueue[*hubv1.NodeMessage](ReportQueueMax, true),
		outside: newQueue[outsideItem](OutsideQueueMax, false),
		tests:   newQueue[testItem](TestQueueMax, false),
		wake:    make(chan struct{}, 1),
		seen:    map[string]time.Time{},
	}
}

func (s *sender) poke() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Report queues one of the node's own messages. Past ReportQueueMax the oldest
// is dropped: applied_seq is also in every Heartbeat, so a lost ApplyResult costs
// the hub its timing only.
func (s *sender) Report(m *hubv1.NodeMessage) {
	s.reports.push(m)
	s.poke()
}

// outsideKey names what makes two messages "the same" for the 60 s rule.
func outsideKey(m *hubv1.NodeMessage) string {
	switch b := m.Body.(type) {
	case *hubv1.NodeMessage_LearnedIp:
		l := b.LearnedIp
		return "l|" + string(l.EndpointId) + "|" + string(l.SourceIp) + "|" + l.Protocol.String()
	case *hubv1.NodeMessage_BlockUnblockRequest:
		r := b.BlockUnblockRequest
		return "b|" + string(r.EndpointId) + "|" + string(r.QnameWire)
	case *hubv1.NodeMessage_BlockKeyRequest:
		// Any visitor of a block page can cause one, so it waits in this queue and
		// the same Endpoint is not asked for twice in 60 s (10.3).
		return "k|" + string(b.BlockKeyRequest.EndpointId)
	}
	return ""
}

// Outside queues a message an outside party can cause. It reports false when the
// message is not of those kinds, is a repeat inside the window, or finds the queue
// full; the three are counted apart and none is an error.
func (s *sender) Outside(m *hubv1.NodeMessage) bool {
	k := outsideKey(m)
	if k == "" {
		return false
	}
	now := s.now()
	s.mu.Lock()
	if t, ok := s.seen[k]; ok && now.Sub(t) < OutsideDedupe {
		s.repeats++
		s.mu.Unlock()
		return false
	}
	if len(s.seen) >= maxDedupeKeys {
		for kk, t := range s.seen {
			if now.Sub(t) >= OutsideDedupe {
				delete(s.seen, kk)
			}
		}
		if len(s.seen) >= maxDedupeKeys {
			s.fullSeen++
			s.mu.Unlock()
			return false
		}
	}
	s.mu.Unlock()
	if s.outside.push(outsideItem{m: m, at: now}) {
		return false
	}
	// Recorded only once it is in: a message the full queue refused may come again.
	s.mu.Lock()
	s.seen[k] = now
	s.mu.Unlock()
	s.poke()
	return true
}

// Test queues the result of a Domain Test. It reports false when the queue is full, and
// the new result is the one dropped: the hub ends a test with no result itself (10.2 step 6),
// so a lost result costs one test its answer and nothing else.
func (s *sender) Test(m *hubv1.NodeMessage) bool {
	r := m.GetDomainTestResult()
	if r == nil {
		return false
	}
	// A busy answer never takes the room of a real result (testBusyRoom). The length is read
	// apart from the push, so two racing busy answers may pass the line together; the queue's
	// own bound still holds, and the line is a soft one.
	if r.Error == "busy" && s.tests.len() >= testBusyRoom {
		s.tests.dropped.Add(1)
		return false
	}
	if s.tests.push(testItem{m: m, at: s.now()}) {
		return false
	}
	s.poke()
	return true
}

// next picks what to write now, besides a due Heartbeat: first the node's own
// reports, then one message of the outside queue or of the test queue, each when its own
// pacing allows. wait is how long until one of them could go, 0 when there is nothing
// queued.
//
// The two paced queues do not wait for each other: after an outside message the outside gap
// closes only that queue, so the next call reaches the test queue, and the other way round.
// Neither can keep the other from going, and neither goes before a report (L10).
func (s *sender) next() (m *hubv1.NodeMessage, wait time.Duration) {
	if r, ok := s.reports.pop(); ok {
		return r, 0
	}
	now := s.now()
	m, wait = s.nextOutside(now)
	if m != nil {
		return m, 0
	}
	tm, twait := s.nextTest(now)
	if tm != nil {
		return tm, 0
	}
	if twait > 0 && (wait == 0 || twait < wait) {
		wait = twait
	}
	return nil, wait
}

// nextTest is the test queue's turn: one result when its gap has passed.
func (s *sender) nextTest(now time.Time) (*hubv1.NodeMessage, time.Duration) {
	s.mu.Lock()
	gap := s.nextTestAt.Sub(now)
	s.mu.Unlock()
	if gap > 0 && s.tests.len() > 0 {
		return nil, gap
	}
	for {
		it, ok := s.tests.pop()
		if !ok {
			return nil, 0
		}
		if now.Sub(it.at) > TestMaxAge {
			s.mu.Lock()
			s.tooOld++
			s.mu.Unlock()
			continue
		}
		s.mu.Lock()
		s.nextTestAt = now.Add(TestMinGap)
		s.mu.Unlock()
		return it.m, 0
	}
}

// nextOutside is the outside queue's turn.
func (s *sender) nextOutside(now time.Time) (m *hubv1.NodeMessage, wait time.Duration) {
	s.mu.Lock()
	gap := s.nextOut.Sub(now)
	s.mu.Unlock()
	if gap > 0 && s.outside.len() > 0 {
		return nil, gap
	}
	for {
		it, ok := s.outside.pop()
		if !ok {
			return nil, 0
		}
		if now.Sub(it.at) > OutsideMaxAge {
			s.mu.Lock()
			s.tooOld++
			s.mu.Unlock()
			continue
		}
		s.mu.Lock()
		s.nextOut = now.Add(OutsideMinGap)
		s.mu.Unlock()
		return it.m, 0
	}
}

// unsent takes back a message that next returned and whose Send failed. The node's own
// reports go back to the head of their queue, so the next stream carries them: a
// QuarantineReport or a RevocationAck is not repeated by anything else. A message an
// outside party can cause is best effort and is dropped, as when it ages out.
func (s *sender) unsent(m *hubv1.NodeMessage) {
	// A Domain Test result is best effort too: a test lives 10 s, so the next stream would
	// carry an answer to a question the hub has already ended.
	if outsideKey(m) != "" || m.GetDomainTestResult() != nil {
		return
	}
	s.reports.pushFront(m)
}
