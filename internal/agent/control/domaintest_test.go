package control

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// testResult is the result of a test that ran (no error); testBusy is the node's refusal.
func testResult(i int) *hubv1.NodeMessage {
	id := make([]byte, 16)
	id[0], id[1] = byte(i), byte(i>>8)
	return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_DomainTestResult{DomainTestResult: &hubv1.DomainTestResult{TestId: id}}}
}

func testBusy(i int) *hubv1.NodeMessage {
	m := testResult(i)
	m.GetDomainTestResult().Error = "busy"
	return m
}

func goodTest(i int) *hubv1.DomainTest {
	id := make([]byte, 16)
	id[0] = byte(i + 1)
	return &hubv1.DomainTest{TestId: id, EndpointId: make([]byte, 16), QnameWire: []byte("\x07example\x03com\x00"), Qtype: 1}
}

// fakeClock is a clock a test moves by hand, so the pace is judged without sleeping.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// The third queue is 32 long and a full one drops the new result (SC 8a.11 L10): what a
// tenant causes leaves no backlog, and what it fills is not the room of the outside queue.
func TestTestQueueIsBoundedAndSeparate(t *testing.T) {
	s := newSender(time.Now)
	accepted := 0
	for i := 0; i < 100; i++ {
		if s.Test(testResult(i)) {
			accepted++
		}
	}
	if accepted != TestQueueMax || TestQueueMax != 32 {
		t.Fatalf("accepted %d of 100, the queue holds %d", accepted, TestQueueMax)
	}
	if got := s.tests.dropped.Load(); got != 100-TestQueueMax {
		t.Errorf("dropped %d", got)
	}
	// The kept ones are the first ones: the new result is the one dropped.
	if m, _ := s.next(); m.GetDomainTestResult().TestId[0] != 0 {
		t.Error("the oldest result was not the first sent")
	}
	// Only a result goes in, and the outside queue still takes its own.
	if s.Test(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb(1)}}) {
		t.Error("a Heartbeat went through the test door")
	}
	if !s.Outside(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_LearnedIp{LearnedIp: &hubv1.LearnedIP{EndpointId: []byte("a")}}}) {
		t.Error("a full test queue took the outside queue's room")
	}
}

// A report goes before a result, and results are paced to 10 a second.
func TestTestResultsGoAfterReportsAndAtTenASecond(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	s := newSender(clk.now)
	for i := 0; i < 3; i++ {
		s.Test(testResult(i))
	}
	s.Report(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_RevocationAck{RevocationAck: &hubv1.RevocationAck{RevSeq: 1}}})
	if m, _ := s.next(); m.GetRevocationAck() == nil {
		t.Fatalf("the first message is %T, a report goes before a result", m.Body)
	}
	if m, _ := s.next(); m.GetDomainTestResult() == nil {
		t.Fatal("no result after the report")
	}
	m, wait := s.next()
	if m != nil || wait <= 0 || wait > TestMinGap {
		t.Fatalf("a second result came inside the gap (m=%v wait=%v)", m != nil, wait)
	}
	clk.add(TestMinGap)
	if m, _ := s.next(); m.GetDomainTestResult() == nil {
		t.Fatal("no result after the gap")
	}
	// Ten a second: in one second of this clock, at most ten results go.
	for i := 0; i < 40; i++ {
		s.Test(testResult(100 + i))
	}
	sent := 0
	for step := 0; step < 100; step++ {
		for {
			m, _ := s.next()
			if m == nil {
				break
			}
			sent++
		}
		clk.add(10 * time.Millisecond)
	}
	if sent > 11 || sent < 9 {
		t.Errorf("%d results in one second, want 10", sent)
	}
}

// The outside queue and the test queue each keep their own pace, and neither keeps the other
// from going: a full outside queue does not starve a result, and the other way round.
func TestOutsideFloodDoesNotStarveResults(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	s := newSender(clk.now)
	for i := 0; i < 300; i++ {
		s.Outside(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_LearnedIp{LearnedIp: &hubv1.LearnedIP{
			EndpointId: []byte{byte(i), byte(i >> 8), 1}, SourceIp: []byte{9, 9, 9, 9}}}})
	}
	for i := 0; i < 5; i++ {
		s.Test(testResult(i))
	}
	var outside, results int
	var lastOut, lastTest time.Time
	for step := 0; step < 100; step++ {
		for {
			m, _ := s.next()
			if m == nil {
				break
			}
			now := clk.now()
			switch {
			case m.GetLearnedIp() != nil:
				if !lastOut.IsZero() && now.Sub(lastOut) < OutsideMinGap {
					t.Fatalf("outside messages %v apart", now.Sub(lastOut))
				}
				lastOut = now
				outside++
			case m.GetDomainTestResult() != nil:
				if !lastTest.IsZero() && now.Sub(lastTest) < TestMinGap {
					t.Fatalf("results %v apart", now.Sub(lastTest))
				}
				lastTest = now
				results++
			}
		}
		clk.add(10 * time.Millisecond)
	}
	if results != 5 {
		t.Errorf("%d of 5 results went out in one second beside an outside flood", results)
	}
	if outside < 15 {
		t.Errorf("only %d outside messages: a result queue held the outside queue back", outside)
	}
}

// A result whose send failed is not sent again on the next stream: the test is over by then.
func TestUnsentDropsAResult(t *testing.T) {
	s := newSender(time.Now)
	s.Test(testResult(1))
	m, _ := s.next()
	s.unsent(m)
	if s.reports.len() != 0 || s.tests.len() != 0 {
		t.Error("a result that was not sent was kept")
	}
}

// The hub's DomainTest reaches the callback on the receive loop only when it passes the
// validator, and a result goes back after the Heartbeat.
func TestDomainTestIsTakenOnlyWhenValidAndAResultReturns(t *testing.T) {
	var got atomic.Int64
	r := newRig(t, func(c *Config, _ *rig) {
		c.CB.DomainTest = func(*hubv1.DomainTest) { got.Add(1) }
	})
	r.start()
	s, err := r.hub.NextSession(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = sendST(s)
	bad := goodTest(1)
	bad.Qtype = 16 // only A and AAAA
	bad2 := goodTest(2)
	bad2.QnameWire = []byte("\x01*\x03com\x00") // a wildcard
	for _, m := range []*hubv1.DomainTest{bad, bad2, goodTest(3)} {
		if err := s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_DomainTest{DomainTest: m}}); err != nil {
			t.Fatal(err)
		}
	}
	eventually(t, "the valid test", func() bool { return got.Load() >= 1 })
	time.Sleep(50 * time.Millisecond)
	if got.Load() != 1 {
		t.Fatalf("%d tests reached the callback, want the one valid", got.Load())
	}
	if r.c.Stats().Ignored < 2 {
		t.Errorf("ignored %d, want the two invalid tests counted", r.c.Stats().Ignored)
	}
	if !r.c.DomainResult(testResult(7)) {
		t.Fatal("the result was not queued")
	}
	if _, err := s.Wait(3*time.Second, func(m *hubv1.NodeMessage) bool {
		id := m.GetDomainTestResult().GetTestId()
		return len(id) > 0 && id[0] == 7
	}); err != nil {
		t.Fatal(err)
	}
}

// A busy answer never takes the room of a real result: past half of the queue it is dropped,
// so a flood of refused tests cannot make the result of one that ran find the queue full
// (C6N-r1-1).
func TestBusyAnswersLeaveRoomForRealResults(t *testing.T) {
	s := newSender(time.Now)
	for i := 0; i < 100; i++ {
		s.Test(testBusy(i))
	}
	if got := s.tests.len(); got != testBusyRoom {
		t.Fatalf("%d busy answers queued, want %d", got, testBusyRoom)
	}
	real := 0
	for i := 0; i < 100; i++ {
		if s.Test(testResult(200 + i)) {
			real++
		}
	}
	if real != TestQueueMax-testBusyRoom {
		t.Errorf("%d real results queued behind the busy ones, want %d", real, TestQueueMax-testBusyRoom)
	}
}

// A result older than TestMaxAge is dropped when its turn comes, so what waited out a stream
// outage does not go ahead of a fresh one (C6N-r1-2, C6N-r1-4).
func TestOldResultsAreDroppedBeforeSending(t *testing.T) {
	clk := &fakeClock{t: time.Unix(1_700_000_000, 0)}
	s := newSender(clk.now)
	for i := 0; i < 5; i++ {
		s.Test(testResult(i))
	}
	clk.add(TestMaxAge + time.Second)
	s.Test(testResult(50))
	m, _ := s.next()
	if m == nil || m.GetDomainTestResult().TestId[0] != 50 {
		t.Fatalf("the first result sent was not the fresh one: %v", m)
	}
	if s.tests.len() != 0 || s.tooOld != 5 {
		t.Errorf("queued %d, aged out %d, want 0 and 5", s.tests.len(), s.tooOld)
	}
}
