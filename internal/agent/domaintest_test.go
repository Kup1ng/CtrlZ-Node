package agent

import (
	"context"
	"sync"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/control"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

func dtID(i int) []byte {
	id := make([]byte, 16)
	id[0], id[1] = byte(i), byte(i>>8)
	id[15] = 1
	return id
}

func dtMsg(i int) *hubv1.DomainTest {
	return &hubv1.DomainTest{TestId: dtID(i), EndpointId: make([]byte, 16), QnameWire: []byte("\x07example\x03com\x00"), Qtype: 1}
}

// The bound of 10.2 step 3: at most 10 a second, 32 waiting, and a test already waited for is
// not taken twice. The clock is the test's, so nothing sleeps.
func TestDomainTestsAreAdmittedAtTenASecondAnd32Waiting(t *testing.T) {
	var d domainTests
	now := time.Unix(1_700_000_000, 0)
	id := func(i int) [16]byte { return [16]byte(dtID(i)) }
	for i := 0; i < 10; i++ {
		if ok, _ := d.admit(now.Add(time.Duration(i)*50*time.Millisecond), id(i)); !ok {
			t.Fatalf("test %d inside the first second was refused", i)
		}
	}
	if ok, dup := d.admit(now.Add(900*time.Millisecond), id(10)); ok || dup {
		t.Fatal("an 11th test inside one second was admitted")
	}
	// The window slides: the first test is a second old at +1 s, so one more fits, and only one.
	if ok, _ := d.admit(now.Add(time.Second), id(11)); !ok {
		t.Fatal("no room a second after the first test")
	}
	if ok, _ := d.admit(now.Add(time.Second), id(12)); ok {
		t.Fatal("two tests fitted where one was freed")
	}
	// A test that is being waited for is a duplicate and gets no second answer.
	if ok, dup := d.admit(now.Add(5*time.Second), id(3)); ok || !dup {
		t.Fatalf("a repeated id: ok=%v dup=%v", ok, dup)
	}
	// 32 waiting: with the rate out of the way, the 33rd is refused.
	var w domainTests
	at := now
	for i := 0; i < domainTestWaiting; i++ {
		at = at.Add(150 * time.Millisecond)
		if ok, _ := w.admit(at, id(100+i)); !ok {
			t.Fatalf("waiting test %d refused", i)
		}
	}
	if ok, _ := w.admit(at.Add(time.Second), id(500)); ok {
		t.Fatal("a 33rd waiting test was admitted")
	}
	// An answer frees its slot, and so does the end of a test's 10 s.
	if !w.take(id(100)) || w.take(id(100)) {
		t.Fatal("take is not once")
	}
	if ok, _ := w.admit(at.Add(time.Second), id(501)); !ok {
		t.Fatal("no room after an answer")
	}
	if ok, _ := w.admit(at.Add(domainTestLife+time.Second), id(502)); !ok || w.waiting() != 1 {
		t.Fatalf("tests older than 10 s still hold slots (%d waiting)", w.waiting())
	}
	w.clear()
	if w.waiting() != 0 {
		t.Fatal("clear left tests waiting")
	}
}

type dtRig struct {
	a    *Agent
	s    *fakehub.Session
	mu   sync.Mutex
	dns  []*hubv1.DomainTest
	deny bool // dns refuses to take a test
}

func newDTRig(t *testing.T) *dtRig {
	t.Helper()
	r := &dtRig{}
	hub := fakehub.New()
	hub.Start()
	t.Cleanup(hub.Stop)
	cc, err := hub.Dial()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { cc.Close() })
	r.a = &Agent{now: time.Now}
	r.a.dtestSend = func(m *sock.Msg) bool {
		r.mu.Lock()
		defer r.mu.Unlock()
		if r.deny {
			return false
		}
		tm := &hubv1.DomainTest{}
		if m.Type != sock.TypeDomainTest || proto.Unmarshal(m.DomainTest.Test, tm) != nil {
			t.Error("the agent sent dns something that is not a domain test")
			return false
		}
		r.dns = append(r.dns, tm)
		return true
	}
	r.a.ctl = control.New(control.Config{
		Hub: hubv1.NewNodeHubClient(cc),
		Heartbeat: func() *hubv1.Heartbeat {
			return &hubv1.Heartbeat{NodeTime: time.Now().Unix(), NodeVersion: "test", BlobMajorMax: 1}
		},
		HeartbeatEvery: 40 * time.Millisecond, ServerTimeTimeout: 5 * time.Second,
		CB: control.Callbacks{DomainTest: r.a.onDomainTest},
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { defer close(done); r.a.ctl.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-done })
	r.s, err = hub.NextSession(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_ServerTime{ServerTime: &hubv1.ServerTime{Now: time.Now().Unix()}}}); err != nil {
		t.Fatal(err)
	}
	return r
}

func (r *dtRig) send(t *testing.T, m *hubv1.DomainTest) {
	t.Helper()
	if err := r.s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_DomainTest{DomainTest: m}}); err != nil {
		t.Fatal(err)
	}
}

func (r *dtRig) results() map[byte]*hubv1.DomainTestResult {
	out := map[byte]*hubv1.DomainTestResult{}
	for _, m := range r.s.Messages() {
		if x := m.GetDomainTestResult(); x != nil {
			out[x.TestId[0]] = x
		}
	}
	return out
}

func dtWait(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// Over the rate the hub's test is answered `busy` at once, with nothing handed to dns; a test
// dns will not take is `busy` too and frees its slot; a result goes back only for a test that
// was handed over, once, and only if it passes the hub's own validator.
func TestDomainTestRunsEndToEndWithBusyAndGuardedResults(t *testing.T) {
	r := newDTRig(t)
	for i := 1; i <= 12; i++ {
		r.send(t, dtMsg(i))
	}
	dtWait(t, "the two busy answers", func() bool { return len(r.results()) >= 2 })
	r.mu.Lock()
	handed := len(r.dns)
	r.mu.Unlock()
	if handed != 10 {
		t.Fatalf("%d tests handed to dns in one burst, want 10", handed)
	}
	busy := 0
	for _, x := range r.results() {
		if x.Error == "busy" {
			busy++
		}
	}
	if busy != 2 {
		t.Fatalf("%d busy answers, want 2", busy)
	}

	ok := &hubv1.DomainTestResult{TestId: dtID(1), Rcode: 0, Ra: true, Rd: true,
		Answers: []*hubv1.DomainTestAnswer{{Type: "A", Ttl: 60, Data: "192.0.2.1"}}}
	put := func(m *hubv1.DomainTestResult) {
		b, _ := proto.Marshal(m)
		r.a.onDomainTestResult(b)
	}
	// Not asked: a result for an id that was never handed over goes nowhere.
	put(&hubv1.DomainTestResult{TestId: dtID(99)})
	// Asked but invalid (an error with result fields): refused, and the slot stays held.
	put(&hubv1.DomainTestResult{TestId: dtID(2), Error: "busy", Rcode: 3})
	r.a.onDomainTestResult([]byte("not a message"))
	put(ok)
	put(ok) // answered once
	dtWait(t, "the result of test 1", func() bool { return r.results()[1] != nil })
	time.Sleep(300 * time.Millisecond)
	res := r.results()
	if res[99] != nil || res[2] != nil {
		t.Errorf("a result nobody asked for, or an invalid one, went to the hub: %v", res)
	}
	n := 0
	for _, m := range r.s.Messages() {
		if x := m.GetDomainTestResult(); x != nil && x.TestId[0] == 1 {
			n++
		}
	}
	if n != 1 {
		t.Errorf("the result of test 1 was sent %d times", n)
	}
	if got := res[1]; got == nil || len(got.Answers) != 1 || got.Answers[0].Data != "192.0.2.1" {
		t.Errorf("the result changed on the way: %v", got)
	}
}

func TestDomainTestDnsThatTakesNothingIsBusyAndFreesTheSlot(t *testing.T) {
	r := newDTRig(t)
	r.mu.Lock()
	r.deny = true
	r.mu.Unlock()
	r.send(t, dtMsg(5))
	dtWait(t, "busy", func() bool { x := r.results()[5]; return x != nil && x.Error == "busy" })
	if r.a.dtest.waiting() != 0 {
		t.Fatal("a refused test holds a slot")
	}
	// A dns that goes away answers none of the tests it holds.
	r.mu.Lock()
	r.deny = false
	r.mu.Unlock()
	time.Sleep(110 * time.Millisecond)
	r.send(t, dtMsg(6))
	dtWait(t, "test 6 handed over", func() bool { return r.a.dtest.waiting() == 1 })
	r.a.dtest.clear()
	b, _ := proto.Marshal(&hubv1.DomainTestResult{TestId: dtID(6)})
	r.a.onDomainTestResult(b)
	time.Sleep(200 * time.Millisecond)
	if r.results()[6] != nil {
		t.Error("a result came for a test cleared when dns went away")
	}
}
