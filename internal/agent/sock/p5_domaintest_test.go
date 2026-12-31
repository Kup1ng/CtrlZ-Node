package sock

import (
	"bytes"
	"sync"
	"testing"
	"time"
)

func goodDomainTest() *Msg {
	return &Msg{Type: TypeDomainTest, DomainTest: &DomainTest{Test: []byte("marshalled test")}}
}

func TestP5MessagesAreChecked(t *testing.T) {
	bad := []*Msg{
		{Type: TypeDomainTest, DomainTest: &DomainTest{}},
		{Type: TypeDomainTest, DomainTest: &DomainTest{Test: bytes.Repeat([]byte{1}, MaxDomainTestWire+1)}},
		{Type: TypeDomainTestResult, DomainTestResult: &DomainTestResult{}},
		{Type: TypeDomainTestResult, DomainTestResult: &DomainTestResult{Result: bytes.Repeat([]byte{1}, MaxDomainTestResultWire+1)}},
		// the type names one field and another is set
		{Type: TypeDomainTest, DomainTestResult: &DomainTestResult{Result: []byte("r")}},
		// a P5 frame carries no field of another generation, and the reverse
		{Type: TypeDomainTest, DomainTest: &DomainTest{Test: []byte("t")}, Image: &Image{Name: "1"}},
		{Type: TypeImage, Image: &Image{Name: "1"}, DomainTest: &DomainTest{Test: []byte("t")}},
		{Type: TypeGrantOut, GrantOut: &GrantOut{Forward: []byte("f")}, DomainTestResult: &DomainTestResult{Result: []byte("r")}},
		{Type: TypeGeoIP, GeoIP: &GeoIP{Country: "/a", ASN: "/b"}, DomainTest: &DomainTest{Test: []byte("t")}},
	}
	for i, m := range bad {
		var buf bytes.Buffer
		if err := Write(&buf, m, MaxFrameToDNS); err == nil {
			t.Errorf("bad message %d (%s) was written", i, m.Type)
		}
	}
	for _, m := range []*Msg{goodDomainTest(), {Type: TypeDomainTestResult, DomainTestResult: &DomainTestResult{Result: bytes.Repeat([]byte{1}, MaxDomainTestResultWire)}}} {
		var buf bytes.Buffer
		if err := Write(&buf, m, MaxFrameFromDNS); err != nil {
			t.Errorf("%s refused: %v", m.Type, err)
			continue
		}
		if _, err := Read(&buf, MaxFrameFromDNS); err != nil {
			t.Errorf("%s did not read back: %v", m.Type, err)
		}
	}
	// The no-trailing rule of the P4b and P6 frames holds for P5 as well.
	var buf bytes.Buffer
	_ = Write(&buf, goodDomainTest(), MaxFrameToDNS)
	b := buf.Bytes()
	b = append(b[:len(b)-1:len(b)-1], []byte(` {}}`)...)
	b[3] = byte(len(b) - 4)
	if _, err := Read(bytes.NewReader(b), MaxFrameToDNS); err == nil {
		t.Error("a P5 frame with bytes after the message was read")
	}
}

// domain_test is an event the agent sends and dns's result an event dns sends: the first is
// never part of the snapshot, and dns may not send the agent's type.
func TestDomainTestIsAnEventAndTheResultComesBack(t *testing.T) {
	var mu sync.Mutex
	var got [][]byte
	s := startServer(t, ServerConfig{H: Handlers{DomainTestResult: func(b []byte) { mu.Lock(); got = append(got, b); mu.Unlock() }}})
	if s.Send(goodDomainTest()) {
		t.Fatal("a test was queued with no dns connected")
	}
	c := dial(t, s.cfg.Path)
	readMsg(t, c) // hello
	if !s.Send(goodDomainTest()) {
		t.Fatal("a test was not queued for a connected dns")
	}
	if m := readMsg(t, c); m.Type != TypeDomainTest || string(m.DomainTest.Test) != "marshalled test" {
		t.Fatalf("dns got %+v", m)
	}
	if err := Write(c, &Msg{Type: TypeDomainTestResult, DomainTestResult: &DomainTestResult{Result: []byte("res")}}, MaxFrameFromDNS); err != nil {
		t.Fatal(err)
	}
	eventually(t, "the result", func() bool { mu.Lock(); defer mu.Unlock(); return len(got) == 1 })
	if string(got[0]) != "res" {
		t.Fatalf("result %q", got[0])
	}
	// A reconnect gets no test again: it is not a state slot.
	c2 := dial(t, s.cfg.Path)
	readMsg(t, c2)
	_ = c2.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	if m, err := Read(c2, MaxFrameToDNS); err == nil {
		t.Fatalf("a new connection was given %s", m.Type)
	}
	// dns may not send the agent's type.
	c3 := dial(t, s.cfg.Path)
	readMsg(t, c3)
	_ = Write(c3, goodDomainTest(), MaxFrameFromDNS)
	_ = c3.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := c3.Read(make([]byte, 8)); err == nil {
		t.Fatal("dns sent a domain_test and stayed connected")
	}
}

// A domain_test that finds dns's queue full is refused and nothing more: a tenant causes it,
// so it must not be the message that closes the connection of a dns that is only slow (C6N-r1-5).
// A grant event in the same case does close it, which is the rule the test keeps.
func TestFullQueueRefusesADomainTestAndKeepsTheConnection(t *testing.T) {
	s := startServer(t, ServerConfig{})
	c := dial(t, s.cfg.Path)
	readMsg(t, c) // hello
	eventually(t, "dns connected", s.Connected)
	// c never reads again, so the socket buffer fills and then the 256 slots.
	big := &Msg{Type: TypeDomainTest, DomainTest: &DomainTest{Test: bytes.Repeat([]byte{1}, MaxDomainTestWire)}}
	// The first refusal only says the 256 slots are full at that instant: the writer goroutine
	// may still be moving them into a socket buffer that has room, and it frees slots during
	// the pause below. So fill, let the writer settle, and stop only when a send is still
	// refused after the pause, which means the writer is blocked on a full socket.
	refused := false
	for round := 0; round < 200 && !refused; round++ {
		for i := 0; i < 20000; i++ {
			if !s.Send(big) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		refused = !s.Send(big)
	}
	if !refused {
		t.Fatal("the queue never filled")
	}
	time.Sleep(100 * time.Millisecond)
	if !s.Connected() {
		t.Fatal("a refused domain_test closed the connection")
	}
	if s.Send(&Msg{Type: TypeGrantIn, GrantIn: &GrantIn{Sender: bytes.Repeat([]byte{1}, 16), Forward: []byte("fwd")}}) {
		t.Fatal("a grant event was queued past the bound")
	}
	eventually(t, "the grant event drops the slow dns", func() bool { return !s.Connected() })
}
