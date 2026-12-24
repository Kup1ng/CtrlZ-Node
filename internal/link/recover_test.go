package link

import (
	"bytes"
	"context"
	"log"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock/sockfake"
)

const panicName = "\x0bpanic-probe\x04test\x00"

// panicking is a Backend whose lookup of panicName fails the way a bug would, with the
// client's address and the name in the panic value.
type panicking struct{ *fake }

func (p panicking) Lookup(ctx context.Context, id uint64, src netip.Addr, name []byte, port uint16) *sock.LinkVerdict {
	if string(name) == panicName {
		panic("lookup of " + string(name) + " for " + src.String())
	}
	return p.fake.Lookup(ctx, id, src, name, port)
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// A panic on the lookup path ends neither the process nor the link, and neither the
// client's address nor the name reaches a log. Mutations caught: the recover removed (the
// test binary dies), the panic value logged, no verdict sent for the lookup, and the
// lookup's place not given back (with one place, the next lookup would get none without
// being asked).
func TestAPanickingLookupDropsItsValue(t *testing.T) {
	logged := &syncBuffer{}
	old := log.Writer()
	log.SetOutput(logged)
	defer log.SetOutput(old)

	f := newFake()
	srv := New(Config{Backend: panicking{f}, Get: sockfake.GetUID, ProxyUID: sockfake.UIDProxy, HelloWithin: 3 * time.Second, MaxLookups: 1})
	ln := &chanListener{c: make(chan net.Conn, 1), done: make(chan struct{})}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = ln.Close() }()

	d, p := sockfake.LinkPair()
	ln.c <- d.Conn
	_ = p.Send(&sock.LinkMsg{Type: sock.TLinkHello, Hello: &sock.LinkHello{Run: 1}})
	_ = p.Send(&sock.LinkMsg{Type: sock.TLinkOpen, Open: &sock.LinkOpen{Last: true}})
	<-f.up
	if m, err := p.Recv(); err != nil || m.Type != sock.TLinkConfig {
		t.Fatalf("config: %+v %v", m, err)
	}
	src := netip.MustParseAddr("203.0.113.77")
	ask := func(id uint64, name string) *sock.LinkVerdict {
		t.Helper()
		if err := p.Send(&sock.LinkMsg{Type: sock.TLinkLookup, Lookup: &sock.LinkLookup{ID: id, Source: src.AsSlice(), Name: []byte(name), Port: 443}}); err != nil {
			t.Fatal(err)
		}
		m, err := p.Recv()
		if err != nil || m.Type != sock.TLinkVerdict || m.Verdict.ID != id {
			t.Fatalf("lookup %d: %+v %v", id, m, err)
		}
		return m.Verdict
	}
	if v := ask(1, panicName); v.Kind != sock.VerdictNone {
		t.Fatalf("a panicked lookup gave %+v", v)
	}
	// The place is given back after the verdict is sent, so the next lookup is asked
	// until it is taken in.
	deadline := time.Now().Add(5 * time.Second)
	for id := uint64(2); ; id++ {
		if ask(id, "\x05block\x04test\x00").Kind == sock.VerdictBlock {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the panicked lookup kept its place")
		}
		time.Sleep(10 * time.Millisecond)
	}
	got := logged.String()
	if !strings.Contains(got, "a lookup stopped on a panic") {
		t.Errorf("the panic left no line: %q", got)
	}
	for _, secret := range []string{"panic-probe", "203.0.113.77", "lookup of"} {
		if strings.Contains(got, secret) {
			t.Errorf("the log holds part of the panic value (%q): %q", secret, got)
		}
	}
}

// leaky is a Backend that panics the way internal/dns would with a bug between taking
// something and releasing it: a place in a per-Endpoint count, or a lock every lookup needs.
type leaky struct {
	*fake
	taken atomic.Int32 // places taken and never given back
	mu    sync.Mutex
	lock  bool // the panic leaves mu locked
}

func (b *leaky) Lookup(ctx context.Context, id uint64, src netip.Addr, name []byte, port uint16) *sock.LinkVerdict {
	b.mu.Lock()
	if string(name) == panicName {
		b.taken.Add(1)
		if !b.lock {
			b.mu.Unlock()
		}
		panic("lookup of " + string(name) + " for " + src.String())
	}
	b.mu.Unlock()
	return b.fake.Lookup(ctx, id, src, name, port)
}

// State takes the same lock, as the grant table does for the proxy's state frame.
func (b *leaky) State(st *sock.LinkState) {
	b.mu.Lock()
	b.mu.Unlock() //nolint:staticcheck // the wait for the lock is the point
	b.fake.State(st)
}

// served runs a Server over b and returns what sends one lookup, and the count of GiveUp.
func served(t *testing.T, b Backend, f *fake, stuck time.Duration) (send func(id uint64, name string), recv func() *sock.LinkVerdict, gaveUp chan struct{}) {
	t.Helper()
	gaveUp = make(chan struct{}, 64)
	srv := New(Config{Backend: b, Get: sockfake.GetUID, ProxyUID: sockfake.UIDProxy, HelloWithin: 3 * time.Second,
		GiveUp: func() { gaveUp <- struct{}{} }, StuckAfter: stuck})
	ln := &chanListener{c: make(chan net.Conn, 1), done: make(chan struct{})}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = ln.Close() })
	d, p := sockfake.LinkPair()
	ln.c <- d.Conn
	_ = p.Send(&sock.LinkMsg{Type: sock.TLinkHello, Hello: &sock.LinkHello{Run: 1}})
	_ = p.Send(&sock.LinkMsg{Type: sock.TLinkOpen, Open: &sock.LinkOpen{Last: true}})
	<-f.up
	if m, err := p.Recv(); err != nil || m.Type != sock.TLinkConfig {
		t.Fatalf("config: %+v %v", m, err)
	}
	src := netip.MustParseAddr("203.0.113.77")
	send = func(id uint64, name string) {
		t.Helper()
		if err := p.Send(&sock.LinkMsg{Type: sock.TLinkLookup, Lookup: &sock.LinkLookup{ID: id, Source: src.AsSlice(), Name: []byte(name), Port: 443}}); err != nil {
			t.Fatal(err)
		}
	}
	recv = func() *sock.LinkVerdict {
		t.Helper()
		m, err := p.Recv()
		if err != nil || m.Type != sock.TLinkVerdict {
			t.Fatalf("verdict: %+v %v", m, err)
		}
		return m.Verdict
	}
	return send, recv, gaveUp
}

// Places that panics leave taken never fill an Endpoint's 64, because the process ends first.
// Mutations caught: the count removed (GiveUp never called), GiveUp at the first panic (one
// bad name restarts DNS for every tenant), and a count at or over the cap of the places.
func TestPanicsThatAddUpEndTheProcess(t *testing.T) {
	old := log.Writer()
	log.SetOutput(&syncBuffer{})
	defer log.SetOutput(old)
	b := &leaky{fake: newFake()}
	send, recv, gaveUp := served(t, b, b.fake, time.Minute)
	if maxRecovered >= 64 {
		t.Fatalf("%d recovered panics can fill the 64 waits of an Endpoint", maxRecovered)
	}
	for id := uint64(1); id < maxRecovered; id++ {
		send(id, panicName)
		recv()
		send(1000+id, "\x05block\x04test\x00")
		if v := recv(); v.Kind != sock.VerdictBlock {
			t.Fatalf("after %d panics: %+v", id, v)
		}
	}
	// GiveUp is called after the verdict is sent; the lookup that followed each panic was
	// answered, so a call made too early has been seen by now.
	select {
	case <-gaveUp:
		t.Fatalf("gave up after %d panics, want %d", b.taken.Load(), maxRecovered)
	case <-time.After(100 * time.Millisecond):
	}
	send(maxRecovered, panicName)
	recv()
	select {
	case <-gaveUp:
	case <-time.After(5 * time.Second):
		t.Fatalf("no give up after %d panics", b.taken.Load())
	}
}

// A panic that leaves a lock held makes the next lookup wait for good, and that ends the
// process. Mutations caught: the watch removed, or armed by no panic.
func TestALockLeftByAPanicEndsTheProcess(t *testing.T) {
	old := log.Writer()
	log.SetOutput(&syncBuffer{})
	defer log.SetOutput(old)
	b := &leaky{fake: newFake(), lock: true}
	send, recv, gaveUp := served(t, b, b.fake, 50*time.Millisecond)
	send(1, panicName)
	recv()
	send(2, "\x05block\x04test\x00")
	select {
	case <-gaveUp:
	case <-time.After(5 * time.Second):
		t.Fatal("a lookup that waits on a lock left by a panic did not end the process")
	}
	b.mu.Unlock() // let the waiting lookup finish
	recv()
}

// A quiet node's next message after the panic may be a state frame, which takes the same
// lock on the message loop: the loop stops, and no lookup is read any more. That ends the
// process too. Mutations caught: the watch covering lookups alone, and one that sees only
// the calls begun after the panic was counted.
func TestALockThatStopsTheMessageLoopEndsTheProcess(t *testing.T) {
	old := log.Writer()
	log.SetOutput(&syncBuffer{})
	defer log.SetOutput(old)
	f := newFake()
	b := &leaky{fake: f, lock: true}
	gaveUp := make(chan struct{}, 1)
	srv := New(Config{Backend: b, Get: sockfake.GetUID, ProxyUID: sockfake.UIDProxy, HelloWithin: 3 * time.Second,
		GiveUp: func() { gaveUp <- struct{}{} }, StuckAfter: 50 * time.Millisecond})
	ln := &chanListener{c: make(chan net.Conn, 1), done: make(chan struct{})}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = ln.Close() }()
	d, p := sockfake.LinkPair()
	ln.c <- d.Conn
	_ = p.Send(&sock.LinkMsg{Type: sock.TLinkHello, Hello: &sock.LinkHello{Run: 1}})
	_ = p.Send(&sock.LinkMsg{Type: sock.TLinkOpen, Open: &sock.LinkOpen{Last: true}})
	<-f.up
	if m, err := p.Recv(); err != nil || m.Type != sock.TLinkConfig {
		t.Fatalf("config: %+v %v", m, err)
	}
	src := netip.MustParseAddr("203.0.113.77")
	if err := p.Send(&sock.LinkMsg{Type: sock.TLinkLookup, Lookup: &sock.LinkLookup{ID: 1, Source: src.AsSlice(), Name: []byte(panicName), Port: 443}}); err != nil {
		t.Fatal(err)
	}
	if m, err := p.Recv(); err != nil || m.Type != sock.TLinkVerdict {
		t.Fatalf("verdict: %+v %v", m, err)
	}
	if err := p.Send(&sock.LinkMsg{Type: sock.TLinkState, State: &sock.LinkState{}}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-gaveUp:
	case <-time.After(5 * time.Second):
		t.Fatal("a message loop that waits on a lock left by a panic did not end the process")
	}
	b.mu.Unlock() // let the loop go on
}
