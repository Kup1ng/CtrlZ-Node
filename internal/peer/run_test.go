package peer

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"

	peerv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// toldRun is the next peer_run that reaches dns, within 5 s.
func toldRun(t *testing.T, d *fakeDNS) *sock.PeerRun {
	t.Helper()
	deadline := time.After(5 * time.Second)
	for {
		select {
		case m := <-d.got:
			if m.Type == sock.TypePeerRun {
				return m.PeerRun
			}
		case <-deadline:
			t.Fatal("no peer_run")
			return nil
		}
	}
}

func accept(t *testing.T, b *rig, gid []byte) {
	t.Helper()
	b.dns.next(t, sock.TypeGrantIn)
	b.dns.deliver(&sock.Msg{Type: sock.TypeGrantRes, GrantRes: &sock.GrantRes{GrantID: gid, Accepted: true}})
}

// The sender's dns learns the run of the peer's dns ahead of the first answer of the stream, so
// that it never stamps an answer of a new memory with the old one. It fails when the run is told
// after an answer of its stream, or not at all.
func TestTheStreamTellsThePeersRunBeforeItsFirstAnswer(t *testing.T) {
	p := newPKI(t)
	nodes := mkNodes(t, p, 2)
	pt := mkTable(5, nodes, nil, [2]int{0, 1})
	dir := newDir()
	// A's loop does not tick: its stream is the one that the forward opens.
	a := startRig(t, p, dir, nodes[0], pt, func(c *Config) { c.Tick = time.Hour })
	a.env.endpoint(gidOf(1), zeroPair)
	b := startRig(t, p, dir, nodes[1], pt)
	b.env.endpoint(gidOf(1), zeroPair)
	g := fwd(1, 1)
	a.dns.deliver(out(t, g))
	accept(t, b, g.GrantId)
	deadline := time.After(3 * time.Second)
	for {
		select {
		case m := <-a.dns.got:
			if m.Type == sock.TypeGrantSent {
				t.Fatal("an answer reached dns ahead of the run of its stream")
			}
			if m.Type != sock.TypePeerRun {
				continue
			}
			run, _ := b.dns.Run()
			if string(m.PeerRun.Node) != string(nodes[1].id[:]) || string(m.PeerRun.Run) != string(run[:]) {
				t.Fatalf("peer_run %x %x", m.PeerRun.Node, m.PeerRun.Run)
			}
			a.dns.next(t, sock.TypeGrantSent)
			return
		case <-deadline:
			t.Fatal("no peer_run")
		}
	}
}

// A restart of the peer's dns is told with no forward waiting: the stream is kept open from the
// start, the server ends it at the new process, and the next one names that. A dns away, or back
// as the same process, ends nothing. It fails when the stream is not ended at a new run, when it
// is ended at the run it named, and when a node opens a stream only for a forward.
func TestARestartOfThePeersDNSIsToldWithoutAForward(t *testing.T) {
	_, _, _, a, b := pairOfTwo(t)
	first, _ := b.dns.Run()
	if r := toldRun(t, a.dns); string(r.Run) != string(first[:]) {
		t.Fatalf("the run of the first stream: %x", r.Run)
	}
	b.dns.connect(first) // the agent saw the same process connect again
	a.dns.none(t, sock.TypePeerRun, 2500*time.Millisecond)

	second := first
	second[0] ^= 0xff
	b.dns.connect(second)
	if r := toldRun(t, a.dns); string(r.Run) != string(second[:]) {
		t.Fatalf("the run after a restart: %x, want %x", r.Run, second)
	}
}

// A server with no dns connected yet names none, and the stream ends when one connects, so the
// sender never goes on without its run. It fails when such a stream stays open.
func TestAPeerWhoseDNSConnectsLaterIsNamedThen(t *testing.T) {
	p := newPKI(t)
	nodes := mkNodes(t, p, 2)
	pt := mkTable(5, nodes, nil, [2]int{0, 1})
	dir := newDir()
	a := startRig(t, p, dir, nodes[0], pt)
	b := startRig(t, p, dir, nodes[1], pt, func(c *Config) { c.DNS.(*fakeDNS).run = [16]byte{} })
	a.env.endpoint(gidOf(1), zeroPair)
	b.env.endpoint(gidOf(1), zeroPair)
	// With no header the sender counts the stream as a run of its own once it has an answer.
	g := fwd(1, 1)
	time.Sleep(1200 * time.Millisecond) // the stream that keepStream opens after its first failure
	a.dns.deliver(out(t, g))
	accept(t, b, g.GrantId)
	made := toldRun(t, a.dns)
	real := [16]byte{7}
	b.dns.connect(real)
	for {
		r := toldRun(t, a.dns)
		if string(r.Run) == string(made.Run) {
			continue
		}
		if string(r.Run) != string(real[:]) {
			t.Fatalf("the run once dns connected: %x", r.Run)
		}
		return
	}
}

// server is a PeerNode server that is not this code: the release before, or one that ends every
// stream at once. It listens for node n in dir.
type server struct {
	peerv1.UnimplementedPeerNodeServer
	streams atomic.Int32
	atOnce  atomic.Bool   // end each stream before anything is read
	end     chan struct{} // ends the open stream
}

func (s *server) Forward(stream grpc.BidiStreamingServer[peerv1.GrantForward, peerv1.GrantAck]) error {
	s.streams.Add(1)
	if s.atOnce.Load() {
		return status.Error(codes.Aborted, "ended")
	}
	got := make(chan *peerv1.GrantForward)
	go func() {
		for {
			g, err := stream.Recv()
			if err != nil {
				close(got)
				return
			}
			got <- g
		}
	}()
	for {
		select {
		case g, ok := <-got:
			if !ok {
				return nil
			}
			// No header of its own: gRPC sends one with the first answer.
			if err := stream.Send(&peerv1.GrantAck{GrantId: g.GrantId, Accepted: true}); err != nil {
				return err
			}
		case <-s.end:
			return status.Error(codes.Unavailable, "restarting")
		}
	}
}

func startServer(t *testing.T, dir *directory, n *tnode) *server {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{end: make(chan struct{})}
	g := grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"},
		Certificates: []tls.Certificate{n.cert}, ClientAuth: tls.RequireAnyClientCert})))
	peerv1.RegisterPeerNodeServer(g, s)
	go func() { _ = g.Serve(l) }()
	t.Cleanup(g.Stop)
	r := &rig{n: n}
	r.addr.Store(l.Addr().(*net.TCPAddr))
	dir.add(r)
	return s
}

// The release before names no run: its forwards are taken as before, and each stream to it counts
// as a run of its own, told before its first answer, so that what ends a stream is noticed. It
// fails when such a stream is given no run, and when two get the same one.
func TestEachStreamToTheReleaseBeforeIsItsOwnRun(t *testing.T) {
	p := newPKI(t)
	nodes := mkNodes(t, p, 2)
	pt := mkTable(5, nodes, nil, [2]int{0, 1})
	dir := newDir()
	old := startServer(t, dir, nodes[1])
	a := startRig(t, p, dir, nodes[0], pt)
	a.env.endpoint(gidOf(1), zeroPair)
	var runs [2]string
	for i := range runs {
		a.dns.deliver(out(t, fwd(byte(i+1), 1)))
		runs[i] = string(toldRun(t, a.dns).Run)
		if r := a.dns.next(t, sock.TypeGrantSent).GrantSent.Result; r != sock.GrantAccepted {
			t.Fatalf("forward %d to the release before: %s", i+1, r)
		}
		old.end <- struct{}{}
		// The reader has returned once the connection is gone.
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			a.p.omu.Lock()
			gone := a.p.cur == nil
			a.p.omu.Unlock()
			if gone {
				break
			}
			if time.Now().After(deadline) {
				t.Fatal("the ended stream is still the current one")
			}
		}
	}
	if runs[0] == runs[1] {
		t.Fatalf("two streams, one run: %x", runs[0])
	}
}

// A node that knows no header, the release before, goes on after its stream is ended: it opens
// another and its forward is taken. It fails when a new dns process costs more than that stream.
func TestTheReleaseBeforeGoesOnAfterItsStreamEnds(t *testing.T) {
	_, _, _, a, b := pairOfTwo(t)
	cl := rawClient(t, a, b) // reads no header, like the release before
	b.dns.connect([16]byte{9})
	ended := make(chan error, 1)
	go func() {
		_, err := cl.st.Recv()
		ended <- err
	}()
	select {
	case err := <-ended:
		if status.Code(err) != codes.Aborted {
			t.Fatalf("the stream ended with %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the stream of the old run is still open")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	st, err := cl.client.Forward(ctx)
	if err != nil {
		t.Fatal(err)
	}
	g := fwd(3, 1)
	if err := st.Send(g); err != nil {
		t.Fatal(err)
	}
	accept(t, b, g.GrantId)
	if ack, err := st.Recv(); err != nil || !ack.Accepted {
		t.Fatalf("the next stream: %v %v", ack, err)
	}
}

// A server that ends every stream at once is dialled at 1 s, 2 s, 4 s: the pace of a peer that
// cannot be reached, not one that starts over at each dial that works. A forward dials at once
// after one short stream, as after a restart of the peer's dns; after two in a row forwards are
// unsent until the wait is over. A stream that lived 30 s starts the pace again. The part's clock
// is the test's. It fails when a dial that works resets the wait, when the wait holds the forward
// after one short stream, when forwards dial through it after two, and when a long stream does not
// reset it, the count of short streams included: the next short one is the first again.
func TestAServerThatEndsEveryStreamIsDialledAtAPace(t *testing.T) {
	p := newPKI(t)
	nodes := mkNodes(t, p, 2)
	pt := mkTable(5, nodes, nil, [2]int{0, 1})
	dir := newDir()
	s := startServer(t, dir, nodes[1])
	s.atOnce.Store(true)
	var skew atomic.Int64 // milliseconds
	base := time.Now()
	a := startRig(t, p, dir, nodes[0], pt, func(c *Config) {
		c.Now = func() time.Time { return base.Add(time.Duration(skew.Load()) * time.Millisecond) }
	})
	a.env.endpoint(gidOf(1), zeroPair)
	dialled := func(n int32, what string) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); s.streams.Load() < n; time.Sleep(10 * time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("%s: %d streams, want %d", what, s.streams.Load(), n)
			}
		}
		time.Sleep(200 * time.Millisecond) // ten ticks: nothing more comes while the clock stands
		if got := s.streams.Load(); got != n {
			t.Fatalf("%s: %d streams, want %d", what, got, n)
		}
	}
	// held is n forwards in a row, each reported unsent with nothing dialled for it.
	held := func(n byte, streams int32) {
		t.Helper()
		for i := range n {
			a.dns.deliver(out(t, fwd(10+i, 1)))
			if r := a.dns.next(t, sock.TypeGrantSent).GrantSent.Result; r != sock.GrantUnsent {
				t.Fatalf("a held forward: %s", r)
			}
		}
		dialled(streams, "forwards while the wait runs")
	}
	dialled(1, "at the start")
	a.dns.deliver(out(t, fwd(1, 1)))
	dialled(2, "a forward after one short stream")
	a.dns.next(t, sock.TypeGrantSent)
	held(5, 2)
	skew.Store(1000)
	dialled(2, "1 s after the second, before 2 s")
	skew.Store(2000)
	dialled(3, "2 s after the second")
	held(5, 3)
	skew.Store(5000)
	dialled(3, "3 s after the third, before 4 s")
	skew.Store(6000)
	dialled(4, "4 s after the third")
	// A stream that lives: the pace starts again.
	s.atOnce.Store(false)
	skew.Store(14_000)
	dialled(5, "after the wait")
	skew.Store(45_000)
	s.end <- struct{}{}
	dialled(5, "at the end of a long stream")
	skew.Store(46_000)
	dialled(6, "1 s after a long stream")
	// One short stream after the long one is the first in a row again: a forward dials at once.
	s.end <- struct{}{}
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		a.p.omu.Lock()
		gone := a.p.cur == nil
		a.p.omu.Unlock()
		if gone {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the ended stream is still the current one")
		}
	}
	a.dns.deliver(out(t, fwd(2, 1)))
	if r := a.dns.next(t, sock.TypeGrantSent).GrantSent.Result; r != sock.GrantAccepted {
		t.Fatalf("a forward after one short stream that followed a long one: %s", r)
	}
	dialled(7, "a forward after one short stream that followed a long one")
}

// A peer that was away for half a minute, as in an upgrade of the other node, leaves the stream's
// step at 30 s, and a dial that then works does not take it back. A forward has a wait of its own
// all the same: 2 s after two short streams, then 4, 8, 16 and 30 s, and no more than 30. The
// part's clock is the test's. It fails when the forward's wait is the stream's, when the forward
// dials with no wait, and when its wait does not grow or grows past 30 s.
func TestAForwardsWaitIsNotLengthenedByFailedDials(t *testing.T) {
	p := newPKI(t)
	nodes := mkNodes(t, p, 2)
	pt := mkTable(5, nodes, nil, [2]int{0, 1})
	dir := newDir()
	s := startServer(t, dir, nodes[1])
	s.atOnce.Store(true)
	var away atomic.Bool
	away.Store(true)
	var skew atomic.Int64 // nanoseconds
	base := time.Now()
	a := startRig(t, p, dir, nodes[0], pt, func(c *Config) {
		c.Now = func() time.Time { return base.Add(time.Duration(skew.Load())) }
		reach := c.Dial
		c.Dial = func(ctx context.Context, local, remote netip.Addr, port int) (net.Conn, error) {
			if away.Load() {
				return nil, net.ErrClosed
			}
			return reach(ctx, local, remote, port)
		}
	})
	a.env.endpoint(gidOf(1), zeroPair)
	// paced waits until the part's pace is the one named.
	paced := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(5 * time.Millisecond) {
			a.p.omu.Lock()
			done := ok()
			a.p.omu.Unlock()
			if done {
				return
			}
			if time.Now().After(deadline) {
				t.Fatal(what)
			}
		}
	}
	// Six dials of the kept stream fail, each at the end of the wait before it.
	for i, step := range []time.Duration{1, 2, 4, 8, 16, 30} {
		step *= time.Second
		paced(fmt.Sprintf("failed dial %d", i+1), func() bool { return a.p.openStep == step })
		if i == 5 {
			away.Store(false) // the peer is back, and ends each stream at once
		}
		skew.Add(int64(step))
	}
	paced("the first short stream", func() bool { return a.p.shorts == 1 && a.p.cur == nil })
	// sent delivers a new forward and returns what became of it.
	var gid byte
	sent := func() string {
		t.Helper()
		gid++
		a.dns.deliver(out(t, fwd(gid, 1)))
		for {
			if m := a.dns.next(t, sock.TypeGrantSent).GrantSent; m.GrantID[0] == gid {
				return m.Result
			}
		}
	}
	sent()
	// Each forward that is due dials, and its stream is the next short one.
	waits := []time.Duration{2, 4, 8, 16, 30, 30} // after the 2nd to the 7th short stream
	for i, wait := range waits {
		n, wait := i+2, wait*time.Second
		paced(fmt.Sprintf("short stream %d", n), func() bool { return a.p.shorts == n && a.p.cur == nil })
		// The kept stream is due 30 s on as well. Put it off, so that only a forward dials.
		a.p.omu.Lock()
		a.p.openAt = a.p.cfg.Now().Add(time.Hour)
		a.p.omu.Unlock()
		skew.Add(int64(wait - time.Millisecond))
		if r := sent(); r != sock.GrantUnsent || s.streams.Load() != int32(n) {
			t.Fatalf("a forward just before %v after short stream %d: %s, %d streams", wait, n, r, s.streams.Load())
		}
		skew.Add(int64(time.Millisecond))
		if i < len(waits)-1 {
			sent()
			continue
		}
		s.atOnce.Store(false)
		// The forward is written to the new stream; the peer's answer is what says it went out.
		if r := sent(); r != sock.GrantAccepted {
			t.Fatalf("a forward %v after short stream %d: %s", wait, n, r)
		}
	}
}

// A stream that was dropped but not yet paced holds the next dial's decision until its reader has
// returned, so the pace it sets is the one that is read. It fails when the decision does not wait.
func TestTheNextDialIsWeighedAfterTheEndedStreamIsPaced(t *testing.T) {
	reader := make(chan struct{})
	p := &Peer{reading: reader}
	read := make(chan time.Time, 1)
	go func() {
		if p.lockSettled(context.Background()) {
			read <- p.openAt
			p.omu.Unlock()
		}
	}()
	select {
	case <-read:
		t.Fatal("the pace was read while the reader of the ended stream still ran")
	case <-time.After(100 * time.Millisecond):
	}
	at := time.Now().Add(time.Hour)
	p.omu.Lock()
	p.openAt = at
	p.omu.Unlock()
	close(reader)
	select {
	case got := <-read:
		if !got.Equal(at) {
			t.Fatalf("the pace read: %v, want %v", got, at)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("still waiting after the reader returned")
	}
}
