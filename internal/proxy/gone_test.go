package proxy

// The client ends first (p4b-proxy 5.5 and 15.15, lane PROXYPLACES): a place is freed when the leg has
// been silent for Options.ClientGone, and the leg is reset. The figures the bound reads are Linux's
// TCP_INFO; here every socket the proxy holds counts its own bytes, so the tests run on any system, and a
// test can move one side's figure by itself. What Xray does with the reset is gone_xraylab_test.go's.

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// goneBound is the second of 5.5 made short.
const goneBound = 400 * time.Millisecond

// counted is a TCP socket that counts what it carried. SetLinger and CloseWrite are the socket's own.
type counted struct {
	*net.TCPConn
	n      atomic.Uint64
	extra  *atomic.Uint64 // what the test adds to the figure of this side
	broken atomic.Bool    // a read or write failed as after a reset: what TCP_INFO reads as closed
}

func (c *counted) note(err error) {
	if err != nil && err != io.EOF && !errors.Is(err, os.ErrDeadlineExceeded) && !errors.Is(err, net.ErrClosed) {
		c.broken.Store(true)
	}
}

func (c *counted) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	c.n.Add(uint64(n))
	c.note(err)
	return n, err
}

func (c *counted) Write(b []byte) (int, error) {
	n, err := c.TCPConn.Write(b)
	c.n.Add(uint64(n))
	c.note(err)
	return n, err
}

// ReadFrom and WriteTo keep io.Copy on Read and Write: the socket's own would pass the count by.
func (c *counted) ReadFrom(r io.Reader) (int64, error) { return io.Copy(struct{ io.Writer }{c}, r) }
func (c *counted) WriteTo(w io.Writer) (int64, error)  { return io.Copy(w, struct{ io.Reader }{c}) }

type countingSys struct {
	*fakeSys
	client, leg atomic.Uint64
}

func (s *countingSys) Moved(c net.Conn) (uint64, bool) {
	k, ok := c.(*counted)
	if !ok {
		return 0, false
	}
	return k.n.Load() + k.extra.Load(), true
}

func (s *countingSys) Gone(c net.Conn) bool {
	k, ok := c.(*counted)
	return ok && k.broken.Load()
}

type countedListener struct {
	net.Listener
	extra *atomic.Uint64
}

func (l countedListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &counted{TCPConn: c.(*net.TCPConn), extra: l.extra}, nil
}

func countedDial(dial func(context.Context) (net.Conn, error), extra *atomic.Uint64) func(context.Context) (net.Conn, error) {
	return func(ctx context.Context) (net.Conn, error) {
		c, err := dial(ctx)
		if err != nil {
			return nil, err
		}
		return &counted{TCPConn: c.(*net.TCPConn), extra: extra}, nil
	}
}

func goneRig(t *testing.T, bound time.Duration, firstByteMS uint32, mods ...func(*Options)) (*rig, *countingSys) {
	t.Helper()
	s := &countingSys{fakeSys: &fakeSys{}}
	r := newRig(t, func(o *Options) {
		o.ClientGone, o.Sys = bound, s
		listen, target, serve := o.Listen, o.DialTarget, o.DialServe
		o.Listen = func(a string) (net.Listener, error) {
			ln, err := listen(a)
			if err != nil {
				return nil, err
			}
			return countedListener{ln, &s.client}, nil
		}
		o.DialTarget = func(ctx context.Context, addr string) (net.Conn, error) {
			return countedDial(func(ctx context.Context) (net.Conn, error) { return target(ctx, addr) }, &s.leg)(ctx)
		}
		o.DialServe = countedDial(serve, &s.leg)
		for _, mod := range mods {
			mod(o)
		}
	})
	cfg := testConfig()
	cfg.DialFirstByteMS = firstByteMS
	r.handshake(cfg)
	return r, s
}

// heldTarget answers "hello", runs then, and reports how its read side ended: nil is a FIN, an error a
// reset.
func heldTarget(then func(c net.Conn)) (func(net.Conn, []byte), chan error) {
	ended := make(chan error, 8)
	return func(c net.Conn, _ []byte) {
		_, _ = c.Write([]byte("hello"))
		read := make(chan error, 1)
		go func() {
			_, err := io.Copy(io.Discard, c)
			read <- err
		}()
		if then != nil {
			then(c)
		}
		ended <- <-read
	}, ended
}

// opened sends a ClientHello to the proxy's 443, routes it to addr and reads the target's "hello".
func opened(t *testing.T, r *rig, addr string) *net.TCPConn {
	t.Helper()
	c := dialClient(t, r.addr(1))
	if _, err := c.Write(clientHello(t, "example.com")); err != nil {
		t.Fatal(err)
	}
	r.route(true, proxyVerdict(addr))
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got := make([]byte, 5)
	if _, err := io.ReadFull(c, got); err != nil || string(got) != "hello" {
		t.Fatalf("got %q, %v", got, err)
	}
	return c.(*net.TCPConn)
}

func (r *rig) closedFrame() *sock.LinkClosed {
	r.t.Helper()
	for range 50 {
		m := r.recv()
		if m.Type == sock.TLinkClosed {
			return m.Closed
		}
		if m.Type != sock.TLinkState {
			r.t.Fatalf("want closed, got %q", m.Type)
		}
	}
	r.t.Fatal("no closed frame")
	return nil
}

func wantReset(t *testing.T, ended chan error) {
	t.Helper()
	select {
	case err := <-ended:
		if err == nil {
			t.Fatal("the target's side saw a FIN, want a reset")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the leg never ended")
	}
}

// Mutations: no watch (the FIN alone goes to Xray); a plain close in place of the reset; the connection
// ended at the client's end with no wait.
func TestAGoneClientFreesItsPlaceWithinTheBound(t *testing.T) {
	t.Run("after a first byte", func(t *testing.T) {
		r, _ := goneRig(t, goneBound, 5000)
		behave, ended := heldTarget(nil)
		c := opened(t, r, newSocks(t, behave).addr())
		began := time.Now()
		_ = c.Close()
		wantReset(t, ended)
		if d := time.Since(began); d < goneBound || d > goneBound*5/4+time.Second {
			t.Fatalf("ended after %v, want the bound %v and at most a quarter more", d, goneBound)
		}
		waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
		if f := r.closedFrame(); len(f.IDs) != 1 || len(f.Pending) != 0 {
			t.Fatalf("closed %+v, want a plain close", f)
		}
	})
	// A request on port 80 that its target has not answered leaves a dial behind: 5.5 is unchanged.
	t.Run("with no byte", func(t *testing.T) {
		r, _ := goneRig(t, goneBound, 200)
		asked, ended := make(chan struct{}, 1), make(chan error, 1)
		silent := newSocks(t, func(c net.Conn, _ []byte) {
			asked <- struct{}{}
			_, err := io.Copy(io.Discard, c)
			ended <- err
		})
		c := sendTo(t, r.addr(0), checkGET)
		r.route(true, proxyVerdict(silent.addr()))
		select {
		case <-asked:
		case <-time.After(3 * time.Second):
			t.Fatal("the target was not asked")
		}
		_ = c.Close()
		wantReset(t, ended)
		waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
		if f := r.closedFrame(); len(f.Pending) != 1 || len(f.IDs) != 0 {
			t.Fatalf("closed %+v, want a pending dial", f)
		}
	})
}

// The end of a download reaches the proxy late: Xray waits its uplinkOnly of 1 s after the exit has
// ended, and an exit whose server is an Xray may have waited its own 1 s before that. The target
// here ends its side 2 s after its last byte, and the bound is the default one.
//
// Mutation it catches: a watch that does not outlast both waits.
func TestTheWatchOutlastsTheExitsOwnEnd(t *testing.T) {
	r, _ := goneRig(t, 0, 5000)
	behave, ended := heldTarget(func(c net.Conn) {
		time.Sleep(2 * time.Second)
		_ = c.(*net.TCPConn).CloseWrite()
	})
	c := opened(t, r, newSocks(t, behave).addr())
	_ = c.CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	if rest, err := io.ReadAll(c); err != nil || len(rest) != 0 {
		t.Fatalf("%d more bytes, %v; want the end of the download", len(rest), err)
	}
	wantReset(t, ended)
	waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
}

// The parts are half the bound apart, so some looks of the watch find nothing new.
// Mutation: the bound counted from the client's end and not from the last byte.
func TestAHalfClosedDownloadKeepsItsPlaceWhileBytesMove(t *testing.T) {
	const parts, bound = 8, time.Second
	r, _ := goneRig(t, bound, 5000)
	var sent atomic.Bool
	early := make(chan bool, 1)
	ended := make(chan error, 1)
	target := newSocks(t, func(c net.Conn, _ []byte) {
		_, _ = c.Write([]byte("hello"))
		go func() {
			// A FIN or a reset before the last part was sent ends this read early.
			_, err := io.Copy(io.Discard, c)
			early <- !sent.Load()
			ended <- err
		}()
		for range parts {
			time.Sleep(bound / 2)
			if _, err := c.Write([]byte{'x'}); err != nil {
				break
			}
		}
		sent.Store(true)
		_ = c.(*net.TCPConn).CloseWrite()
		time.Sleep(5 * time.Second)
	})
	c := opened(t, r, target.addr())
	_ = c.CloseWrite()
	got := make([]byte, parts/2)
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatalf("the download stopped: %v", err)
	}
	if r.p.Open() != 1 {
		t.Fatalf("%d open with half of the download still to come", r.p.Open())
	}
	rest, err := io.ReadAll(c)
	if err != nil || len(rest) != parts-parts/2 {
		t.Fatalf("%d more bytes, %v; want %d", len(rest), err, parts-parts/2)
	}
	select {
	case tooSoon := <-early:
		if tooSoon {
			t.Fatal("the target saw the client's end while the download still flowed")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the leg never ended")
	}
	waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
}

// A client that is gone while bytes flow answers them with a reset: it is ended at the first write that
// fails, long before the download is over.
func TestAGoneClientThatIsStillSentBytesIsEndedAtOnce(t *testing.T) {
	r, _ := goneRig(t, goneBound, 5000)
	behave, ended := heldTarget(func(c net.Conn) {
		for range 600 {
			time.Sleep(50 * time.Millisecond)
			if _, err := c.Write([]byte{'x'}); err != nil {
				return
			}
		}
	})
	c := opened(t, r, newSocks(t, behave).addr())
	_ = c.Close()
	waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
	// The end of the leg is a reset or, where the target's write met it first, the write's error.
	select {
	case <-ended:
	case <-time.After(3 * time.Second):
		t.Fatal("the leg never ended")
	}
}

func TestAHalfCloseWithAnAnswerInsideTheBoundIsWhole(t *testing.T) {
	r, _ := goneRig(t, 4*goneBound, 5000)
	behave, _ := heldTarget(func(c net.Conn) {
		time.Sleep(goneBound)
		_, _ = c.Write([]byte("answer"))
		_ = c.(*net.TCPConn).CloseWrite()
	})
	c := opened(t, r, newSocks(t, behave).addr())
	_ = c.CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "answer" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// A download that the watch cuts is not to read as whole: with no length in the answer, a FIN
// would be its proper end.
// Mutation: the client's socket closed with a FIN when the watch ends the connection.
func TestAHalfClosedDownloadThatIsCutReadsAsAnError(t *testing.T) {
	r, _ := goneRig(t, goneBound, 5000)
	behave, ended := heldTarget(nil) // "hello", then silence with the connection open
	c := opened(t, r, newSocks(t, behave).addr())
	_ = c.CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	rest, err := io.ReadAll(c)
	var ne net.Error
	if err == nil {
		t.Fatalf("%d more bytes and then a clean end, want a reset", len(rest))
	}
	if errors.As(err, &ne) && ne.Timeout() {
		t.Fatal("the connection was not ended")
	}
	wantReset(t, ended)
}

// Mutation: a connection that half closed and never reads is kept (a download in no cap).
func TestAHalfCloseThatNeverReadsIsEnded(t *testing.T) {
	r, _ := goneRig(t, goneBound, 5000)
	behave, ended := heldTarget(func(c net.Conn) {
		chunk := make([]byte, 32<<10)
		for {
			if _, err := c.Write(chunk); err != nil {
				return
			}
		}
	})
	c := opened(t, r, newSocks(t, behave).addr())
	_ = c.CloseWrite()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatalf("the leg never ended, %d open", r.p.Open())
	}
	waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
}

// Mutation: the watch does not hear that the other direction has ended, so a target that closed first
// keeps its place for the bound.
func TestATargetThatEndsFirstWaitsForNoBound(t *testing.T) {
	const long = 20 * time.Second
	finish := func(c net.Conn) { _ = c.(*net.TCPConn).CloseWrite() }
	t.Run("before the client", func(t *testing.T) {
		r, _ := goneRig(t, long, 5000)
		behave, ended := heldTarget(finish)
		c := opened(t, r, newSocks(t, behave).addr())
		if n, err := c.Read(make([]byte, 8)); n != 0 || err != io.EOF {
			t.Fatalf("read %d, %v", n, err)
		}
		_ = c.CloseWrite()
		waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
		wantReset(t, ended)
	})
	t.Run("after the client", func(t *testing.T) {
		r, _ := goneRig(t, long, 5000)
		behave, ended := heldTarget(func(c net.Conn) {
			time.Sleep(goneBound)
			finish(c)
		})
		c := opened(t, r, newSocks(t, behave).addr())
		_ = c.CloseWrite()
		waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
		wantReset(t, ended)
	})
}

// Mutations: the watch for both kinds; the watch on the client's socket alone; on the leg alone.
func TestTheSilenceIsOfBothSockets(t *testing.T) {
	for name, side := range map[string]func(*countingSys) *atomic.Uint64{
		"the leg moves":    func(s *countingSys) *atomic.Uint64 { return &s.leg },
		"the client moves": func(s *countingSys) *atomic.Uint64 { return &s.client },
	} {
		t.Run(name, func(t *testing.T) {
			r, s := goneRig(t, goneBound, 5000)
			behave, ended := heldTarget(nil)
			c := opened(t, r, newSocks(t, behave).addr())
			_ = c.CloseWrite()
			for range 24 {
				time.Sleep(goneBound / 8)
				side(s).Add(1)
			}
			if r.p.Open() != 1 {
				t.Fatalf("%d open while a figure moved", r.p.Open())
			}
			wantReset(t, ended)
		})
	}
}

func TestAClientThatEndsFirstStillSendsItsFINToTheBlockProcess(t *testing.T) {
	r, _ := goneRig(t, goneBound, 5000)
	ln := listenTCP(t)
	r.serveAddr = ln.Addr().String()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		// The frame and the recorded bytes, up to the client's FIN.
		if _, err := io.ReadAll(c); err != nil {
			return
		}
		time.Sleep(2 * goneBound) // a page that takes longer than the bound
		_, _ = c.Write([]byte("page"))
	}()
	c := dialClient(t, r.addr(1)).(*net.TCPConn)
	if _, err := c.Write(clientHello(t, "shop.ir")); err != nil {
		t.Fatal(err)
	}
	r.route(false, func(uint64) *sock.LinkVerdict {
		return &sock.LinkVerdict{Kind: sock.VerdictBlock, Endpoint: make([]byte, 16), Account: make([]byte, 16)}
	})
	_ = c.CloseWrite()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "page" {
		t.Fatalf("got %q, %v", got, err)
	}
}

// Off Linux no figure is read, so there is nothing to bound a silence by and the FIN passes on as before.
// Mutation: the bound started for a leg whose figures cannot be read.
func TestALegWithNoFiguresKeepsItsFIN(t *testing.T) {
	r := newRig(t, func(o *Options) { o.ClientGone = goneBound })
	r.handshake(testConfig())
	target := newSocks(t, func(c net.Conn, _ []byte) {
		_, _ = c.Write([]byte("hello"))
		if _, err := io.Copy(io.Discard, c); err != nil {
			return
		}
		time.Sleep(2 * goneBound)
		_, _ = c.Write([]byte("answer"))
	})
	c := opened(t, r, target.addr())
	_ = c.CloseWrite()
	got, err := io.ReadAll(c)
	if err != nil || string(got) != "answer" {
		t.Fatalf("got %q, %v", got, err)
	}
}
