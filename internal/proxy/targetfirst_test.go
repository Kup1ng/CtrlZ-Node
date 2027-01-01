package proxy

// The target ends first (p4b-proxy 5.5 and 15.15, lane PROXYANSWER): what it had sent reaches the
// client even when the client is still sending, and the place is freed within a bound. A leg whose
// writes fail or whose read ends in a reset is made here by a wrapper, so that the order of the two
// sides is the test's and the tests run on any system. What the kernel does with a real socket is
// targetfirst_linux_test.go's and the lab's headers case.

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// faultyLeg is the proxy's end of a target. Once deaf, its writes fail as to a peer that has
// closed; with resets, the target's end reads as a reset.
type faultyLeg struct {
	*net.TCPConn
	deaf   *atomic.Bool
	resets bool
}

func (c *faultyLeg) Write(b []byte) (int, error) {
	if c.deaf.Load() {
		return 0, &net.OpError{Op: "write", Net: "tcp", Err: syscall.EPIPE}
	}
	return c.TCPConn.Write(b)
}

func (c *faultyLeg) Read(b []byte) (int, error) {
	n, err := c.TCPConn.Read(b)
	if c.resets && err == io.EOF {
		err = &net.OpError{Op: "read", Net: "tcp", Err: syscall.ECONNRESET}
	}
	return n, err
}

// ReadFrom and WriteTo keep io.Copy on Read and Write.
func (c *faultyLeg) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{c}, r)
}
func (c *faultyLeg) WriteTo(w io.Writer) (int64, error) { return io.Copy(w, struct{ io.Reader }{c}) }

const (
	testAnswerWait = 2 * time.Second
	testDrainWait  = 2 * time.Second
)

// targetRig is a proxy whose block process is behave and whose legs are faultyLeg.
type targetRig struct {
	*rig
	deaf *atomic.Bool
}

// newTargetRig is a rig with the block process behave, which may make the legs deaf; nil for none.
func newTargetRig(t *testing.T, resets bool, mod func(*Options), behave func(c net.Conn, deaf *atomic.Bool)) *targetRig {
	t.Helper()
	tr := &targetRig{deaf: new(atomic.Bool)}
	deaf := tr.deaf
	tr.rig = newRig(t, func(o *Options) {
		o.AnswerWait, o.DrainWait = testAnswerWait, testDrainWait
		wrap := func(dial func(context.Context) (net.Conn, error)) func(context.Context) (net.Conn, error) {
			return func(ctx context.Context) (net.Conn, error) {
				c, err := dial(ctx)
				if err != nil {
					return nil, err
				}
				return &faultyLeg{TCPConn: c.(*net.TCPConn), deaf: deaf, resets: resets}, nil
			}
		}
		target := o.DialTarget
		o.DialTarget = func(ctx context.Context, addr string) (net.Conn, error) {
			return wrap(func(ctx context.Context) (net.Conn, error) { return target(ctx, addr) })(ctx)
		}
		o.DialServe = wrap(o.DialServe)
		if mod != nil {
			mod(o)
		}
	})
	if behave != nil {
		ln := listenTCP(t)
		tr.serveAddr = ln.Addr().String()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer c.Close()
					readHead(c)
					behave(c, deaf)
				}()
			}
		}()
	}
	tr.handshake(testConfig())
	return tr
}

// readHead reads the serve frame and the request's head, so that a close leaves nothing unread.
func readHead(c net.Conn) {
	var got []byte
	buf := make([]byte, 4096)
	for !strings.Contains(string(got), "\r\n\r\n") {
		n, err := c.Read(buf)
		got = append(got, buf[:n]...)
		if err != nil {
			return
		}
	}
}

const (
	upload = "POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1048576\r\n\r\n"
	refuse = "HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\n\r\n"
)

func blockVerdict(uint64) *sock.LinkVerdict {
	return &sock.LinkVerdict{Kind: sock.VerdictBlock, Endpoint: make([]byte, 16), Account: make([]byte, 16)}
}

// post sends the head of an upload on port 80 and routes it.
func post(t *testing.T, r *rig, mk func(uint64) *sock.LinkVerdict) *net.TCPConn {
	t.Helper()
	c := dialClient(t, r.addr(0)).(*net.TCPConn)
	if _, err := c.Write([]byte(upload)); err != nil {
		t.Fatal(err)
	}
	r.route(true, mk)
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	return c
}

func wantAnswer(t *testing.T, c net.Conn, want string) {
	t.Helper()
	got, err := io.ReadAll(c)
	if err != nil || string(got) != want {
		t.Fatalf("got %d bytes %q, %v; want the answer and its end", len(got), got, err)
	}
}

// keepsSending writes a little every 50 ms for d and says whether every write went through: a
// proxy that closed with the client's bytes unread answers them with a reset.
func keepsSending(t *testing.T, c net.Conn, d time.Duration) {
	t.Helper()
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if _, err := c.Write([]byte("more of the upload")); err != nil {
			t.Fatalf("the upload was reset after the answer: %v", err)
		}
	}
}

// The write toward the target fails before its answer has come: the case of a block process that
// took 16 KiB of a head and of a site that refuses an upload early.
// The answer here takes longer than a drain lasts, so only a proxy that waits for it passes it on.
// Mutations: the connection killed on a write error toward the target (no answer); the answer's
// side not waited for.
func TestAnAnswerSentBeforeTheUploadFailedReachesTheClient(t *testing.T) {
	const drain = 400 * time.Millisecond
	short := func(o *Options) { o.DrainWait = drain }
	answer := func(failed chan struct{}) func(net.Conn, *atomic.Bool) {
		return func(c net.Conn, deaf *atomic.Bool) {
			deaf.Store(true)
			close(failed)
			time.Sleep(2 * drain)
			_, _ = c.Write([]byte(refuse))
		}
	}
	check := func(t *testing.T, r *targetRig, c *net.TCPConn, failed chan struct{}) {
		select {
		case <-failed:
		case <-time.After(3 * time.Second):
			t.Fatal("the target was not asked")
		}
		if _, err := c.Write(make([]byte, 64<<10)); err != nil {
			t.Fatal(err)
		}
		wantAnswer(t, c, refuse)
		keepsSending(t, c, drain/4)
		_ = c.CloseWrite()
		waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
	}
	t.Run("block page", func(t *testing.T) {
		failed := make(chan struct{})
		tr := newTargetRig(t, false, short, answer(failed))
		check(t, tr, post(t, tr.rig, blockVerdict), failed)
	})
	t.Run("redirected site", func(t *testing.T) {
		failed := make(chan struct{})
		tr := newTargetRig(t, false, short, nil)
		behave, deaf := answer(failed), tr.deaf
		site := newSocks(t, func(c net.Conn, _ []byte) { behave(c, deaf) })
		check(t, tr, post(t, tr.rig, func(id uint64) *sock.LinkVerdict { return proxyVerdict(site.addr())(id) }), failed)
	})
}

// The other side of the same end: the read from the target fails with a reset after the answer,
// as on serve.sock when ctrlz-block closed with bytes unread.
// Mutations: the connection killed on a read error of the target after its answer; no drain.
func TestAResetAfterTheAnswerDoesNotTakeItAway(t *testing.T) {
	t.Run("block page", func(t *testing.T) {
		tr := newTargetRig(t, true, nil, func(c net.Conn, _ *atomic.Bool) { _, _ = c.Write([]byte(refuse)) })
		c := post(t, tr.rig, blockVerdict)
		wantAnswer(t, c, refuse)
		keepsSending(t, c, testDrainWait/4)
		_ = c.CloseWrite()
		waitPoll(t, "the place is free", func() bool { return tr.p.Open() == 0 })
	})
	t.Run("redirected site", func(t *testing.T) {
		tr := newTargetRig(t, true, nil, nil)
		site := newSocks(t, func(c net.Conn, _ []byte) { _, _ = c.Write([]byte(refuse)) })
		c := post(t, tr.rig, func(id uint64) *sock.LinkVerdict { return proxyVerdict(site.addr())(id) })
		wantAnswer(t, c, refuse)
		keepsSending(t, c, testDrainWait/4)
		_ = c.CloseWrite()
		waitPoll(t, "the place is free", func() bool { return tr.p.Open() == 0 })
	})
}

// p4b-proxy 10.2: a place of a block connection ends when ctrlz-block has ended it, also for a
// client that reads the page and never closes (the second lab run counted 1,832 of them).
// Mutations: a kind 2 connection kept until its client ends it; the close with the client's bytes
// unread and no drain.
func TestABlockPlaceEndsWhenCtrlzBlockHasEndedIt(t *testing.T) {
	const page = "HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\npage"
	tr := newTargetRig(t, false, nil, func(c net.Conn, _ *atomic.Bool) { _, _ = c.Write([]byte(page)) })
	c := post(t, tr.rig, blockVerdict)
	wantAnswer(t, c, page)
	began := time.Now()
	waitPoll(t, "the place is free", func() bool { return tr.p.Open() == 0 })
	if d := time.Since(began); d > testDrainWait+time.Second {
		t.Fatalf("the place was held %v after the page", d)
	}
	if f := tr.closedFrame(); len(f.IDs) != 1 || len(f.Pending) != 0 {
		t.Fatalf("closed %+v, want a plain close", f)
	}
}

// Mutations: no time for the drain; a time that each read of the drain starts again.
func TestAClientThatNeverStopsSendingIsEnded(t *testing.T) {
	const drain = 500 * time.Millisecond
	tr := newTargetRig(t, false, func(o *Options) { o.DrainWait = drain }, func(c net.Conn, _ *atomic.Bool) { _, _ = c.Write([]byte(refuse)) })
	c := post(t, tr.rig, blockVerdict)
	go func() {
		for {
			if _, err := c.Write(make([]byte, 4096)); err != nil {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()
	got := make([]byte, len(refuse))
	if _, err := io.ReadFull(c, got); err != nil || string(got) != refuse {
		t.Fatalf("got %q, %v", got, err)
	}
	if tr.p.Open() != 1 {
		t.Fatalf("%d open while the drain runs", tr.p.Open())
	}
	began := time.Now()
	waitPoll(t, "the place is free", func() bool { return tr.p.Open() == 0 })
	if d := time.Since(began); d > drain+1500*time.Millisecond {
		t.Fatalf("a client that kept sending held its place %v", d)
	}
}

// endless writes until it cannot, so that a client that does not read fills every buffer.
func endless(c net.Conn, _ *atomic.Bool) {
	chunk := make([]byte, 32<<10)
	for {
		if _, err := c.Write(chunk); err != nil {
			return
		}
	}
}

// stalls makes the proxy's end of every client one whose writes take nothing, as toward a client
// that does not read once the buffers are full. The kernel's buffers cannot stand in for it: how
// much they take, and how long a full one holds a write, is the system's.
func stalls(o *Options) {
	listen := o.Listen
	o.Listen = func(a string) (net.Listener, error) {
		ln, err := listen(a)
		return stalledListener{ln}, err
	}
}

type stalledListener struct{ net.Listener }

func (l stalledListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &stalledClient{TCPConn: c.(*net.TCPConn), changed: make(chan struct{}), closed: make(chan struct{})}, nil
}

// stalledClient holds a write until its write deadline or the close.
type stalledClient struct {
	*net.TCPConn
	mu      sync.Mutex
	end     time.Time
	changed chan struct{} // closed when end changes
	closed  chan struct{}
	once    sync.Once
}

func (c *stalledClient) SetWriteDeadline(end time.Time) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.end = end
	close(c.changed)
	c.changed = make(chan struct{})
	return nil
}

func (c *stalledClient) Write([]byte) (int, error) {
	for {
		c.mu.Lock()
		end, changed := c.end, c.changed
		c.mu.Unlock()
		var due <-chan time.Time
		if !end.IsZero() {
			d := time.Until(end)
			if d <= 0 {
				return 0, &net.OpError{Op: "write", Net: "tcp", Err: os.ErrDeadlineExceeded}
			}
			due = time.After(d)
		}
		select {
		case <-due:
		case <-changed:
		case <-c.closed:
			return 0, net.ErrClosed
		}
	}
}

func (c *stalledClient) ReadFrom(r io.Reader) (int64, error) {
	return io.Copy(struct{ io.Writer }{c}, r)
}
func (c *stalledClient) WriteTo(w io.Writer) (int64, error) {
	return io.Copy(w, struct{ io.Reader }{c})
}

func (c *stalledClient) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.TCPConn.Close()
}

// wantCut reads what is left and wants an error that is not the test's own time limit: a part of a
// body must not read as the whole of it.
func wantCut(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
	n, err := io.Copy(io.Discard, c)
	if err == nil {
		t.Fatalf("%d bytes and then a clean end, want a reset", n)
	}
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("the connection was not ended")
	}
}

// Mutations: no end of AnswerWait on the write to the client (held until the client reads); the
// cut answered with a FIN.
func TestAnAnswerThatCannotLeaveIsCutAtItsTime(t *testing.T) {
	const wait = 700 * time.Millisecond
	tr := newTargetRig(t, false, func(o *Options) { o.AnswerWait = wait; stalls(o) }, func(c net.Conn, deaf *atomic.Bool) {
		deaf.Store(true)
		endless(c, deaf)
	})
	c := post(t, tr.rig, blockVerdict)
	waitPoll(t, "the place is taken", func() bool { return tr.p.Open() == 1 })
	time.Sleep(200 * time.Millisecond) // the leg is deaf and the write to the client stands by now
	if _, err := c.Write([]byte("body")); err != nil {
		t.Fatal(err)
	}
	began := time.Now()
	waitPoll(t, "the place is free", func() bool { return tr.p.Open() == 0 })
	if d := time.Since(began); d > wait+1500*time.Millisecond {
		t.Fatalf("held %v after the write failed", d)
	}
	wantCut(t, c)
}

// ctrlz-block gives a connection 30 s; its end is behind what it sent, so the place has an end of
// its own for a reader that does not take the page, and for a block process that says nothing.
// Mutations: no write end toward the client (held while the client does not read); no read end
// toward ctrlz-block (held while it is silent); a FIN for the cut.
func TestABlockPlaceHasTheLifeOfCtrlzBlock(t *testing.T) {
	const life = 700 * time.Millisecond
	for name, tc := range map[string]struct {
		client func(*Options)
		block  func(net.Conn, *atomic.Bool)
	}{
		"a reader that does not read": {stalls, endless},
		"a silent block process": {func(*Options) {}, func(c net.Conn, _ *atomic.Bool) {
			_, _ = io.Copy(io.Discard, c)
		}},
	} {
		t.Run(name, func(t *testing.T) {
			tr := newTargetRig(t, false, func(o *Options) { o.BlockLife = life; tc.client(o) }, tc.block)
			c := post(t, tr.rig, blockVerdict)
			began := time.Now()
			waitPoll(t, "the place is taken", func() bool { return tr.p.Open() == 1 })
			waitPoll(t, "the place is free", func() bool { return tr.p.Open() == 0 })
			if d := time.Since(began); d < life/2 || d > life+1500*time.Millisecond {
				t.Fatalf("held %v, want the life %v", d, life)
			}
			wantCut(t, c)
		})
	}
}

// The default is the 30 s of ctrlz-block and the time for the last of its answer.
// Mutation: a life of its own, shorter than ctrlz-block's, or none.
func TestTheDefaultLifeOfABlockPlace(t *testing.T) {
	o := New(Options{}).o
	if o.BlockLife != sock.BlockConnTimeout+o.AnswerWait || o.AnswerWait != 2*time.Second || o.DrainWait != time.Second {
		t.Fatalf("life %v, answer %v, drain %v", o.BlockLife, o.AnswerWait, o.DrainWait)
	}
}

// A client that is gone is ended at once: there is nobody to give an answer to.
// Mutation: a read error of the client treated as a write error toward the target (the leg is then
// held for AnswerWait).
func TestAClientThatResetsIsEndedAtOnce(t *testing.T) {
	r, _ := goneRig(t, goneBound, 5000, func(o *Options) { o.AnswerWait = 20 * time.Second })
	behave, ended := heldTarget(nil)
	c := opened(t, r, newSocks(t, behave).addr())
	began := time.Now()
	_ = c.SetLinger(0)
	_ = c.Close()
	wantReset(t, ended)
	waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
	if d := time.Since(began); d > 2*time.Second {
		t.Fatalf("a client that reset was held %v", d)
	}
}

// A site that half closes may still take an upload: only ctrlz-block's end is the connection's.
// Mutation: the target's FIN ends a kind 1 connection too.
func TestAHalfClosedSiteStillTakesTheUpload(t *testing.T) {
	tr := newTargetRig(t, false, func(o *Options) { o.DrainWait = 200 * time.Millisecond }, nil)
	got := make(chan string, 1)
	site := newSocks(t, func(c net.Conn, _ []byte) {
		_, _ = c.Write([]byte(refuse))
		_ = c.(*net.TCPConn).CloseWrite()
		b, _ := io.ReadAll(c)
		got <- string(b)
	})
	c := post(t, tr.rig, func(id uint64) *sock.LinkVerdict { return proxyVerdict(site.addr())(id) })
	wantAnswer(t, c, refuse)
	time.Sleep(600 * time.Millisecond)
	if tr.p.Open() != 1 {
		t.Fatalf("%d open while the client still sends", tr.p.Open())
	}
	if _, err := c.Write([]byte("the rest")); err != nil {
		t.Fatal(err)
	}
	_ = c.CloseWrite()
	select {
	case b := <-got:
		if !strings.HasSuffix(b, "the rest") {
			t.Fatalf("the site got %q", b)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("the upload did not arrive")
	}
}

// A page that the kernel still holds for its client keeps its place: a socket closed with data
// queued stays in the kernel, charged to the unit and counted by no cap. The client has the life
// of the connection to take it, and is then reset.
//
// Mutations it catches: the place freed with data queued; kept past the client's taking it; kept
// past its life. That the end is a reset is queued_linux_test.go's: a FIN has gone before it here.
func TestABlockPlaceIsKeptWhileItsPageIsQueued(t *testing.T) {
	const page = "HTTP/1.1 403 Forbidden\r\nContent-Length: 4\r\n\r\npage"
	answer := func(c net.Conn, _ *atomic.Bool) { _, _ = c.Write([]byte(page)) }
	queued := func(r *rig, n int) {
		r.Sys.mu.Lock()
		r.Sys.queuedAll = n
		r.Sys.mu.Unlock()
	}
	t.Run("taken", func(t *testing.T) {
		tr := newTargetRig(t, false, nil, answer)
		queued(tr.rig, 4)
		c := post(t, tr.rig, blockVerdict)
		wantAnswer(t, c, page)
		time.Sleep(testDrainWait + 500*time.Millisecond)
		if n := tr.p.Open(); n != 1 {
			t.Fatalf("%d places with the page still queued, want 1", n)
		}
		queued(tr.rig, 0)
		waitPoll(t, "the place is free", func() bool { return tr.p.Open() == 0 })
	})
	t.Run("never taken", func(t *testing.T) {
		const life = 3 * time.Second
		tr := newTargetRig(t, false, func(o *Options) { o.BlockLife, o.DrainWait = life, 100*time.Millisecond }, answer)
		queued(tr.rig, 4)
		began := time.Now()
		// The client ends its side at once, which frees nothing.
		c := post(t, tr.rig, blockVerdict)
		_ = c.CloseWrite()
		waitPoll(t, "the place is taken", func() bool { return tr.p.Open() == 1 })
		time.Sleep(time.Second)
		if n := tr.p.Open(); n != 1 {
			t.Fatalf("%d places one second in, want 1", n)
		}
		waitPoll(t, "the place is free", func() bool { return tr.p.Open() == 0 })
		if d := time.Since(began); d < life/2 || d > life+1500*time.Millisecond {
			t.Fatalf("held %v, want the life %v", d, life)
		}
	})
}

// A redirected download whose site is done keeps its place while the client still has some of it
// to take, as long as the client takes it at the floor or above: a socket closed with data queued
// stays in the kernel under no cap, for as long as its client takes a segment now and then.
//
// Mutations it catches: no wait for a kind 1 connection; the place kept however little is taken;
// given up although the client takes it; its reset leg still counted as one in a slot.
func TestARedirectedDownloadKeepsItsPlaceWhileItIsTaken(t *testing.T) {
	const window = time.Second // a floor of 1 KiB
	queued := func(r *rig, n int) {
		r.Sys.mu.Lock()
		r.Sys.queuedAll = n
		r.Sys.mu.Unlock()
	}
	start := func(t *testing.T) *targetRig {
		tr := newTargetRig(t, false, func(o *Options) { o.TailWindow = window }, nil)
		site := newSocks(t, func(c net.Conn, _ []byte) { _, _ = c.Write([]byte(refuse)) })
		queued(tr.rig, 40_000)
		c := post(t, tr.rig, func(id uint64) *sock.LinkVerdict { return proxyVerdict(site.addr())(id) })
		wantAnswer(t, c, refuse)
		// The client ends its side, which frees nothing.
		_ = c.CloseWrite()
		return tr
	}
	t.Run("taken", func(t *testing.T) {
		tr := start(t)
		for left := 40_000; left > 0; left -= 1_000 {
			time.Sleep(100 * time.Millisecond)
			queued(tr.rig, left)
			if left == 10_000 {
				if n := tr.p.Open(); n != 1 {
					t.Fatalf("%d places while the client takes it, want 1", n)
				}
				// Its leg has been reset: closing it would free nothing in a slot (mem.go).
				for _, cn := range tr.p.snapshot() {
					if cn.hasLeg() {
						t.Error("a connection that only hands over its tail is taken for one with a leg")
					}
				}
			}
		}
		queued(tr.rig, 0)
		waitPoll(t, "the place is free", func() bool { return tr.p.Open() == 0 })
	})
	t.Run("not taken", func(t *testing.T) {
		tr := start(t)
		began := time.Now()
		time.Sleep(window / 2)
		if n := tr.p.Open(); n != 1 {
			t.Fatalf("%d places within the first window, want 1", n)
		}
		waitPoll(t, "the place is free", func() bool { return tr.p.Open() == 0 })
		if d := time.Since(began); d > 3*window {
			t.Fatalf("held %v with nothing taken", d)
		}
	})
}
