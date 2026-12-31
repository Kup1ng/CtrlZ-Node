package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock/sockfake"
)

// frames collects what dns receives, so a test can look at a period of silence on
// the link. It reads with no time limit. On Recv the reader ended without a word
// after its 5 s limit of silence, and the proxy's `state` frames can come further
// apart than that: a late one found nobody reading, its write held the link's write
// lock, and the `closed` a test waited for never left. The reader ends when the link
// does.
func (r *rig) frames() <-chan *sock.LinkMsg {
	out := make(chan *sock.LinkMsg, 256)
	// The deadline of the last Recv stays on the connection until it is cleared.
	_ = r.dns.Conn.SetReadDeadline(time.Time{})
	go func() {
		for {
			m, err := r.dns.Codec.Read(r.dns.Conn)
			if err != nil {
				return
			}
			out <- m
		}
	}()
	return out
}

// A frame that follows a silence longer than the fake dns's limit for one Recv is
// still collected.
// Mutation: frames reading with Recv.
func TestFramesReadOnThroughASilence(t *testing.T) {
	r := newRig(t, nil)
	r.handshake(testConfig())
	r.dns.Timeout = 50 * time.Millisecond // the limit a reader on Recv would have
	got := r.frames()
	time.Sleep(300 * time.Millisecond)
	dialClient(t, r.addr(1)) // the proxy asks dns for the source of a new connection
	deadline := time.After(3 * time.Second)
	for {
		select {
		case m := <-got:
			if m.Type == sock.TLinkSource {
				return
			}
		case <-deadline:
			t.Fatal("the frame after the silence was not collected")
		}
	}
}

// The first bind that fails is said at once, with sock.ReasonBindDown, so dns does not
// hold Redirects for a proxy that cannot listen (p4b-proxy 4.4). The retries after it
// send no `state` of their own: the next frame goes out when `listening` changes, and
// every 10 s (2.1).
// Mutations: no `state` after the first failed bind; the mark is missing from it, or
// stays after the bind; `state` after every retry; no `state` after the retry that binds.
func TestABindRetrySendsStateOnlyWhenListeningChanges(t *testing.T) {
	var free atomic.Bool
	var tries atomic.Int64
	r := newRig(t, func(o *Options) {
		o.BindRetry = 10 * time.Millisecond
		listen := o.Listen
		o.Listen = func(addr string) (net.Listener, error) {
			tries.Add(1)
			if !free.Load() {
				return nil, errors.New("address not available")
			}
			return listen(addr)
		}
	})
	r.handshake(nil)
	got := r.frames()
	if err := r.dns.Send(&sock.LinkMsg{Type: sock.TLinkConfig, Config: testConfig()}); err != nil {
		t.Fatal(err)
	}
	marked := func(st *sock.LinkState) bool {
		return slices.ContainsFunc(st.Refused, func(r sock.Refusal) bool { return r.Reason == sock.ReasonBindDown })
	}
	select {
	case m := <-got:
		if m.Type != sock.TLinkState || m.State.Listening || !marked(m.State) {
			t.Fatalf("after the failed bind: %q frame %+v", m.Type, m.State)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dns was not told that the bind failed")
	}
	waitPoll(t, "the bind is tried again and again", func() bool { return tries.Load() >= 10 })
	select {
	case m := <-got:
		t.Fatalf("a %q frame from a retry that changed nothing", m.Type)
	case <-time.After(100 * time.Millisecond):
	}
	free.Store(true)
	select {
	case m := <-got:
		if m.Type != sock.TLinkState || !m.State.Listening || marked(m.State) {
			t.Fatalf("after the bind: %q frame %+v", m.Type, m.State)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("dns was not told that the proxy listens")
	}
}

// waitPoll waits up to 3 s for cond.
func waitPoll(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for i := 0; i < 300; i++ {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("never happened: %s", what)
}

// A connection that dns ends while it waits for the first byte of its first target
// goes to no later target and moves nowhere (5.2): dns was told it is closed, and a
// `moved` for it would hold a place for dial_hold.
func TestEndDuringTheFirstByteWaitDialsNothingMore(t *testing.T) {
	cfg := testConfig()
	cfg.DialFirstByteMS = 600
	r := newRig(t, nil)
	r.handshake(cfg)
	silent := newSocks(t, hangForever)
	live := newSocks(t, answerThenEcho)
	c := dialClient(t, r.addr(1))
	_, _ = c.Write(clientHello(t, "example.com"))
	lk := r.route(true, proxyVerdict(silent.addr(), live.addr()))
	waitPoll(t, "the first target got the hello", func() bool { return len(silent.requests()) == 1 })
	got := r.frames()
	if err := r.dns.Send(&sock.LinkMsg{Type: sock.TLinkEnd, End: &sock.LinkEnd{IDs: []uint64{lk.ID}}}); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
	closed := false
	deadline := time.After(1500 * time.Millisecond) // past the first-byte deadline
	for done := false; !done; {
		select {
		case m := <-got:
			switch m.Type {
			case sock.TLinkMoved:
				t.Fatalf("a moved frame for an ended connection: %+v", m.Moved)
			case sock.TLinkClosed:
				for _, p := range m.Closed.Pending {
					closed = closed || p.ID == lk.ID
				}
				for _, id := range m.Closed.IDs {
					closed = closed || id == lk.ID
				}
			}
		case <-deadline:
			done = true
		}
	}
	if !closed {
		t.Fatal("dns was not told the connection closed")
	}
	if n := len(live.requests()); n != 0 {
		t.Fatalf("the ended connection reached the next exit %d times", n)
	}
}

// bufConn records the buffer sizes set on it, as the unix socket of serve.sock
// would take them.
type bufConn struct {
	net.Conn
	read, write chan int
}

func (b *bufConn) SetReadBuffer(n int) error  { b.read <- n; return nil }
func (b *bufConn) SetWriteBuffer(n int) error { b.write <- n; return nil }

// The proxy's end of serve.sock holds 32 KiB buffers (10.2), as the block
// process's does, so a stalled page reader costs what the unit limits assume.
func TestServeSocketGets32KiBBuffers(t *testing.T) {
	read, write := make(chan int, 4), make(chan int, 4)
	var r *rig
	r = newRig(t, func(o *Options) {
		o.DialServe = func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			c, err := d.DialContext(ctx, "tcp", r.serveAddr)
			if err != nil {
				return nil, err
			}
			return &bufConn{Conn: c, read: read, write: write}, nil
		}
	})
	blk := listenTCP(t)
	r.serveAddr = blk.Addr().String()
	go func() {
		if sc, err := blk.Accept(); err == nil {
			defer sc.Close()
			_, _ = io.Copy(io.Discard, sc)
		}
	}()
	r.handshake(testConfig())
	c := dialClient(t, r.addr(1))
	_, _ = c.Write(clientHello(t, "example.com"))
	r.route(true, func(uint64) *sock.LinkVerdict {
		return &sock.LinkVerdict{Kind: sock.VerdictBlock, Endpoint: bytes.Repeat([]byte{1}, 16), Account: bytes.Repeat([]byte{2}, 16), PageHash: bytes.Repeat([]byte{3}, 32)}
	})
	for _, ch := range []chan int{read, write} {
		select {
		case n := <-ch:
			if n != 32<<10 {
				t.Fatalf("buffer %d, want 32 KiB", n)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("a buffer was not set")
		}
	}
}

// The idle rule of 5.4 also reaches a block-page connection: its far socket is a
// unix socket with no TCP_INFO, so the client socket alone is judged. Without that
// a client that sends its hello and goes silent holds a kind 2 place for the age cap.
func TestIdleBlockPageConnectionWithANonTCPFarSocketEnds(t *testing.T) {
	cfg := testConfig()
	cfg.IdleS = 1
	var r *rig
	r = newRig(t, func(o *Options) { o.Sweep = time.Hour })
	r.Sys.moved, r.Sys.waiting, r.Sys.mem = map[net.Conn]uint64{}, map[net.Conn]int{}, map[string]uint64{}
	blk := listenTCP(t)
	r.serveAddr = blk.Addr().String()
	go func() {
		if sc, err := blk.Accept(); err == nil {
			defer sc.Close()
			_, _ = io.Copy(io.Discard, sc)
		}
	}()
	r.handshake(cfg)
	c := dialClient(t, r.addr(1))
	_, _ = c.Write(clientHello(t, "example.com"))
	r.route(true, func(uint64) *sock.LinkVerdict {
		return &sock.LinkVerdict{Kind: sock.VerdictBlock, Endpoint: bytes.Repeat([]byte{1}, 16), Account: bytes.Repeat([]byte{2}, 16), PageHash: bytes.Repeat([]byte{3}, 32)}
	})
	waitPoll(t, "the connection holds a block socket", func() bool {
		s := r.p.snapshot()
		return len(s) == 1 && s[0].far() != nil
	})
	cn := r.p.snapshot()[0]
	// Only the client socket is known to the fake kernel: the far one is not TCP.
	r.Sys.mu.Lock()
	r.Sys.moved[cn.c] = 500
	r.Sys.mu.Unlock()
	now := time.Now()
	r.p.samplePass(now)
	if r.p.Open() != 1 {
		t.Fatal("ended at the first sample")
	}
	r.p.samplePass(now.Add(2 * time.Second))
	if r.p.Open() != 0 || r.p.refused[rIdle].Load() != 1 {
		t.Fatalf("open %d, idle %d", r.p.Open(), r.p.refused[rIdle].Load())
	}
	expectClosed(t, c)
}

// A hello over MaxSniff is refused with no lookup: the recorder stops the read at
// 16 KiB, so a source cannot make the proxy buffer more before dns has judged it.
func TestHelloOverTheSniffLimitIsRefused(t *testing.T) {
	r := newRig(t, nil)
	r.handshake(testConfig())
	c := dialClient(t, r.addr(1))
	r.answerSource(true)
	// A record header that promises 30,000 bytes, then more than the limit.
	big := append([]byte{22, 3, 1, 0x75, 0x30}, bytes.Repeat([]byte{1}, MaxSniff+1000)...)
	_, _ = c.Write(big)
	expectClosed(t, c)
	if r.p.refused[rSniff].Load() != 1 {
		t.Fatalf("sniff refusals %d", r.p.refused[rSniff].Load())
	}
}

// The read deadline is absolute from the first byte of waiting: a hello that is
// never finished, and one that trickles in a byte at a time, are both cut at the
// pool's time and neither holds its place longer (5.4).
func TestSlowHelloIsCutAtThePoolTime(t *testing.T) {
	for _, known := range []bool{true, false} {
		name := "main pool"
		if !known {
			name = "other pool"
		}
		t.Run(name, func(t *testing.T) {
			cfg := testConfig()
			cfg.MainSniffMS, cfg.OtherFirstMS = 400, 400
			r := newRig(t, nil)
			r.handshake(cfg)
			hello := clientHello(t, "example.com")
			c := dialClient(t, r.addr(1))
			r.answerSource(known)
			stop := make(chan struct{})
			t.Cleanup(func() { close(stop) })
			go func() {
				// One byte every 40 ms: the whole hello would take seconds.
				for _, b := range hello {
					select {
					case <-stop:
						return
					case <-time.After(40 * time.Millisecond):
					}
					if _, err := c.Write([]byte{b}); err != nil {
						return
					}
				}
			}()
			start := time.Now()
			expectClosed(t, c)
			if d := time.Since(start); d > 2*time.Second {
				t.Fatalf("held for %v", d)
			}
			if r.p.refused[rSniff].Load() != 1 {
				t.Fatalf("sniff refusals %d", r.p.refused[rSniff].Load())
			}
		})
	}
}

// A hello in two TLS records and several segments is read whole, its name is the
// one looked up, and the target gets exactly the bytes the client sent.
func TestHelloSplitOverRecordsAndSegments(t *testing.T) {
	r := newRig(t, nil)
	r.handshake(testConfig())
	live := newSocks(t, answerThenEcho)
	hello := clientHello(t, "example.com")
	payload := hello[5:]
	rec := func(p []byte) []byte {
		return append([]byte{22, hello[1], hello[2], byte(len(p) >> 8), byte(len(p))}, p...)
	}
	first, second := rec(payload[:30]), rec(payload[30:])
	sent := append(append([]byte(nil), first...), second...)
	c := dialClient(t, r.addr(1))
	go func() {
		// Cut inside the first header, inside the first payload and at the record end.
		for _, part := range [][]byte{sent[:3], sent[3:20], sent[20:len(first)], sent[len(first) : len(first)+4], sent[len(first)+4:]} {
			_, _ = c.Write(part)
			time.Sleep(30 * time.Millisecond)
		}
	}()
	lk := r.route(true, proxyVerdict(live.addr()))
	if want, _, _ := normalize("example.com"); !bytes.Equal(lk.Name, want) {
		t.Fatalf("looked up %q", lk.Name)
	}
	if got := readSome(t, c, 3*time.Second); string(got) != "hello" {
		t.Fatalf("got %q", got)
	}
	if reqs := live.requests(); len(reqs) != 1 || !bytes.Equal(reqs[0].data, sent) {
		t.Fatal("the target did not get the bytes the client sent")
	}
}

// The caps of lookups in flight, for one source and for the node (5.4): over a cap
// the connection is closed before any ask, and a place is free again once the
// verdict has come.
func TestLookupCaps(t *testing.T) {
	for _, tc := range []struct {
		name          string
		perSrc, perND uint32
	}{{"per source", 1, 64}, {"per node", 64, 1}} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.LookupPerSource, cfg.LookupNode = tc.perSrc, tc.perND
			r := newRig(t, nil)
			r.handshake(cfg)
			hello := clientHello(t, "example.com")
			c1 := dialClient(t, r.addr(1))
			_, _ = c1.Write(hello)
			id1 := r.answerSource(true)
			r.recvType(sock.TLinkLookup)

			c2 := dialClient(t, r.addr(1))
			_, _ = c2.Write(hello)
			r.answerSource(true)
			expectClosed(t, c2)
			if r.p.refused[rLookup].Load() != 1 {
				t.Fatalf("lookup refusals %d", r.p.refused[rLookup].Load())
			}

			// The verdict frees the place.
			r.verdict(&sock.LinkVerdict{ID: id1, Kind: sock.VerdictNone})
			expectClosed(t, c1)
			c3 := dialClient(t, r.addr(1))
			_, _ = c3.Write(hello)
			r.answerSource(true)
			r.recvType(sock.TLinkLookup)
		})
	}
}

// A link that drops while a lookup is in flight ends that connection with no byte,
// and the next link's open list does not name it: it never had a verdict.
func TestLinkDropDuringALookup(t *testing.T) {
	dns2, prox2 := sockfake.LinkPair()
	r := newRig(t, nil)
	r.more <- prox2.Conn
	r.handshake(testConfig())
	c := dialClient(t, r.addr(1))
	_, _ = c.Write(clientHello(t, "example.com"))
	r.answerSource(true)
	r.recvType(sock.TLinkLookup)
	r.dns.Close()
	expectClosed(t, c)
	r2 := &rig{t: t, dns: dns2, p: r.p, listeners: r.listeners}
	if items := r2.handshake(nil); len(items) != 0 {
		t.Fatalf("open list %+v", items)
	}
	dns2.Close()
}

// namesClosed says whether a `closed` frame lists id, in either of its lists.
func namesClosed(m *sock.LinkMsg, id uint64) bool {
	if m.Type != sock.TLinkClosed {
		return false
	}
	for _, x := range m.Closed.IDs {
		if x == id {
			return true
		}
	}
	for _, x := range m.Closed.Pending {
		if x.ID == id {
			return true
		}
	}
	return false
}

// toldClosed reports whether a `closed` for id arrives within d.
func toldClosed(got <-chan *sock.LinkMsg, id uint64, d time.Duration) bool {
	timeout := time.After(d)
	for {
		select {
		case m := <-got:
			if namesClosed(m, id) {
				return true
			}
		case <-timeout:
			return false
		}
	}
}

// A connection ended while its lookup is in flight is closed at once, but dns is
// told only once the verdict has come: dns charges the place just before it sends
// the verdict, and drops a `closed` for an id it does not know yet
// (NODE-PROXY-2). The verdict is not acted on: nothing is dialled.
// Mutations: the lookup cancelled with its connection; `closed` sent when the
// connection ends; setVerdict silent for an ended connection.
func TestEndDuringALookupReportsClosedAfterTheVerdict(t *testing.T) {
	for _, tc := range []struct {
		name string
		kind uint8
	}{{"proxy", sock.VerdictProxy}, {"block page", sock.VerdictBlock}, {"none", sock.VerdictNone}} {
		t.Run(tc.name, func(t *testing.T) {
			r := newRig(t, nil)
			r.handshake(testConfig())
			s := newSocks(t, answerThenEcho)
			c := dialClient(t, r.addr(1))
			_, _ = c.Write(clientHello(t, "example.com"))
			id := r.answerSource(true)
			r.recvType(sock.TLinkLookup)
			got := r.frames()
			if err := r.dns.Send(&sock.LinkMsg{Type: sock.TLinkEnd, End: &sock.LinkEnd{IDs: []uint64{id}}}); err != nil {
				t.Fatal(err)
			}
			expectClosed(t, c)
			if toldClosed(got, id, 300*time.Millisecond) {
				t.Fatal("dns was told of the close before it gave its verdict")
			}
			v := &sock.LinkVerdict{Kind: tc.kind}
			switch tc.kind {
			case sock.VerdictProxy:
				v = proxyVerdict(s.addr())(id)
			case sock.VerdictBlock:
				v.Endpoint, v.Account = bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)
			}
			v.ID = id
			r.verdict(v)
			charged := tc.kind != sock.VerdictNone
			wait := 3 * time.Second
			if !charged {
				wait = 300 * time.Millisecond // dns charged nothing, so there is nothing to tell
			}
			if told := toldClosed(got, id, wait); told != charged {
				t.Fatalf("closed told %v after a verdict of kind %d", told, tc.kind)
			}
			if len(s.requests()) != 0 || r.p.Open() != 0 {
				t.Fatal("a late verdict was acted on")
			}
		})
	}
}

// An evicted connection keeps its lookup slot until its verdict, because dns is
// still working on it (5.2 step 4).
// Mutation: the slot given back when the connection ends.
func TestAnEvictedConnectionKeepsItsLookupSlotUntilItsVerdict(t *testing.T) {
	cfg := testConfig()
	cfg.MainPerSource, cfg.LookupPerSource = 1, 1
	r := newRig(t, nil)
	r.handshake(cfg)
	hello := clientHello(t, "example.com")
	c1 := dialClient(t, r.addr(1))
	_, _ = c1.Write(hello)
	id1 := r.answerSource(true)
	r.recvType(sock.TLinkLookup)

	c2 := dialClient(t, r.addr(1))
	_, _ = c2.Write(hello)
	r.answerSource(true) // the second takes the one place of the pool
	expectClosed(t, c1)
	expectClosed(t, c2)
	if n := r.p.refused[rLookup].Load(); n != 1 {
		t.Fatalf("%d lookup refusals while the first is at dns", n)
	}
	// A lookup that ended with its connection gives its place back a moment after the eviction, which may be after the second
	// was refused: the count above is then right by luck. So the place is watched while no verdict has come.
	held := func() int {
		r.p.looks.mu.Lock()
		defer r.p.looks.mu.Unlock()
		return r.p.looks.n
	}
	for end := time.Now().Add(300 * time.Millisecond); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if held() != 1 {
			t.Fatal("the evicted connection gave its lookup slot back before the verdict")
		}
	}
	r.verdict(&sock.LinkVerdict{ID: id1, Kind: sock.VerdictNone})
	waitPoll(t, "the verdict frees the slot", func() bool { return held() == 0 })
}

// The time limit of a connection (its sniff time and 5 s) ends the client and not
// the lookup: a verdict that comes after it still gives the place back.
// Mutation: the lookup given up at the limit, with `closed` sent then.
func TestAVerdictAfterTheTimeLimitStillReportsTheClose(t *testing.T) {
	cfg := testConfig()
	cfg.MainSniffMS = 300
	r := newRig(t, nil)
	r.handshake(cfg)
	c := dialClient(t, r.addr(1))
	_, _ = c.Write(clientHello(t, "example.com"))
	id := r.answerSource(true)
	r.recvType(sock.TLinkLookup)
	got := r.frames()
	start := time.Now()
	_ = c.SetReadDeadline(start.Add(9 * time.Second))
	n, err := c.Read(make([]byte, 1))
	if ne, ok := err.(net.Error); n != 0 || err == nil || ok && ne.Timeout() {
		t.Fatalf("the connection outlived its limit: %d bytes, %v", n, err)
	}
	if d := time.Since(start); d < 4*time.Second {
		t.Fatalf("closed after %v, before its limit of 5.3 s", d)
	}
	if toldClosed(got, id, 300*time.Millisecond) {
		t.Fatal("dns was told of the close before it gave its verdict")
	}
	v := proxyVerdict("127.0.0.1:1")(id)
	v.ID = id
	r.verdict(v)
	if !toldClosed(got, id, 3*time.Second) {
		t.Fatal("dns was not told the connection closed")
	}
}

// A config that a link's reader decodes after the next session began is not applied:
// the listeners open only on the config of the link dns has judged the open list of.
func TestConfigOfAnOldLinkIsDropped(t *testing.T) {
	r := newRig(t, nil)
	r.handshake(testConfig())
	before := r.p.sweepConfig()
	old := *testConfig()
	old.MainNode = 1
	r.p.applyConfig(newLink(nil), &old)
	if r.p.sweepConfig() != before {
		t.Fatal("the config of another link was applied")
	}
}

// The recorder reads no byte past MaxSniff: a hello that needs more is refused with
// exactly the limit recorded, and not after buffering the rest of it.
func TestSniffTLSReadsNoMoreThanTheLimit(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	// A handshake message of 25,000 bytes in records of 16,000: it cannot be
	// complete inside the limit.
	msg := append([]byte{1, 0, 0x61, 0xa8}, bytes.Repeat([]byte{7}, 25000)...)
	var wire []byte
	for len(msg) > 0 {
		n := min(len(msg), 16000)
		wire = append(wire, 22, 3, 1, byte(n>>8), byte(n))
		wire = append(wire, msg[:n]...)
		msg = msg[n:]
	}
	go func() { _, _ = a.Write(wire) }()
	_, rec, _, err := sniffTLS(b, time.Now().Add(2*time.Second))
	if err == nil {
		t.Fatal("an oversize hello was accepted")
	}
	if len(rec) > MaxSniff {
		t.Fatalf("recorded %d bytes, limit %d", len(rec), MaxSniff)
	}
}
