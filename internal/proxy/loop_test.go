package proxy

// The loop rule of p4b-proxy 5.6 (NODE-PROXY-1): against a fake exit that resolves
// every name to PROXY_IP and so dials the proxy back, and against clients that
// really repeat themselves. A silence of 500 ms stands for the 5 s of 12 where a
// loop is measured, so a held connection is given up after 1 s; the healthy cases
// keep the 5 s, so that a wrong hold shows as a wait that fails the test.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
)

// exitSource is the loopback address a fake exit dials from unless a test gives it
// another. The clients of the tests come from 127.0.0.1, as a client and an exit
// are two sources.
const exitSource = "127.0.0.2"

// grantTag is a verdict's tag as dns writes it, of a connection charged to the
// account. internal/grant makes it, so the offset the proxy reads at is proven.
func grantTag(t *testing.T, account byte) []byte {
	t.Helper()
	cs := grant.NewConns(grant.DefaultLimits(), nil, nil)
	src := netip.MustParseAddr("192.0.2.1")
	hit := grant.Hit{
		Name: "\x04loop\x07example\x00", Out: grant.Outcome{Kind: grant.KindRedirect, Location: 1}, EntrySrc: src,
		Holders:   []grant.Holder{{Endpoint: [16]byte{account, 0xee}, Account: [16]byte{account}}},
		Endpoints: 1, Accounts: 1,
	}
	cn, _, why := cs.AdmitAt(cs.Gen(), 1, src, hit, []string{"exit"}, "127.0.0.1:1")
	if why != "" {
		t.Fatalf("no connection to take a tag of: %s", why)
	}
	return cn.Tag(sock.MaxTag)
}

// verdictFor is verdictTo with the tag of an account.
func verdictFor(tag []byte, socks ...string) func(*sock.LinkLookup) *sock.LinkVerdict {
	return func(l *sock.LinkLookup) *sock.LinkVerdict {
		v := proxyVerdict(socks...)(l.ID)
		v.Tag = tag
		return v
	}
}

// answerAll plays dns for every connection that comes: each source is known and
// each lookup gets the verdict of mk. It returns when the link ends.
func (r *rig) answerAll(mk func(l *sock.LinkLookup) *sock.LinkVerdict) {
	r.dns.Timeout = time.Hour
	go func() {
		for {
			m, err := r.dns.Recv()
			if err != nil {
				return
			}
			var out *sock.LinkMsg
			switch m.Type {
			case sock.TLinkSource:
				out = &sock.LinkMsg{Type: sock.TLinkSourceKnown, SourceKnown: &sock.LinkSourceKnown{ID: m.Source.ID, Known: true}}
			case sock.TLinkLookup:
				v := mk(m.Lookup)
				v.ID = m.Lookup.ID
				out = &sock.LinkMsg{Type: sock.TLinkVerdict, Verdict: v}
			}
			if out != nil && r.dns.Send(out) != nil {
				return
			}
		}
	}()
}

// verdictTo is the kind 1 verdict of every lookup, with these targets.
func verdictTo(socks ...string) func(*sock.LinkLookup) *sock.LinkVerdict {
	return func(l *sock.LinkLookup) *sock.LinkVerdict { return proxyVerdict(socks...)(l.ID) }
}

// dialBack is a SOCKS inbound whose exit dials what the name resolves to for it,
// and carries the bytes both ways as they are.
type dialBack struct {
	ln    net.Listener
	dials atomic.Int64
	// to is where the name points for the n-th dial, counted from 1.
	to func(n int64) string
	// body, when set, is how many bytes behind a request's head the n-th dial is
	// given first, so that every hop of a loop records another length.
	body []int
	// from is the address it dials from; delay is how long after a CONNECT it does,
	// as an exit whose resolver is kept waiting.
	from  string
	delay time.Duration
}

func newDialBack(t *testing.T, to func(n int64) string) *dialBack {
	t.Helper()
	ln := listenTCP(t)
	x := &dialBack{ln: ln, to: to, from: exitSource}
	var mu sync.Mutex
	var open []net.Conn
	keep := func(c net.Conn) {
		mu.Lock()
		open = append(open, c)
		mu.Unlock()
	}
	t.Cleanup(func() {
		mu.Lock()
		defer mu.Unlock()
		for _, c := range open {
			_ = c.Close()
		}
	})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			keep(c)
			go x.serve(c, keep)
		}
	}()
	return x
}

func (x *dialBack) addr() string { return x.ln.Addr().String() }

func (x *dialBack) serve(c net.Conn, keep func(net.Conn)) {
	defer c.Close()
	br := bufio.NewReader(c)
	// The greeting and CONNECT of socksConnect: 05 01 00, 05 01 00 03, a name, a port.
	head := make([]byte, 8)
	if _, err := io.ReadFull(br, head); err != nil || head[0] != 5 || head[6] != 3 {
		return
	}
	if _, err := br.Discard(int(head[7]) + 2); err != nil {
		return
	}
	if _, err := c.Write([]byte{5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	n := x.dials.Add(1)
	time.Sleep(x.delay)
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(x.from)}}
	up, err := d.Dial("tcp", x.to(n))
	if err != nil {
		return
	}
	keep(up)
	defer up.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		if len(x.body) > 0 {
			if err := splitAfterHead(up, br, x.body[int(n-1)%len(x.body)]); err != nil {
				closeWrite(up)
				return
			}
		}
		_, _ = io.Copy(up, br)
		closeWrite(up)
	}()
	_, _ = io.Copy(c, up)
	closeWrite(c)
	<-done
}

// splitAfterHead forwards a request's head with k bytes behind it, and what else
// it has read only a moment later, so the next hop reads exactly the first part.
func splitAfterHead(dst io.Writer, src io.Reader, k int) error {
	var got []byte
	tmp := make([]byte, 4096)
	for {
		if i := bytes.Index(got, []byte("\r\n\r\n")); i >= 0 && len(got) >= i+4+k {
			if _, err := dst.Write(got[:i+4+k]); err != nil {
				return err
			}
			time.Sleep(100 * time.Millisecond)
			_, err := dst.Write(got[i+4+k:])
			return err
		}
		n, err := src.Read(tmp)
		got = append(got, tmp[:n]...)
		if err != nil {
			_, _ = dst.Write(got)
			return err
		}
	}
}

func dialFrom(t *testing.T, ip, addr string) net.Conn {
	t.Helper()
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(ip)}}
	c, err := d.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// expectClosedWithin is expectClosed for a chain that takes longer to fold.
func expectClosedWithin(t *testing.T, c net.Conn, d time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(d))
	n, err := c.Read(make([]byte, 64))
	var ne net.Error
	if n != 0 || err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("want a closed connection, got %d bytes, err %v", n, err)
	}
}

// waitEmpty waits until no connection is left and the detector holds nothing.
func waitEmpty(t *testing.T, p *Proxy) {
	t.Helper()
	waitPoll(t, "every connection ended and left the detector", func() bool {
		w, h := p.loops.size()
		p.mu.Lock()
		defer p.mu.Unlock()
		return w == 0 && h == 0 && len(p.conns) == 0
	})
}

func waitLoops(t *testing.T, p *Proxy, waiting, held int) {
	t.Helper()
	waitPoll(t, strconv.Itoa(waiting)+" waiting and "+strconv.Itoa(held)+" held", func() bool {
		w, h := p.loops.size()
		return w == waiting && h == held
	})
}

func loopRig(t *testing.T, firstByteMS uint32) *rig {
	t.Helper()
	cfg := testConfig()
	cfg.DialFirstByteMS = firstByteMS
	cfg.LookupPerSource = 512
	r := newRig(t, nil)
	r.handshake(cfg)
	return r
}

// A ClientHello that comes back is held and then closed: the exit is dialled once.
// Mutations: no loop rule (the chain grows without end); a limit of 2 for a hello.
func TestATLSLoopEndsAtTheSecondArrival(t *testing.T) {
	r := loopRig(t, 500)
	x := newDialBack(t, func(int64) string { return r.addr(1) })
	r.answerAll(verdictTo(x.addr()))
	c := dialClient(t, r.addr(1))
	if _, err := c.Write(clientHello(t, "loop.example")); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
	waitPoll(t, "the second arrival is closed as a loop", func() bool { return r.p.refused[rLoop].Load() == 1 })
	waitEmpty(t, r.p)
	time.Sleep(200 * time.Millisecond)
	if n := x.dials.Load(); n != 1 {
		t.Fatalf("the exit was dialled %d times, want 1", n)
	}
}

// A request with a body keeps its first target and has no first-byte wait, so only
// the rule bounds its loop: one dial for the client and four for the exit's
// address. Every hop records another length behind the head.
// Mutations: a hash of all the recorded bytes (the hops differ and the chain goes
// on); the limit off by one; a request with a body left out of the rule.
func TestAPOSTLoopEndsAtTheFifthArrivalFromTheExit(t *testing.T) {
	r := loopRig(t, 500)
	x := newDialBack(t, func(int64) string { return r.addr(0) })
	x.body = []int{1, 40, 7, 90, 13, 60, 3, 25}
	r.answerAll(verdictTo(x.addr()))
	c := dialClient(t, r.addr(0))
	if _, err := c.Write([]byte("POST /up HTTP/1.1\r\nHost: loop.example\r\nContent-Length: 1048576\r\n\r\n" + strings.Repeat("a", 300))); err != nil {
		t.Fatal(err)
	}
	go func() {
		for i := 0; i < 20; i++ {
			time.Sleep(30 * time.Millisecond)
			if _, err := c.Write(bytes.Repeat([]byte{'b'}, 10+i)); err != nil {
				return
			}
		}
	}()
	expectClosed(t, c)
	waitPoll(t, "one arrival is closed as a loop", func() bool { return r.p.refused[rLoop].Load() == 1 })
	_ = c.Close()
	waitEmpty(t, r.p)
	if n := x.dials.Load(); n != 5 {
		t.Fatalf("the exit was dialled %d times, want 5", n)
	}
}

// A silent GET stays with its target on port 80 (5.2 step 6), so a loop of them does
// not branch: the first five hops dial the first target once each, the sixth is held
// and closed, and the chain folds from there. Every hop's target ended its leg, so
// nothing is left in the detector.
// Mutations: the silence rule for both ports (the other targets are dialled); a late
// end that moves on (the chain becomes a tree); an entry left behind by the late end.
func TestAGETLoopStaysBoundedWithOneDialAHop(t *testing.T) {
	r := loopRig(t, 500)
	var xs []*dialBack
	var socks []string
	for i := 0; i < 3; i++ {
		x := newDialBack(t, func(int64) string { return r.addr(0) })
		xs, socks = append(xs, x), append(socks, x.addr())
	}
	r.answerAll(verdictTo(socks...))
	dials := func() (n int64) {
		for _, x := range xs {
			n += x.dials.Load()
		}
		return n
	}
	c := dialClient(t, r.addr(0))
	if _, err := c.Write([]byte("GET / HTTP/1.1\r\nHost: loop.example\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
	waitEmpty(t, r.p)
	n := dials()
	if first := xs[0].dials.Load(); n != 5 || first != 5 {
		t.Fatalf("%d dials, %d of them at the first target: want one for each of the first five hops", n, first)
	}
	time.Sleep(1500 * time.Millisecond)
	if m := dials(); m != n {
		t.Fatalf("the loop went on: %d dials, then %d", n, m)
	}
	r.p.loops.mu.Lock()
	defer r.p.loops.mu.Unlock()
	if len(r.p.loops.kept) != 0 {
		t.Fatalf("%d records kept of hops whose targets ended their legs", len(r.p.loops.kept))
	}
}

// The name points at PROXY_IP for five dials and at a real server after them: the
// server is never reached, although it answers a client that asks it itself.
// Mutation: a held connection dials when its time is over instead of closing.
func TestALoopNeverReachesAServerBehindItsSixthHop(t *testing.T) {
	r := loopRig(t, 500)
	var hits atomic.Int64
	server := listenTCP(t)
	go func() {
		for {
			c, err := server.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				if _, err := c.Read(make([]byte, 4096)); err != nil {
					return
				}
				hits.Add(1)
				_, _ = c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"))
			}()
		}
	}()
	x := newDialBack(t, func(n int64) string {
		if n <= 5 {
			return r.addr(0)
		}
		return server.Addr().String()
	})
	r.answerAll(verdictTo(x.addr()))
	req := []byte("POST /up HTTP/1.1\r\nHost: loop.example\r\nContent-Length: 3\r\n\r\nabc")
	c := dialClient(t, r.addr(0))
	if _, err := c.Write(req); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
	_ = c.Close()
	waitEmpty(t, r.p)
	if n, h := x.dials.Load(), hits.Load(); n != 5 || h != 0 {
		t.Fatalf("%d dials and %d requests at the server, want 5 and 0", n, h)
	}
	direct := dialClient(t, server.Addr().String())
	if _, err := direct.Write(req); err != nil {
		t.Fatal(err)
	}
	if got := readSome(t, direct, 3*time.Second); !strings.HasSuffix(string(got), "ok") {
		t.Fatalf("the server itself answered %q", got)
	}
}

// slowSite is a target that answers 300 ms after it has the first bytes and then
// holds the connection.
func slowSite(c net.Conn, _ []byte) {
	time.Sleep(300 * time.Millisecond)
	_, _ = c.Write([]byte("ok"))
	_, _ = io.Copy(io.Discard, c)
}

// silentSite is a target that never answers. It ends when the proxy ends the leg.
func silentSite(c net.Conn, _ []byte) { _, _ = io.Copy(io.Discard, c) }

func wantOK(t *testing.T, c net.Conn) {
	t.Helper()
	if got := readSome(t, c, 4*time.Second); string(got) != "ok" {
		t.Fatalf("got %q, want the site's answer", got)
	}
}

// Clients that send the same first bytes while the earlier ones still wait are
// held for one answer time and then all answered; none is refused.
// Mutations: close at once instead of holding; a held one that also waits for
// those let go with it or after it (they then go one answer at a time and the
// last ones run out of time).
func TestClientsThatRepeatThemselvesAreAnswered(t *testing.T) {
	get := []byte("GET /check HTTP/1.1\r\nHost: example.com\r\n\r\n")
	for _, tc := range []struct {
		name  string
		port  int
		first []byte
		n     int
	}{
		{"one hello on two connections", 1, nil, 2},
		{"one hello on fifty", 1, nil, 50},
		{"two hundred equal GETs", 0, get, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := loopRig(t, 5000)
			site := newSocks(t, slowSite)
			r.answerAll(verdictTo(site.addr()))
			first := tc.first
			if first == nil {
				first = clientHello(t, "example.com")
			}
			var cs []net.Conn
			for i := 0; i < tc.n; i++ {
				c := dialClient(t, r.addr(tc.port))
				if _, err := c.Write(first); err != nil {
					t.Fatal(err)
				}
				cs = append(cs, c)
			}
			for _, c := range cs {
				wantOK(t, c)
			}
			if n := r.p.refused[rLoop].Load(); n != 0 {
				t.Fatalf("%d refused as a loop", n)
			}
			if w, h := r.p.loops.size(); w != 0 || h != 0 {
				t.Fatalf("%d waiting and %d held after every answer", w, h)
			}
		})
	}
}

// A tool that gives up its first connection and sends the same hello again is
// answered: the proxy does not read from a client that waits for its first byte,
// so the first one still gets it.
// Mutation: close the second at once.
func TestASecondHelloAfterTheFirstClientGaveUpIsAnswered(t *testing.T) {
	r := loopRig(t, 5000)
	site := newSocks(t, slowSite)
	r.answerAll(verdictTo(site.addr()))
	hello := clientHello(t, "example.com")
	c1 := dialClient(t, r.addr(1))
	_, _ = c1.Write(hello)
	waitLoops(t, r.p, 1, 0)
	c2 := dialClient(t, r.addr(1))
	_, _ = c2.Write(hello)
	waitLoops(t, r.p, 1, 1)
	_ = c1.Close()
	wantOK(t, c2)
}

// A connection that has had its byte is out of the detector although it is open.
// Mutation: a connection leaves the detector only when it ends.
func TestAnAnsweredConnectionThatStaysOpenHoldsNobody(t *testing.T) {
	r := loopRig(t, 5000)
	site := newSocks(t, answerThenEcho)
	r.answerAll(verdictTo(site.addr()))
	hello := clientHello(t, "example.com")
	for i := 0; i < 2; i++ {
		c := dialClient(t, r.addr(1))
		_, _ = c.Write(hello)
		if got := readSome(t, c, 4*time.Second); string(got) != "hello" {
			t.Fatalf("connection %d got %q", i+1, got)
		}
	}
	if r.p.Open() != 2 {
		t.Fatalf("%d open", r.p.Open())
	}
}

// Equal requests of one address that get no answer hold nobody at another.
// Mutation: the source is not part of what is compared on port 80.
func TestEqualRequestsOfTwoAddressesDoNotWaitForEachOther(t *testing.T) {
	r := loopRig(t, 5000)
	silent, site := newSocks(t, silentSite), newSocks(t, slowSite)
	r.answerAll(func(l *sock.LinkLookup) *sock.LinkVerdict {
		if a, _ := netip.AddrFromSlice(l.Source); a.Unmap() == netip.MustParseAddr("127.0.0.3") {
			return proxyVerdict(silent.addr())(l.ID)
		}
		return proxyVerdict(site.addr())(l.ID)
	})
	get := []byte("GET /check HTTP/1.1\r\nHost: example.com\r\n\r\n")
	for i := 0; i < 10; i++ {
		c := dialFrom(t, "127.0.0.3", r.addr(0))
		_, _ = c.Write(get)
	}
	waitLoops(t, r.p, 4, 6)
	c := dialClient(t, r.addr(0))
	_, _ = c.Write(get)
	wantOK(t, c)
	if _, h := r.p.loops.size(); h != 6 {
		t.Fatalf("%d held, want the six of the other address", h)
	}
}

// Requests with other bodies are not equal; with the same body the fifth waits.
// Mutation: requests with a body compared by their headers alone.
func TestRequestsWithOtherBodiesAreNotEqual(t *testing.T) {
	r := loopRig(t, 5000)
	silent := newSocks(t, silentSite)
	r.answerAll(verdictTo(silent.addr()))
	post := func(body string) {
		c := dialClient(t, r.addr(0))
		_, _ = c.Write([]byte("POST /poll HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\n\r\n" + body))
	}
	for _, b := range []string{"0", "1", "2", "3", "4"} {
		post(b)
	}
	waitLoops(t, r.p, 5, 0)
	for i := 0; i < 5; i++ {
		post("x")
	}
	waitLoops(t, r.p, 9, 1)
	waitPoll(t, "the nine that went in were sent", func() bool { return len(silent.requests()) == 9 })
}

// A held connection has a place in dns and is ended like any other. It dialled
// nothing, so its close is a plain `closed` and the place is free at once.
// Mutations: the held one counted as dialled; `end` not reaching the wait.
func TestAHeldConnectionIsEndedWithNoDialBehindIt(t *testing.T) {
	r := newRig(t, nil)
	r.handshake(testConfig())
	silent := newSocks(t, silentSite)
	hello := clientHello(t, "example.com")
	c1 := dialClient(t, r.addr(1))
	_, _ = c1.Write(hello)
	id1 := r.route(true, proxyVerdict(silent.addr())).ID
	waitLoops(t, r.p, 1, 0)
	c2 := dialClient(t, r.addr(1))
	_, _ = c2.Write(hello)
	id2 := r.route(true, proxyVerdict(silent.addr())).ID
	waitLoops(t, r.p, 1, 1)
	got := r.frames()
	end := func(id uint64) {
		if err := r.dns.Send(&sock.LinkMsg{Type: sock.TLinkEnd, End: &sock.LinkEnd{IDs: []uint64{id}}}); err != nil {
			t.Fatal(err)
		}
	}
	end(id2)
	expectClosed(t, c2)
	if plain, pending := closedOf(t, got, id2); !plain || pending {
		t.Fatalf("the held one: closed %v, pending %v", plain, pending)
	}
	waitLoops(t, r.p, 1, 0)
	// The fake target lists a request once the leg has been quiet for a moment.
	waitPoll(t, "the first connection's bytes are at the target", func() bool { return len(silent.requests()) == 1 })
	time.Sleep(300 * time.Millisecond)
	if n := len(silent.requests()); n != 1 {
		t.Fatalf("%d requests at the target: the held connection dialled", n)
	}
	end(id1)
	expectClosed(t, c1)
	if plain, pending := closedOf(t, got, id1); plain || !pending {
		t.Fatalf("the dialled one: closed %v, pending %v", plain, pending)
	}
	waitEmpty(t, r.p)
}

// closedOf waits for the `closed` that names id and says in which of its lists.
func closedOf(t *testing.T, got <-chan *sock.LinkMsg, id uint64) (plain, pending bool) {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for !plain && !pending {
		select {
		case m := <-got:
			if m.Type != sock.TLinkClosed {
				continue
			}
			for _, x := range m.Closed.IDs {
				plain = plain || x == id
			}
			for _, x := range m.Closed.Pending {
				pending = pending || x.ID == id
			}
		case <-deadline:
			t.Fatal("dns was not told the connection closed")
		}
	}
	return plain, pending
}

func entryFree(e *loopEntry) bool {
	if e.free == nil {
		return true
	}
	select {
	case <-e.free:
		return true
	default:
		return false
	}
}

// The counting of the rule. Mutations: a held one freed by the end of one it
// counted; a held one that counts an arrival after it; need off by one when more
// than the limit already wait.
func TestHeldEntriesWaitForThoseBeforeThem(t *testing.T) {
	l := newLoops()
	m := helloBytes([]byte("one"))
	a, b, c := l.enter(m), l.enter(m), l.enter(m)
	if !entryFree(a) || entryFree(b) || entryFree(c) {
		t.Fatal("only the first of one hello goes in")
	}
	l.answered(a, "")
	if !entryFree(b) || !entryFree(c) {
		t.Fatal("those that waited for the answered one must go together")
	}
	d := l.enter(m) // b and c wait now
	l.answered(b, "")
	if entryFree(d) {
		t.Fatal("let go with one of its two still unanswered")
	}
	l.leave(c) // an end with no byte
	if entryFree(d) {
		t.Fatal("let go by an end with no byte")
	}
	if !l.expire(d) || l.expire(d) {
		t.Fatal("a held one expires once")
	}
	if w, h := l.size(); w != 0 || h != 0 || len(l.sets) != 0 {
		t.Fatalf("%d waiting, %d held, %d sets left", w, h, len(l.sets))
	}

	get := requestBytes([]byte{127, 0, 0, 1}, nil, []byte("GET / HTTP/1.1\r\n\r\n"), nil)
	var in []*loopEntry
	for i := 0; i < 4; i++ {
		in = append(in, l.enter(get))
		if !entryFree(in[i]) {
			t.Fatalf("request %d of 4 was held", i+1)
		}
	}
	fifth := l.enter(get)
	if entryFree(fifth) {
		t.Fatal("the fifth equal request went in")
	}
	l.answered(in[2], "")
	if !entryFree(fifth) || l.expire(fifth) {
		t.Fatal("the fifth waits for one of the four, and cannot expire once it is in")
	}
	l.answered(in[2], "") // a second byte of the same one counts for nothing
	l.leave(in[2])
	if w, h := l.size(); w != 4 || h != 0 {
		t.Fatalf("%d waiting, %d held", w, h)
	}
}

// Two requests are equal when their source or their account is, their head is, and
// what came in behind the head agrees as far as both have it, in the first 256
// bytes.
func TestRequestsAreComparedOverTheShorterRest(t *testing.T) {
	src, acct, head := []byte{10, 0, 0, 1}, []byte{7}, []byte("POST / HTTP/1.1\r\nHost: a.example\r\n\r\n")
	of := func(after string) firstBytes { return requestBytes(src, acct, head, []byte(after)) }
	equal := func(a, b firstBytes) bool {
		return (a.keys[0] == b.keys[0] || a.keys[1] == b.keys[1]) && a.agrees(b)
	}
	for _, o := range []string{"abc", "abcdef", "ab", ""} {
		if !equal(of("abc"), of(o)) || !equal(of(o), of("abc")) {
			t.Errorf("%q and %q are not equal", "abc", o)
		}
	}
	if equal(of("abc"), of("abd")) {
		t.Error("another body is equal")
	}
	if equal(of("abc"), requestBytes([]byte{10, 0, 0, 2}, []byte{8}, head, []byte("abc"))) {
		t.Error("another source of another account is equal")
	}
	if equal(of("abc"), requestBytes(src, acct, []byte("POST /x HTTP/1.1\r\n\r\n"), []byte("abc"))) {
		t.Error("another head is equal")
	}
	long := strings.Repeat("a", loopRest)
	if a := of(long + "1"); len(a.rest) != loopRest || !a.agrees(of(long+"2")) {
		t.Errorf("%d bytes are compared, want %d", len(a.rest), loopRest)
	}
}

// What the rule compares of a hello does not depend on its records or on what
// came behind it. Mutation: the recorded bytes hashed as they are.
func TestHelloMessageIgnoresRecordsAndWhatFollows(t *testing.T) {
	hello := clientHello(t, "example.com")
	want, ok := helloMessage(hello)
	if !ok || !bytes.Equal(want, hello[5:]) {
		t.Fatal("the message of a one record hello is its payload")
	}
	rec := func(p []byte) []byte {
		return append([]byte{22, 3, 1, byte(len(p) >> 8), byte(len(p))}, p...)
	}
	split := append(rec(want[:2]), rec(want[2:30])...)
	split = append(split, rec(want[30:])...)
	got, ok := helloMessage(append(split, "behind the hello"...))
	if !ok || !bytes.Equal(got, want) || helloBytes(got).keys != helloBytes(want).keys {
		t.Fatal("a split hello with bytes behind it is another one")
	}
	if _, ok := helloMessage(split[:len(split)-1]); ok {
		t.Fatal("a hello that is not whole was read")
	}
	if _, ok := helloMessage(append([]byte{21, 3, 1, 0, 2, 1, 0}, hello...)); ok {
		t.Fatal("an alert before the hello was read over")
	}
}

// Head is where the head of the request ends in the recorded bytes.
func TestHTTPSniffSaysWhereTheHeadEnds(t *testing.T) {
	head := "POST /x HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\n\r\n"
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	go func() { _, _ = a.Write([]byte(head + "abc")) }()
	h, err := sniffHTTP(b, time.Now().Add(2*time.Second))
	if err != nil {
		t.Fatal(err)
	}
	if h.Head != len(head) || string(h.Recorded[h.Head:]) != "abc" {
		t.Fatalf("head of %d bytes, rest %q", h.Head, h.Recorded[h.Head:])
	}
}

// After a thousand connections that were answered, ended or given up while held,
// in any order, some of them with a silent dial behind them, the detector holds no
// connection, and nothing at all once dial_hold has passed: its memory follows the
// connections and their dials.
// Mutation: an entry, a record or a set that one of the ways out leaves behind.
func TestTheDetectorIsEmptyAfterAThousandConnections(t *testing.T) {
	l := newLoops()
	at := time.Unix(1000, 0)
	l.now = func() time.Time { return at }
	src := []byte{10, 0, 0, 1}
	marks := []firstBytes{
		helloBytes([]byte("a")), helloBytes([]byte("b")),
		requestBytes(src, []byte{1}, []byte("h"), nil), requestBytes(src, []byte{2}, []byte("h"), []byte("x")),
		requestBytes([]byte{10, 0, 0, 2}, []byte{1}, []byte("h"), []byte("y")),
	}
	rnd := rand.New(rand.NewPCG(1, 2))
	var live []*loopEntry
	out := func() {
		k := rnd.IntN(len(live))
		e := live[k]
		live = append(live[:k], live[k+1:]...)
		if rnd.IntN(3) == 0 {
			l.silent(e)
		}
		switch rnd.IntN(3) {
		case 0:
			l.answered(e, "127.0.0.20:1")
			l.leave(e)
		case 1:
			l.leave(e)
		default:
			if !l.expire(e) {
				l.leave(e)
			}
		}
	}
	for i := 0; i < 1000; i++ {
		live = append(live, l.enter(marks[rnd.IntN(len(marks))]))
		for len(live) > 30 || len(live) > 0 && rnd.IntN(3) == 0 {
			out()
		}
	}
	for len(live) > 0 {
		out()
	}
	if w, h := l.size(); w != 0 || h != 0 || len(l.kept) == 0 {
		t.Fatalf("%d waiting, %d held, %d records left", w, h, len(l.kept))
	}
	at = at.Add(loopKeep)
	l.leave(l.enter(marks[0]))
	if len(l.sets) != 0 || len(l.kept) != 0 {
		t.Fatalf("%d sets and %d records left after dial_hold", len(l.sets), len(l.kept))
	}
}

// What a connection that left a silent dial leaves behind lasts for dial_hold: the
// target that answered it, for whoever of its account comes with the same first
// bytes, or its count, when it ended with no byte. Another account sees neither,
// at the same address either. Where only the count holds a request back, one goes
// in on trial and the next are held.
// Mutations: nothing kept; kept for a shorter or longer time; a held one, which
// dialled nothing, counted after its end; a record that counts for any account of
// its address.
func TestWhatASilentDialLeavesLastsForDialHold(t *testing.T) {
	l := newLoops()
	at := time.Unix(1000, 0)
	l.now = func() time.Time { return at }
	const answeredBy = "127.0.0.20:20001"
	of := func(src, account byte, head string) firstBytes {
		return requestBytes([]byte{10, 0, 0, src}, []byte{account}, []byte(head), nil)
	}
	in := func(m firstBytes) *loopEntry {
		e := l.enter(m)
		if e.only != "" {
			// The kept target serves it, which leaves it kept.
			l.answered(e, "")
		}
		l.leave(e)
		return e
	}

	// One that moved and was answered.
	a := l.enter(of(1, 1, "moved"))
	l.silent(a)
	l.answered(a, answeredBy)
	// Four that ended with no byte, and as many that never dialled and ended.
	for range loopHTTP {
		e := l.enter(of(1, 1, "silent"))
		l.silent(e)
		l.leave(e)
	}
	h := l.enter(helloBytes([]byte("h")))
	h2 := l.enter(helloBytes([]byte("h")))
	if entryFree(h2) {
		t.Fatal("a second hello went in")
	}
	l.leave(h2)
	l.leave(h) // no silent dial: nothing is left of the two

	for _, step := range []time.Duration{0, loopKeep - time.Second} {
		at = at.Add(step)
		for _, tc := range []struct {
			name string
			m    firstBytes
			only string
			free bool
		}{
			{"the same source and account", of(1, 1, "moved"), answeredBy, true},
			{"the account at another address", of(2, 1, "moved"), answeredBy, true},
			{"the address with another account", of(1, 2, "moved"), "", true},
			{"another account at another address", of(2, 2, "moved"), "", true},
			{"the trial among four ended ones", of(1, 1, "silent"), "", true},
			{"the address with another account, four ended", of(1, 2, "silent"), "", true},
			{"four ended ones of the source and account", of(1, 1, "silent"), "", false},
			{"four ended ones of the account", of(2, 1, "silent"), "", false},
			{"another account at another address", of(2, 2, "silent"), "", true},
			{"two that never dialled", helloBytes([]byte("h")), "", true},
		} {
			if e := in(tc.m); e.only != tc.only || entryFree(e) != tc.free {
				t.Errorf("after %v, %s: only %q, free %v", step, tc.name, e.only, entryFree(e))
			}
		}
	}
	at = at.Add(time.Second)
	for _, head := range []string{"moved", "silent"} {
		if e := in(of(1, 1, head)); e.only != "" || !entryFree(e) {
			t.Errorf("%s is remembered past dial_hold", head)
		}
	}
	if len(l.sets) != 0 || len(l.kept) != 0 {
		t.Fatalf("%d sets and %d records left", len(l.sets), len(l.kept))
	}
}

// The account is read out of a tag that internal/grant makes, for two tenants.
// Mutations: another offset (the Endpoint is read); a new layout of the tag.
func TestTheChargedAccountIsReadFromARealTag(t *testing.T) {
	for _, a := range []byte{1, 2} {
		want := [16]byte{a}
		if got := chargedAccount(grantTag(t, a)); !bytes.Equal(got, want[:]) {
			t.Fatalf("account %d is read as %x", a, got)
		}
	}
	other := grantTag(t, 1)
	other[0]++
	for _, tag := range [][]byte{nil, []byte("tag"), other} {
		if got := chargedAccount(tag); got != nil {
			t.Fatalf("an account %x out of a tag of another layout", got)
		}
	}
}

// A ring of three exit addresses, each leading to the next, with a server behind
// it that the name points at from the ninth dial on. The requests of one account
// are counted together, so the fifth arrival is held and the server is never
// reached. By source alone the limit counts once for each address: thirteen go in,
// the server answers, and the body crosses every hop.
// Mutation: only the count by source.
func TestAPOSTRingOverThreeExitAddressesStopsAtTheAccountsLimit(t *testing.T) {
	r := loopRig(t, 500)
	var hits, asked atomic.Int64
	server := listenTCP(t)
	go func() {
		for {
			c, err := server.Accept()
			if err != nil {
				return
			}
			hits.Add(1)
			go func() {
				defer c.Close()
				_, _ = c.Write([]byte("x"))
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	name := func(int64) string {
		if asked.Add(1) > 8 {
			return server.Addr().String()
		}
		return r.addr(0)
	}
	var xs []*dialBack
	next := map[string]int{} // by the address an arrival comes from
	for i, from := range []string{"127.0.0.2", "127.0.0.4", "127.0.0.5"} {
		x := newDialBack(t, name)
		x.from = from
		xs = append(xs, x)
		next[from] = (i + 1) % 3
	}
	tag := grantTag(t, 1)
	r.answerAll(func(l *sock.LinkLookup) *sock.LinkVerdict {
		a, _ := netip.AddrFromSlice(l.Source)
		// The client, whose address is no exit's, starts at the first.
		return verdictFor(tag, xs[next[a.Unmap().String()]].addr())(l)
	})
	c := dialClient(t, r.addr(0))
	if _, err := c.Write([]byte("POST /up HTTP/1.1\r\nHost: loop.example\r\nContent-Length: 1048576\r\n\r\nabc")); err != nil {
		t.Fatal(err)
	}
	expectClosed(t, c)
	waitPoll(t, "one arrival is closed as a loop", func() bool { return r.p.refused[rLoop].Load() == 1 })
	_ = c.Close()
	waitEmpty(t, r.p)
	n := xs[0].dials.Load() + xs[1].dials.Load() + xs[2].dials.Load()
	if n != 4 || hits.Load() != 0 {
		t.Fatalf("%d dials and %d connections at the server, want 4 and 0", n, hits.Load())
	}
}

// Two tenants. Equal requests of one account that get no answer are counted
// together whatever address they come from, and hold nobody of another account.
// Mutations: no count by account; a count by the request alone, across accounts.
func TestEqualRequestsOfOneAccountHoldNoOtherAccount(t *testing.T) {
	r := loopRig(t, 5000)
	silent, site := newSocks(t, silentSite), newSocks(t, slowSite)
	tagA, tagB := grantTag(t, 1), grantTag(t, 2)
	r.answerAll(func(l *sock.LinkLookup) *sock.LinkVerdict {
		if a, _ := netip.AddrFromSlice(l.Source); a.Unmap() == netip.MustParseAddr("127.0.0.8") {
			return verdictFor(tagB, site.addr())(l)
		}
		return verdictFor(tagA, silent.addr())(l)
	})
	get := []byte("GET /check HTTP/1.1\r\nHost: example.com\r\n\r\n")
	for i := 3; i <= 7; i++ {
		c := dialFrom(t, fmt.Sprintf("127.0.0.%d", i), r.addr(0))
		_, _ = c.Write(get)
	}
	waitLoops(t, r.p, 4, 1)
	c := dialFrom(t, "127.0.0.8", r.addr(0))
	_, _ = c.Write(get)
	wantOK(t, c)
	if _, h := r.p.loops.size(); h != 1 {
		t.Fatalf("%d held, want the fifth of the first account", h)
	}
}

// An exit whose resolver is kept waiting dials back late, so that each hop arrives
// when few wait, or none. On 443 with a second target that answers, those who come
// after the first one moved on dial only that; with one target, the ended hops are
// still counted. A GET stays with its target on port 80, so its hops all wait until
// the fifth of them is held, and the client is closed. Either way the exit is dialled
// a few times and then never again.
// Mutations: nothing kept after a move; an ended hop with a silent dial no longer
// counted; a trial for every arrival (each way one more hop for each delay,
// without end); a silent GET that moves on to the second target.
func TestALoopThatDialsBackLateDoesNotWalk(t *testing.T) {
	get := []byte("GET / HTTP/1.1\r\nHost: loop.example\r\n\r\n")
	for _, tc := range []struct {
		name   string
		port   int
		first  []byte
		second bool          // a second target that answers
		delay  time.Duration // of the exit, against a first-byte time of 500 ms
		most   int64         // dials of the looping exit
	}{
		{"TLS, late within the first-byte time, two targets", 1, nil, true, 200 * time.Millisecond, 1},
		{"TLS, late beyond it, two targets", 1, nil, true, 700 * time.Millisecond, 1},
		{"TLS, late beyond it, one target", 1, nil, false, 700 * time.Millisecond, 1},
		{"GET, late within the first-byte time, two targets", 0, get, true, 200 * time.Millisecond, 5},
		{"GET, late beyond it, two targets", 0, get, true, 700 * time.Millisecond, 5},
		{"GET, late within the first-byte time, one target", 0, get, false, 200 * time.Millisecond, 5},
		{"GET, late beyond it, one target", 0, get, false, 700 * time.Millisecond, 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := loopRig(t, 500)
			x := newDialBack(t, func(int64) string { return r.addr(tc.port) })
			x.delay = tc.delay
			socks := []string{x.addr()}
			if tc.second {
				socks = append(socks, newSocks(t, answerThenEcho).addr())
			}
			r.answerAll(verdictFor(grantTag(t, 1), socks...))
			first := tc.first
			if first == nil {
				first = clientHello(t, "loop.example")
			}
			c := dialClient(t, r.addr(tc.port))
			if _, err := c.Write(first); err != nil {
				t.Fatal(err)
			}
			if !tc.second || tc.port == 0 {
				// A GET waits at every hop, so the sixth is what ends it, five delays later.
				expectClosedWithin(t, c, 10*time.Second)
			} else if got := readSome(t, c, 4*time.Second); string(got) != "hello" {
				t.Fatalf("the client got %q, want the second target's answer", got)
			}
			time.Sleep(3500 * time.Millisecond)
			n := x.dials.Load()
			time.Sleep(1500 * time.Millisecond)
			if m := x.dials.Load(); m != n || n > tc.most {
				t.Fatalf("the looping exit was dialled %d times and then %d, want at most %d", n, m, tc.most)
			}
		})
	}
}

// A first target that leads back and a second one that answers: on 443 each hop
// moves on, is answered, and would let its child go to dial the first one again, one
// hop per silence for ever. The one let go dials only the target that answered. A GET
// never moves on for silence, so no hop reaches the second target and the client is
// closed when the sixth hop is given up.
// Mutations: a held one that was let go keeps its list of targets; the silence rule
// for both ports.
func TestALoopBesideAnAnsweringTargetDoesNotWalk(t *testing.T) {
	for _, tc := range []struct {
		name     string
		port     int
		first    []byte
		dials    int64 // of the looping exit at most
		answered bool
	}{
		{"TLS", 1, nil, 1, true},
		{"GET", 0, []byte("GET / HTTP/1.1\r\nHost: loop.example\r\n\r\n"), 5, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := loopRig(t, 500)
			x := newDialBack(t, func(int64) string { return r.addr(tc.port) })
			live := newSocks(t, answerThenEcho)
			r.answerAll(verdictTo(x.addr(), live.addr()))
			first := tc.first
			if first == nil {
				first = clientHello(t, "loop.example")
			}
			c := dialClient(t, r.addr(tc.port))
			if _, err := c.Write(first); err != nil {
				t.Fatal(err)
			}
			if !tc.answered {
				expectClosed(t, c)
				if n := len(live.requests()); n != 0 {
					t.Fatalf("%d legs to the second target after silence", n)
				}
			} else if got := readSome(t, c, 4*time.Second); string(got) != "hello" {
				t.Fatalf("the client got %q, want the second target's answer", got)
			}
			time.Sleep(2 * time.Second)
			n := x.dials.Load()
			time.Sleep(1500 * time.Millisecond)
			if m := x.dials.Load(); m != n || n > tc.dials {
				t.Fatalf("the looping exit was dialled %d times and then %d, want at most %d", n, m, tc.dials)
			}
		})
	}
}

// With a first target that is silent, a repeater is let go by the one that moved on
// and goes straight to the target that answered. dns charged it to the first
// target, so it is told of the change.
// Mutations: no `moved` for the target the held one dials; the held one closed.
func TestAHeldOneGoesToTheTargetThatAnswered(t *testing.T) {
	cfg := testConfig()
	cfg.DialFirstByteMS = 2000
	r := newRig(t, nil)
	r.handshake(cfg)
	silent, live := newSocks(t, silentSite), newSocks(t, slowSite)
	hello := clientHello(t, "example.com")
	c1 := dialClient(t, r.addr(1))
	_, _ = c1.Write(hello)
	r.route(true, proxyVerdict(silent.addr(), live.addr()))
	waitLoops(t, r.p, 1, 0)
	c2 := dialClient(t, r.addr(1))
	_, _ = c2.Write(hello)
	id2 := r.route(true, proxyVerdict(silent.addr(), live.addr())).ID
	waitLoops(t, r.p, 1, 1)
	got := r.frames()
	wantOK(t, c1)
	wantOK(t, c2)
	deadline := time.After(3 * time.Second)
	for told := false; !told; {
		select {
		case m := <-got:
			if m.Type == sock.TLinkMoved && m.Moved.ID == id2 {
				if m.Moved.Socks != live.addr() || m.Moved.Left != nil {
					t.Fatalf("moved: %+v", m.Moved)
				}
				told = true
			}
		case <-deadline:
			t.Fatal("dns was not told where the held one dialled")
		}
	}
	if n := len(silent.requests()); n != 1 {
		t.Fatalf("%d legs to the silent target, want the first connection's only", n)
	}
}
