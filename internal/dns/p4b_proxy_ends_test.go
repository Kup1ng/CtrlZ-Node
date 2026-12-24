package dns

// G10 (p4b-proxy 15.4, NODE-PROXY-2): a connection that ends at any point of its life
// leaves no place charged, and dns is told only after its verdict. The real Grants, the
// real link server and the real proxy, with a second tenant's open connection beside
// the one that ends: its place and its connection must stay as they were.

import (
	"context"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock/sockfake"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/link"
	"github.com/Kup1ng/CtrlZ-Node/internal/proxy"
)

// gate stops its first caller until it is opened.
type gate struct {
	used    atomic.Bool
	in, out chan struct{}
	once    sync.Once
}

func newGate() *gate  { return &gate{in: make(chan struct{}), out: make(chan struct{})} }
func (g *gate) open() { g.once.Do(func() { close(g.out) }) }
func pass(p *atomic.Pointer[gate]) {
	if g := p.Load(); g != nil && g.used.CompareAndSwap(false, true) {
		close(g.in)
		<-g.out
	}
}

// waitSpy tells when dns first waits on the context of a lookup. For a name with no
// Grant yet that is the wait for a Put (4.3 step 3), and the waiter is registered by
// then, so a Put from that moment on is seen.
type waitSpy struct {
	context.Context
	once sync.Once
	at   chan struct{}
}

func (s *waitSpy) Done() <-chan struct{} {
	s.once.Do(func() { close(s.at) })
	return s.Context.Done()
}

// hookedGrants is the real backend with a place to stop it before and after each
// question, and a record of what `closed` named.
type hookedGrants struct {
	*Grants
	limits                  func(*sock.ProxyConfig)
	source, before, verdict atomic.Pointer[gate]
	putWaits                atomic.Pointer[chan struct{}] // closed when the next lookup waits

	mu      sync.Mutex
	looking map[uint64]bool // lookups that have no verdict yet
	looked  map[uint64]bool // every id dns was asked about
	closed  map[uint64]int
	early   []uint64 // named by `closed` while their lookup had no verdict
}

func (h *hookedGrants) ProxyConfig() (sock.ProxyConfig, bool) {
	cfg, ok := h.Grants.ProxyConfig()
	if h.limits != nil {
		h.limits(&cfg)
	}
	return cfg, ok
}

func (h *hookedGrants) Source(src netip.Addr) bool {
	pass(&h.source)
	return h.Grants.Source(src)
}

func (h *hookedGrants) Lookup(ctx context.Context, id uint64, src netip.Addr, name []byte, port uint16) *sock.LinkVerdict {
	h.mu.Lock()
	h.looking[id], h.looked[id] = true, true
	h.mu.Unlock()
	pass(&h.before)
	if at := h.putWaits.Swap(nil); at != nil {
		ctx = &waitSpy{Context: ctx, at: *at}
	}
	v := h.Grants.Lookup(ctx, id, src, name, port)
	pass(&h.verdict) // dns has charged; the proxy has not read it
	h.mu.Lock()
	delete(h.looking, id)
	h.mu.Unlock()
	return v
}

func (h *hookedGrants) Closed(c *sock.LinkClosed) {
	ids := append([]uint64(nil), c.IDs...)
	for _, p := range c.Pending {
		ids = append(ids, p.ID)
	}
	h.mu.Lock()
	for _, id := range ids {
		h.closed[id]++
		if h.looking[id] {
			h.early = append(h.early, id)
		}
	}
	h.mu.Unlock()
	h.Grants.Closed(c)
}

func (h *hookedGrants) closedCount(id uint64) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.closed[id]
}

func (h *hookedGrants) asked(id uint64) (looked, waiting bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.looked[id], h.looking[id]
}

// endsLegs stands for the SOCKS inbounds: a leg answers the client's first bytes with
// exitMarker, unless it was opened while silent was set.
type endsLegs struct {
	dials  atomic.Int64
	silent atomic.Bool
}

func (x *endsLegs) dial(context.Context, string) (net.Conn, error) {
	x.dials.Add(1)
	silent := x.silent.Load()
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		buf := make([]byte, 16<<10)
		// The greeting and CONNECT come in one write.
		if _, err := b.Read(buf); err != nil {
			return
		}
		if _, err := b.Write([]byte{5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
			return
		}
		for first := true; ; {
			n, err := b.Read(buf)
			if err != nil {
				return
			}
			if first && n > 0 && !silent {
				first = false
				if _, err := b.Write([]byte{exitMarker}); err != nil {
					return
				}
			}
		}
	}()
	return a, nil
}

// placeCounts is every count of the connection table; all are zero when no
// connection has a place.
type placeCounts struct{ proxy, block, node, exits, held int }

const (
	endsName  = "pub.example.com"  // tenant A, from 127.0.0.1
	endsOther = "pub3.example.com" // tenant B, from 127.0.0.3
	endsStall = "pub2.example.com" // tenant A, its A lookup does not answer
	endsLate  = "late.example.com" // tenant A, its Grant comes while dns waits for it
)

type endsRig struct {
	t      *testing.T
	w      *world
	h      *hookedGrants
	sb     *scriptBackend
	legs   *endsLegs
	addr   string
	b      net.Conn // tenant B's connection, id 1
	base   placeCounts
	dialed int64
}

func newEndsRig(t *testing.T, limits func(*sock.ProxyConfig)) *endsRig {
	t.Helper()
	w, g, sb := iranWorld(t, map[string][]string{
		endsName: {"93.184.216.34"}, endsOther: {"93.184.216.34"}, endsStall: {"93.184.216.34"},
		endsLate: {"93.184.216.34"},
	})
	h := &hookedGrants{Grants: g, limits: limits, looking: map[uint64]bool{}, looked: map[uint64]bool{}, closed: map[uint64]int{}}
	srv := link.New(link.Config{Backend: h, Get: sockfake.GetUID, ProxyUID: sockfake.UIDProxy, HelloWithin: 3 * time.Second})
	g.o.End = srv.End
	ln := &e2eListener{c: make(chan net.Conn, 1), done: make(chan struct{})}
	go func() { _ = srv.Serve(ln) }()

	r := &endsRig{t: t, w: w, h: h, sb: sb, legs: &endsLegs{}}
	var mu sync.Mutex
	var listeners []net.Listener
	p := proxy.New(proxy.Options{
		DialLink: func(ctx context.Context) (net.Conn, error) {
			dnsEnd, proxyEnd := sockfake.LinkPair()
			select {
			case ln.c <- dnsEnd.Conn:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return proxyEnd.Conn, nil
		},
		DialServe:  func(context.Context) (net.Conn, error) { return nil, net.ErrClosed },
		DialTarget: r.legs.dial,
		Listen: func(addr string) (net.Listener, error) {
			l, err := net.Listen("tcp", "127.0.0.1:0")
			if err == nil {
				mu.Lock()
				listeners = append(listeners, l)
				if strings.HasSuffix(addr, ":443") {
					r.addr = l.Addr().String()
				}
				mu.Unlock()
			}
			return l, err
		},
		Sys:   proxy.NewSys(),
		Retry: 20 * time.Millisecond,
	})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = p.Run(ctx); close(done) }()
	t.Cleanup(func() {
		for _, gp := range []*atomic.Pointer[gate]{&h.source, &h.before, &h.verdict} {
			if gt := gp.Load(); gt != nil {
				gt.open()
			}
		}
		cancel()
		<-done
		_ = ln.Close()
		mu.Lock()
		defer mu.Unlock()
		for _, l := range listeners {
			_ = l.Close()
		}
	})
	r.wait("the proxy listens", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return r.addr != "" && g.Listening()
	})

	r.plant(endsName, epP1, "127.0.0.1", grant.Outcome{Kind: grant.KindRedirect, Location: 5})
	r.plant(endsStall, epP1, "127.0.0.1", grant.Outcome{Kind: grant.KindRedirect, Location: 5})
	r.plant(endsOther, epP2, "127.0.0.3", grant.Outcome{Kind: grant.KindRedirect, Location: 6})
	r.b = r.connect("127.0.0.3", e2eClientHello(t, endsOther))
	r.answered(r.b)
	r.base, r.dialed = r.places(), r.legs.dials.Load()
	if (r.base != placeCounts{proxy: 1, node: 1, exits: 1}) {
		t.Fatalf("tenant B alone: %+v", r.base)
	}
	return r
}

func (r *endsRig) plant(name string, ep byte, src string, out grant.Outcome) {
	r.t.Helper()
	res := r.h.Table().Put(&grant.PutReq{Name: wn(name), Source: netip.MustParseAddr(src), Validated: true, Out: out,
		Holder: grant.Holder{Endpoint: epID(ep), Account: epID(ep), Open: true}})
	if res.Verdict != grant.Ok {
		r.t.Fatalf("plant %s: %+v", name, res)
	}
}

func (r *endsRig) connect(from string, first []byte) net.Conn {
	r.t.Helper()
	d := net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(from)}}
	c, err := d.Dial("tcp", r.addr)
	if err != nil {
		r.t.Fatal(err)
	}
	r.t.Cleanup(func() { _ = c.Close() })
	if _, err := c.Write(first); err != nil {
		r.t.Fatal(err)
	}
	return c
}

func (r *endsRig) answered(c net.Conn) {
	r.t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
	var b [1]byte
	if _, err := io.ReadFull(c, b[:]); err != nil || b[0] != exitMarker {
		r.t.Fatalf("no answer from the exit: %v", err)
	}
}

// gone waits until the proxy has closed c, with no byte, within d.
func (r *endsRig) gone(c net.Conn, d time.Duration) {
	r.t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(d))
	if n, err := c.Read(make([]byte, 1)); n != 0 || err == nil || !isReset(err) && err != io.EOF {
		r.t.Fatalf("the connection was not closed: %d bytes, %v", n, err)
	}
}

func (r *endsRig) end(id uint64) { r.h.end([]uint64{id}, nil) }

func (r *endsRig) places() placeCounts {
	cs := r.h.Conns()
	p := placeCounts{node: cs.NodeOpen(), held: cs.Held()}
	p.proxy, p.block = cs.Open()
	for _, e := range []string{"exit0005", "exit005b", "exit005c", "exit0006", grant.DirectExit} {
		p.exits += cs.ExitOpen(e)
	}
	return p
}

func (r *endsRig) wait(what string, cond func() bool) {
	r.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !cond(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			r.t.Fatalf("never happened: %s", what)
		}
	}
}

func (r *endsRig) waitPlaces(want placeCounts) {
	r.t.Helper()
	for deadline := time.Now().Add(5 * time.Second); r.places() != want; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			r.t.Fatalf("places %+v, want %+v", r.places(), want)
		}
	}
}

// ageOut lets the places held after a dial end (dial_hold).
func (r *endsRig) ageOut() {
	r.w.advance(grant.DefaultLimits().DialHold + time.Second)
	r.h.Conns().Tick()
}

func arm(p *atomic.Pointer[gate]) *gate {
	g := newGate()
	p.Store(g)
	return g
}

func (r *endsRig) reached(g *gate) {
	r.t.Helper()
	select {
	case <-g.in:
	case <-time.After(5 * time.Second):
		r.t.Fatal("dns was never asked")
	}
}

// finish checks what holds after every case: `closed` never ran ahead of a verdict,
// tenant B's connection is as it was, and after its end too nothing is charged.
func (r *endsRig) finish() {
	r.t.Helper()
	r.waitPlaces(r.base)
	_ = r.b.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	if _, err := r.b.Read(make([]byte, 1)); err == nil || isReset(err) || err == io.EOF {
		r.t.Fatalf("tenant B's connection did not stay open: %v", err)
	}
	r.end(1)
	r.waitPlaces(placeCounts{})
	r.h.mu.Lock()
	defer r.h.mu.Unlock()
	if len(r.h.early) != 0 {
		r.t.Fatalf("`closed` before the verdict for %v", r.h.early)
	}
}

// lookupEnds finishes a case whose connection 2 is closed while the gate holds its
// lookup: dns hears nothing while it has no verdict to give, then `closed` names the
// connection told times, and nothing is dialled for it.
func (r *endsRig) lookupEnds(gt *gate, told int) {
	r.t.Helper()
	time.Sleep(200 * time.Millisecond)
	if n := r.h.closedCount(2); n != 0 {
		r.t.Fatal("dns was told of the close before it gave its verdict")
	}
	gt.open()
	r.wait("the lookup is answered", func() bool { _, waiting := r.h.asked(2); return !waiting })
	if told > 0 {
		r.wait("dns is told", func() bool { return r.h.closedCount(2) > 0 })
	}
	time.Sleep(200 * time.Millisecond)
	if n := r.h.closedCount(2); n != told {
		r.t.Fatalf("`closed` named it %d times, want %d", n, told)
	}
	if n := r.legs.dials.Load() - r.dialed; n != 0 {
		r.t.Fatalf("%d dials for an ended connection", n)
	}
}

// endsKill is one way to end connection 2 before its verdict.
type endsKill struct {
	name   string
	limits func(*sock.ProxyConfig)
	do     func(*endsRig)
}

// endsKills are `end` from dns and eviction by the source's own next connection over
// a pre-grant cap of one (5.4). The newer one sends half a hello, so it is never
// looked up and holds no place that would blur the counts.
var endsKills = []endsKill{
	{"by end", nil, func(r *endsRig) { r.end(2) }},
	{"by eviction", func(c *sock.ProxyConfig) { c.MainPerSource = 1 }, func(r *endsRig) {
		r.connect("127.0.0.1", e2eClientHello(r.t, endsName)[:10])
	}},
}

// Mutations: the lookup cancelled with its connection; `closed` sent when the
// connection ends; setVerdict silent for an ended connection.
func TestAnEndedConnectionLeavesNoPlaceCharged(t *testing.T) {
	blockPage := func(r *endsRig) {
		r.plant("block.example.com", epP1, "127.0.0.1", grant.Outcome{Kind: grant.KindBlockPage})
	}
	// Every point between the accept and the verdict at which the connection is in a
	// pool, each ended in both ways.
	for _, k := range endsKills {
		for _, tc := range []struct {
			kind string
			name string
			set  func(*endsRig)
			told int
		}{
			{"kind 1", endsName, nil, 1},
			{"kind 2", "block.example.com", blockPage, 1},
			{"no Grant", "nogrant.example.com", nil, 0},
		} {
			t.Run("before dns did anything, "+tc.kind+", "+k.name, func(t *testing.T) {
				r := newEndsRig(t, k.limits)
				if tc.set != nil {
					tc.set(r)
				}
				gt := arm(&r.h.before)
				c := r.connect("127.0.0.1", e2eClientHello(t, tc.name))
				r.reached(gt)
				k.do(r)
				r.gone(c, 3*time.Second)
				r.lookupEnds(gt, tc.told)
				r.finish()
			})
			if tc.told == 0 {
				continue
			}
			t.Run("after the charge and before the verdict is read, "+tc.kind+", "+k.name, func(t *testing.T) {
				r := newEndsRig(t, k.limits)
				if tc.set != nil {
					tc.set(r)
				}
				gt := arm(&r.h.verdict)
				c := r.connect("127.0.0.1", e2eClientHello(t, tc.name))
				r.reached(gt)
				if r.places() == r.base {
					t.Fatal("nothing was charged: this case would pass with any order")
				}
				k.do(r)
				r.gone(c, 3*time.Second)
				r.lookupEnds(gt, tc.told)
				r.finish()
			})
		}

		t.Run("while it is sniffed, "+k.name, func(t *testing.T) {
			r := newEndsRig(t, k.limits)
			gt := arm(&r.h.source)
			gt.open() // only the signal that the proxy has the connection
			c := r.connect("127.0.0.1", e2eClientHello(t, endsName)[:10])
			r.reached(gt)
			time.Sleep(50 * time.Millisecond)
			k.do(r)
			r.gone(c, 3*time.Second)
			if looked, _ := r.h.asked(2); looked {
				t.Fatal("a connection with half a hello was looked up")
			}
			r.finish()
		})

		t.Run("in the wait for its Put, "+k.name, func(t *testing.T) {
			// dns waits 200 ms for a Put and that wait cannot be held, so a run in
			// which the Put came too late proves nothing and is made again.
			for range 5 {
				r := newEndsRig(t, k.limits)
				waiting := make(chan struct{})
				r.h.putWaits.Store(&waiting)
				gt := arm(&r.h.verdict)
				c := r.connect("127.0.0.1", e2eClientHello(t, endsLate))
				select {
				case <-waiting:
				case <-time.After(5 * time.Second):
					t.Fatal("dns never waited for a Put")
				}
				k.do(r)
				r.gone(c, 3*time.Second)
				r.plant(endsLate, epP1, "127.0.0.1", grant.Outcome{Kind: grant.KindRedirect, Location: 5})
				r.reached(gt)
				if r.places() == r.base {
					gt.open()
					continue
				}
				r.lookupEnds(gt, 1)
				r.finish()
				return
			}
			t.Fatal("the Put never came inside the wait")
		})

		t.Run("in the A lookup, "+k.name, func(t *testing.T) {
			r := newEndsRig(t, k.limits)
			r.sb.setStall(endsStall, true)
			hits := r.sb.hitCount(endsStall)
			// The lookup gives up after 300 ms and goes to the location by name. The
			// verdict is held so that a slow run still ends the connection before it.
			gt := arm(&r.h.verdict)
			c := r.connect("127.0.0.1", e2eClientHello(t, endsStall))
			r.wait("dns asks for the A", func() bool { return r.sb.hitCount(endsStall) > hits })
			k.do(r)
			r.gone(c, 3*time.Second)
			r.reached(gt)
			if r.places() == r.base {
				t.Fatal("nothing was charged: this case would pass with any order")
			}
			r.lookupEnds(gt, 1)
			r.finish()
		})
	}

	// Before the source is answered the connection is in no pool, so only `end`
	// reaches it.
	t.Run("while its source is asked", func(t *testing.T) {
		r := newEndsRig(t, nil)
		gt := arm(&r.h.source)
		c := r.connect("127.0.0.1", e2eClientHello(t, endsName))
		r.reached(gt)
		r.end(2)
		r.gone(c, 3*time.Second)
		gt.open()
		time.Sleep(200 * time.Millisecond)
		if looked, _ := r.h.asked(2); looked || r.legs.dials.Load() != r.dialed {
			t.Fatal("an ended connection was looked up or dialled")
		}
		r.finish()
	})

	t.Run("after the time limit", func(t *testing.T) {
		r := newEndsRig(t, func(c *sock.ProxyConfig) { c.MainSniffMS = 300 })
		gt := arm(&r.h.before)
		c := r.connect("127.0.0.1", e2eClientHello(t, endsName))
		r.reached(gt)
		r.gone(c, 9*time.Second)
		if r.h.closedCount(2) != 0 {
			t.Fatal("dns was told of the close before it gave its verdict")
		}
		gt.open()
		r.wait("dns is told", func() bool { return r.h.closedCount(2) == 1 })
		r.finish()
	})

	t.Run("by eviction, with the newer one served", func(t *testing.T) {
		r := newEndsRig(t, func(c *sock.ProxyConfig) { c.MainPerSource = 1 })
		gt := arm(&r.h.before)
		c := r.connect("127.0.0.1", e2eClientHello(t, endsName))
		r.reached(gt)
		next := r.connect("127.0.0.1", e2eClientHello(t, endsName))
		r.gone(c, 3*time.Second)
		r.answered(next)
		if r.h.closedCount(2) != 0 {
			t.Fatal("dns was told of the close before it gave its verdict")
		}
		gt.open()
		r.wait("dns is told", func() bool { return r.h.closedCount(2) == 1 })
		r.waitPlaces(placeCounts{proxy: 2, node: 2, exits: 2})
		r.end(3)
		r.gone(next, 3*time.Second)
		r.finish()
	})

	t.Run("in the first dial", func(t *testing.T) {
		r := newEndsRig(t, nil)
		r.legs.silent.Store(true)
		c := r.connect("127.0.0.1", e2eClientHello(t, endsName))
		r.wait("the dial", func() bool { return r.legs.dials.Load() == r.dialed+1 })
		r.end(2)
		r.gone(c, 3*time.Second)
		// Xray goes on with the dial, so the place stays for dial_hold (5.5).
		r.waitPlaces(placeCounts{proxy: 1, node: 2, exits: 2, held: 1})
		r.ageOut()
		r.finish()
	})

	t.Run("after its first byte", func(t *testing.T) {
		r := newEndsRig(t, nil)
		c := r.connect("127.0.0.1", e2eClientHello(t, endsName))
		r.answered(c)
		r.end(2)
		r.gone(c, 3*time.Second)
		r.finish()
	})

	t.Run("while the loop rule holds it", func(t *testing.T) {
		r := newEndsRig(t, nil)
		r.legs.silent.Store(true)
		hello := e2eClientHello(t, endsName)
		c := r.connect("127.0.0.1", hello)
		r.wait("the dial", func() bool { return r.legs.dials.Load() == r.dialed+1 })
		held := r.connect("127.0.0.1", hello)
		r.waitPlaces(placeCounts{proxy: 3, node: 3, exits: 3})
		time.Sleep(200 * time.Millisecond)
		if n := r.legs.dials.Load() - r.dialed; n != 1 {
			t.Fatalf("%d dials: the second of one hello was not held", n)
		}
		r.end(3)
		r.gone(held, 3*time.Second)
		// It dialled nothing, so nothing is held for it.
		r.waitPlaces(placeCounts{proxy: 2, node: 2, exits: 2})
		r.end(2)
		r.gone(c, 3*time.Second)
		r.waitPlaces(placeCounts{proxy: 1, node: 2, exits: 2, held: 1})
		r.ageOut()
		r.finish()
	})
}
