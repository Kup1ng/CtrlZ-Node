package resolve

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/netip"
	"net/url"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/freelimit"
)

// The connection pools of the free path (SC 5.2a, Free resolver, W9).
//
// A free miss that goes to an upstream never uses a connection that an identified
// query or a health check uses, and it never opens a connection beyond a fixed
// pool, so a flood of free misses cannot fill the host's ports or its
// connection-tracking table with closed connections. A pool belongs to one
// upstream row and is built apart from the identified client of the same row.
//
// The numbers are the ones of 5.2a and provisional (D31): 4 persistent TCP
// connections with pipelining (RFC 7766) for a udp upstream, 2 connections for
// dot, doh and doq, 64 free misses in flight on one connection, and a slot
// that replaces a closed connection at most 10 times a second.
//
// The streams of a pool are shared out by class, as the slots of the miss cap
// are: a miss of a source that may be spoofed (freelimit.Unverified) takes one of
// at most half of them, and one is kept for the health check. Without that, the
// spoofable half of the miss cap (128) is every stream of a dot, doh or doq
// upstream (2 x 64), and a small spoofed flood of slow names gets every proven
// client's miss REFUSED (T-403-node-dns-1).
const (
	FreeTCPConns   = 4
	FreeTLSConns   = 2
	FreeStreamCap  = 64
	FreeRedialRate = 10 // per second, for one connection slot
)

// Errors a pool returns. ErrFreePoolFull is the one the free path turns into
// REFUSED (7: "every free connection of its upstream full").
var (
	ErrFreePoolFull = errors.New("resolve: every free connection of the upstream is full")
	errSlotFull     = errors.New("resolve: connection full")
	errRedial       = errors.New("resolve: connection was closed a moment ago")
	errConnClosed   = errors.New("resolve: connection closed")
)

// errNoStream is what the dialer of a DoH slot answers once the slot has its
// connection: net/http asks for a second one only when it cannot put the request on
// the first, which then carries as many streams as the server allows (or is
// draining). It is a refused dial, and is tried again like one, since a stream may
// free in a moment; a slot that still has none then counts as full, not as a
// failed upstream (SC 5.2a: no more in flight than the stream limit the upstream
// announces).
var errNoStream = fmt.Errorf("%w: %w", errSlotFull, errRedial)

// slot is one connection of a pool, or one stand-in for it.
type slot interface {
	// exchange sends req and waits for the reply. It never blocks for room: a
	// slot with no room returns errSlotFull at once, and one that closed its
	// connection too recently to open another returns errRedial.
	exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error)
	// up says whether the slot holds a connection that is past its handshake, so that
	// asking it waits for no dial.
	up() bool
	// redial starts a dial where the slot has no connection and none is under way, at
	// the redial rate, and waits for nothing. The dial is the slot's: it ends with its
	// own timeout or with Close. req is for a client that can only dial by sending a
	// query.
	redial(req *dns.Msg)
	Close() error
}

// unsentError is a slot's failure from before any byte of the query left on it, so
// another connection may take the query. Unlike errRedial it keeps its cause, which
// is returned when no other connection answers either.
type unsentError struct{ error }

func (e unsentError) Unwrap() error { return e.error }

// FreePool is the set of connections of one upstream row for free misses. It
// implements Exchanger.
type FreePool struct {
	kind      commonv1.UpstreamKind
	bootstrap netip.Addr
	timeout   time.Duration
	slots     []slot
	rr        atomic.Uint32
	full      atomic.Uint64

	// streams is how many queries the connections carry at once; busy of them are
	// taken by free misses, spoofable of those by sources that may be spoofed.
	streams         int
	mu              sync.Mutex
	busy, spoofable int
}

// NewFreePool builds the pool of an upstream row. It takes the same Config as
// NewUpstream and refuses what NewUpstream refuses (it calls the same address
// rules), and dials only the bootstrap address.
func NewFreePool(cfg Config) (*FreePool, error) {
	return newFreePool(cfg, time.Second/FreeRedialRate)
}

func newFreePool(cfg Config, redialGap time.Duration) (*FreePool, error) {
	if cfg.Timeout <= 0 {
		return nil, ErrNoTimeout
	}
	if cfg.Timeout > maxUpstreamTimeout {
		return nil, fmt.Errorf("%w: timeout above %s", ErrBadAddress, maxUpstreamTimeout)
	}
	if cfg.ViaLocation != 0 {
		// A free miss never leaves through a location: a stranger's queries would spend
		// the exits that tenants' Redirects use (p4b-proxy 8.3).
		return nil, ErrViaLocation
	}
	rawURL, bootstrap, err := upstreamURL(cfg)
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("%w: url", ErrBadAddress)
	}
	p := &FreePool{kind: cfg.Kind, bootstrap: bootstrap, timeout: cfg.Timeout}
	switch cfg.Kind {
	case commonv1.UpstreamKind_UPSTREAM_KIND_UDP:
		// A free miss to a udp upstream goes over TCP, so an off-path forger has no
		// UDP reply to race (SC 11).
		target := u.Host
		for i := 0; i < FreeTCPConns; i++ {
			p.slots = append(p.slots, newConnSlot(func(ctx context.Context) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", target)
			}, cfg.Timeout, redialGap))
		}
	case commonv1.UpstreamKind_UPSTREAM_KIND_DOT:
		target := net.JoinHostPort(bootstrap.String(), u.Port())
		tc := tlsConfig(u.Hostname(), cfg.RootCAs)
		for i := 0; i < FreeTLSConns; i++ {
			p.slots = append(p.slots, newConnSlot(func(ctx context.Context) (net.Conn, error) {
				d := tls.Dialer{Config: tc}
				return d.DialContext(ctx, "tcp", target)
			}, cfg.Timeout, redialGap))
		}
	case commonv1.UpstreamKind_UPSTREAM_KIND_DOH:
		for i := 0; i < FreeTLSConns; i++ {
			sl, err := newDoHSlot(rawURL, bootstrap, cfg, redialGap)
			if err != nil {
				return nil, errors.Join(err, p.Close())
			}
			p.slots = append(p.slots, sl)
		}
	case commonv1.UpstreamKind_UPSTREAM_KIND_DOQ:
		// Our own client, not dnsproxy's: see freedoq.go.
		tc := tlsConfig(u.Hostname(), cfg.RootCAs)
		for i := 0; i < FreeTLSConns; i++ {
			p.slots = append(p.slots, newDoQSlot(bootstrap, u.Port(), tc, cfg.Timeout, redialGap))
		}
	default:
		return nil, fmt.Errorf("%w: %d", ErrBadKind, cfg.Kind)
	}
	p.streams = FreeStreamCap * len(p.slots)
	return p, nil
}

// newDoHSlot is one connection of a DoH pool: a client of its own that holds at
// most one, so the 64 free misses of 5.2a are bounded on the connection and not
// only on the pool. One Transport with two connections does not do that: net/http
// places a request on whichever connection has room, up to the server's own stream
// limit (250 in Go's server), so 128 misses could ride one connection, and one
// slow or dead connection would then hold them all.
func newDoHSlot(rawURL string, bootstrap netip.Addr, cfg Config, redialGap time.Duration) (*limitedSlot, error) {
	// The Transport is never replaced (D66).
	c, err := newDoHClient(rawURL, bootstrap, cfg.RootCAs, cfg.Timeout)
	if err != nil {
		return nil, err
	}
	c.tr.MaxConnsPerHost, c.tr.MaxIdleConnsPerHost, c.tr.MaxIdleConns = 1, 1, 1
	c.maxConns, c.checkConn = 1, false
	c.onHandshake = c.markReady
	inner := c.tr.DialContext
	lim := newDialLimit(redialGap, 1)
	// net/http dials again for a request it cannot place while the connection it has
	// is busy, whatever MaxConnsPerHost says of HTTP/2, so the slot holds the bound
	// itself: no dial while it has its connection, and a replacement only at the
	// redial rate. A request that is refused a dial is tried again (limitedSlot).
	c.tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if c.connected() {
			return nil, errNoStream
		}
		// The look at the slot saves a token of the limit; the bound itself is the
		// client's, which counts the dials under way.
		if c.poolOpen() >= 1 || !lim.allow() {
			return nil, errRedial
		}
		conn, err := inner(ctx, network, addr)
		if errors.Is(err, errDialBound) {
			return nil, errRedial
		}
		return conn, err
	}
	return &limitedSlot{x: c, cap: FreeStreamCap, closer: c, retryDial: true}, nil
}

// admit takes a stream of the pool for one call, or says that the class of the
// call has none left. release gives it back. A health check is not counted: the
// stream it uses is the one no miss may take, and a member never has two checks
// out, so a flood cannot take that stream and make a working upstream look dark.
//
// The shares and the check's stream are counted from FreeStreamCap, so they hold
// only for a server that allows that many streams on a connection. With fewer, the
// spoofable misses can take all of them; a check then waits for one to come back
// (Exchange) and fails if it gets none within its time.
func (p *FreePool) admit(ctx context.Context) (release func(), ok bool) {
	if isCheck(ctx) {
		return func() {}, true
	}
	unverified := freelimit.Unverified(ctx)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.busy >= p.streams-1 || (unverified && p.spoofable >= p.streams/2) {
		return nil, false
	}
	p.busy++
	if unverified {
		p.spoofable++
	}
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.busy--
		if unverified {
			p.spoofable--
		}
	}, true
}

// turnAway counts and marks a call the pool has no stream for.
func (p *FreePool) turnAway(ctx context.Context) error {
	p.full.Add(1)
	markFull(ctx)
	return ErrFreePoolFull
}

func tlsConfig(name string, roots *x509.CertPool) *tls.Config {
	return &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS12}
}

// Exchange sends req on a free connection of the upstream. It returns
// ErrFreePoolFull when every connection is at its in-flight limit, or the streams
// of the call's class are all taken, and never opens a connection beyond the pool. Like Upstream.Exchange it sends a fresh
// ID, checks the question of the reply and puts the caller's ID back.
func (p *FreePool) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	if len(req.Question) != 1 {
		return nil, ErrBadQuery
	}
	out := req.Copy()
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	release, ok := p.admit(ctx)
	if !ok {
		return nil, p.turnAway(ctx)
	}
	defer release()

	start := int(p.rr.Add(1))
	for {
		resp, full, err := p.try(ctx, out, req, start)
		if !full {
			return resp, err
		}
		// A miss is turned away once every connection has been asked. A health check
		// has so far only looked, so it takes an idle connection at once, whichever
		// that is. From here on it waits as long as its time allows: a DoQ slot keeps
		// its place in the server's line for a stream (openStream), and the others are
		// asked again every checkRetry. A server that allows fewer streams than the
		// pool counts on should not look dark only because misses hold them all. It can
		// still fail: a DoH or pipelined connection keeps no stream for it, and a DoQ
		// check stands in the line of one connection only.
		if isCheck(ctx) {
			pause := checkRetry
			if !waitsInLine(ctx) {
				// No pause before the line: each miss that comes first takes a place ahead.
				ctx, pause = inLine(ctx), 0
			}
			select {
			case <-time.After(pause):
				continue
			case <-ctx.Done():
			}
		}
		return nil, p.turnAway(ctx)
	}
}

// checkRetry is how often a health check that found every connection full looks
// again.
const checkRetry = 20 * time.Millisecond

// try sends out on the first slot, from start on, that takes it. full says that no
// slot did and at least one had no room.
//
// A health check asks the slots that hold a connection first. While there is one, it
// starts the dials of the lost slots without waiting for them, and a held slot that
// is full ends its walk there: a dial that hangs would use up the check's time, and
// one that is refused would end it, while the full connection is about to give a
// stream back. The next check finds the new connection up. Left to the misses, a
// quiet node would not dial at all, and one full or silently dead connection would
// fail check after check while a new one could be had at once. Only a held slot ends
// the walk: a lost one says full too, once 64 misses wait on its dial.
func (p *FreePool) try(ctx context.Context, out, req *dns.Msg, start int) (_ *dns.Msg, full bool, _ error) {
	order, down := make([]slot, 0, len(p.slots)), []slot(nil)
	for i := 0; i < len(p.slots); i++ {
		if s := p.slots[(start+i)%len(p.slots)]; isCheck(ctx) && !s.up() {
			down = append(down, s)
		} else {
			order = append(order, s)
		}
	}
	held := len(order)
	if held > 0 {
		// Before the walk, so it is done however the walk ends. down is empty for a miss.
		for _, s := range down {
			s.redial(out)
		}
	}
	var err, unsent error
	sawFull, heldFull := false, false
	for i, s := range append(order, down...) {
		if i >= held && heldFull {
			break
		}
		var resp *dns.Msg
		resp, err = s.exchange(ctx, out)
		var u unsentError
		switch {
		case err == nil:
			if len(resp.Question) != 1 || !sameQuestion(resp.Question[0], req.Question[0]) {
				return nil, false, ErrBadReply
			}
			resp.Id = req.Id
			return resp, false, nil
		case errors.Is(err, errSlotFull):
			sawFull, heldFull = true, heldFull || i < held
		case errors.Is(err, errRedial):
			// Another slot may be open.
		case errors.As(err, &u):
			unsent = err
		default:
			return nil, false, err
		}
	}
	// Another slot's errRedial says less than the failure that was seen.
	if unsent != nil {
		err = unsent
	}
	return nil, sawFull, err
}

// Full counts the calls that found every connection full.
func (p *FreePool) Full() uint64 { return p.full.Load() }

// BootstrapIP is the only address the pool dials.
func (p *FreePool) BootstrapIP() netip.Addr { return p.bootstrap }

// Close ends every connection.
func (p *FreePool) Close() error {
	for _, s := range p.slots {
		_ = s.Close()
	}
	return nil
}

// ---- a connection that pipelines (RFC 7766)

// connSlot is one persistent TCP or TLS connection with up to limit queries in
// flight on it, each under its own ID, answered in any order. The free pool and
// the identified DoT client (dot.go) are both made of these, never sharing one.
type connSlot struct {
	dial        func(context.Context) (net.Conn, error)
	dialTimeout time.Duration
	gap         time.Duration
	// limit is FreeStreamCap unless the owner says otherwise before the first
	// exchange; checkRoom is how many more a health check may take.
	limit, checkRoom int
	// everyWaiter gives the error of a failed dial to every query that waited for
	// it. Without it they dial again one after another, and a server that takes
	// long to fail holds each of them to its deadline, which leaves nothing for
	// the next upstream.
	everyWaiter bool

	mu       sync.Mutex
	cn       *pipeConn
	dialing  *dialAttempt
	lastDial time.Time
	inflight int
	closed   bool
}

// dialAttempt is one dial of a slot, which the queries that need it wait for.
// err is written before done is closed and only read after.
type dialAttempt struct {
	done chan struct{}
	err  error
	stop context.CancelFunc
}

// end cuts the dial short and waits until it is over, so that a closed slot leaves no
// goroutine and no half-made connection behind. For DoH that is the query redial has
// out: the dial under it is net/http's, which no context of ours ends. It ends when
// the client closes its connection, or at its own timeout. end takes a nil attempt, and must not
// be called under the slot's lock, which the dial takes to report.
func (d *dialAttempt) end() {
	if d != nil {
		d.stop()
		<-d.done
	}
}

func newConnSlot(dial func(context.Context) (net.Conn, error), dialTimeout, gap time.Duration) *connSlot {
	return &connSlot{dial: dial, dialTimeout: dialTimeout, gap: gap, limit: FreeStreamCap}
}

// room is how many queries in flight ctx may bring the connection to.
func (s *connSlot) room(ctx context.Context) int {
	if isCheck(ctx) {
		return s.limit + s.checkRoom
	}
	return s.limit
}

func (s *connSlot) up() bool {
	_, live := s.load()
	return live
}

// load is the queries in flight on the slot, and whether its connection is up.
func (s *connSlot) load() (inflight int, live bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.inflight, s.cn != nil && !s.cn.dead()
}

func (s *connSlot) exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errConnClosed
	}
	if s.inflight >= s.room(ctx) {
		s.mu.Unlock()
		return nil, errSlotFull
	}
	s.inflight++
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.inflight--
		s.mu.Unlock()
	}()
	pc, err := s.conn(ctx)
	if err != nil {
		return nil, err
	}
	return pc.exchange(ctx, req)
}

// conn returns the live connection, dialling one when there is none and the last
// dial is old enough. Queries that arrive while a dial is out wait for it, so a
// cold start with many queries is one dial, and queries that find a failed dial
// get errRedial at once instead of each trying again.
//
// The dial belongs to the slot, not to the query that started it, so it runs in
// its own goroutine and every query, the first included, waits for it no longer
// than its own deadline: in upstream mode a blackholed first upstream otherwise
// keeps the whole deadline, and nothing is left for the second (T-403-node-dns-3).
func (s *connSlot) conn(ctx context.Context) (*pipeConn, error) {
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return nil, errConnClosed
		}
		if pc := s.cn; pc != nil && !pc.dead() {
			s.mu.Unlock()
			return pc, nil
		}
		d, started := s.dialing, false
		if d == nil {
			if time.Since(s.lastDial) < s.gap {
				s.mu.Unlock()
				return nil, errRedial
			}
			d, started = s.startDial(), true
		}
		s.mu.Unlock()
		select {
		case <-d.done:
			// The query that started the dial reports its cause; the others look again,
			// unless the slot is told otherwise.
			if d.err != nil && (started || s.everyWaiter) {
				return nil, d.err
			}
		case <-ctx.Done():
			return nil, fmt.Errorf("resolve: connection: %w", ctx.Err())
		}
	}
}

// startDial needs s.mu, and no dial under way.
func (s *connSlot) startDial() *dialAttempt {
	ctx, stop := context.WithTimeout(context.Background(), s.dialTimeout)
	d := &dialAttempt{done: make(chan struct{}), stop: stop}
	s.dialing, s.lastDial = d, time.Now()
	go s.dialOne(ctx, d)
	return d
}

func (s *connSlot) redial(*dns.Msg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.closed && s.dialing == nil && (s.cn == nil || s.cn.dead()) && time.Since(s.lastDial) >= s.gap {
		s.startDial()
	}
}

func (s *connSlot) dialOne(ctx context.Context, d *dialAttempt) {
	defer d.stop()
	c, err := s.dial(ctx)

	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case err != nil:
		d.err = fmt.Errorf("resolve: connection: dial: %w", err)
	case s.closed:
		_ = c.Close()
		d.err = errConnClosed
	default:
		s.cn = newPipeConn(c, s.dialTimeout)
	}
	s.dialing = nil
	close(d.done)
}

func (s *connSlot) Close() error {
	s.mu.Lock()
	s.closed = true
	pc, d := s.cn, s.dialing
	s.mu.Unlock()
	if pc != nil {
		pc.fail()
	}
	d.end()
	return nil
}

// pipeConn is a framed DNS connection with a reader that hands each reply to the
// query that asked for it. The reader takes only the ID from a reply and each
// query parses its own, so one reply that does not parse, or that costs too much
// to read, fails its query and nothing else on the connection (NODE-DNS-4).
type pipeConn struct {
	c  net.Conn
	dc *dns.Conn

	wmu sync.Mutex // one writer at a time

	mu      sync.Mutex
	pending map[uint16]chan []byte
	isDead  bool
	// lastRead is the time of the last reply. A query that times out on a
	// connection that has read nothing for deadAfter ends the connection: it may be
	// dead without the kernel knowing. A connection that is still answering other
	// queries is kept, so a name whose servers never reply costs only its own query.
	lastRead  atomic.Int64
	deadAfter time.Duration
	// writeLimit is how long a write may take before the peer is taken to read no
	// more.
	writeLimit time.Duration
}

func newPipeConn(c net.Conn, timeout time.Duration) *pipeConn {
	pc := &pipeConn{c: c, dc: &dns.Conn{Conn: c}, pending: map[uint16]chan []byte{}, deadAfter: 2 * timeout, writeLimit: timeout}
	pc.lastRead.Store(time.Now().UnixNano())
	go pc.read()
	return pc
}

func (pc *pipeConn) dead() bool {
	pc.mu.Lock()
	defer pc.mu.Unlock()
	return pc.isDead
}

// fail closes the connection and wakes every query waiting on it.
func (pc *pipeConn) fail() {
	pc.mu.Lock()
	if pc.isDead {
		pc.mu.Unlock()
		return
	}
	pc.isDead = true
	waiting := pc.pending
	pc.pending = map[uint16]chan []byte{}
	pc.mu.Unlock()
	_ = pc.c.Close()
	for _, ch := range waiting {
		close(ch)
	}
}

func (pc *pipeConn) read() {
	for {
		// Only a read error, or a frame shorter than a header, ends the connection:
		// past either, the next frame cannot be found.
		var hdr dns.Header
		b, err := pc.dc.ReadMsgHeader(&hdr)
		if err != nil {
			pc.fail()
			return
		}
		pc.lastRead.Store(time.Now().UnixNano())
		pc.mu.Lock()
		ch, ok := pc.pending[hdr.Id]
		if ok {
			delete(pc.pending, hdr.Id)
		}
		pc.mu.Unlock()
		if ok { // a reply nobody waits for is never parsed
			ch <- b // buffered
		}
	}
}

func (pc *pipeConn) exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	q := req.Copy()
	ch := make(chan []byte, 1)
	pc.mu.Lock()
	if pc.isDead {
		pc.mu.Unlock()
		return nil, errConnClosed
	}
	// A fresh ID that no query waiting on this connection has, so two replies
	// can never be mixed up.
	for {
		q.Id = uint16(rand.Uint32())
		if _, taken := pc.pending[q.Id]; !taken {
			break
		}
	}
	id := q.Id
	pc.pending[id] = ch
	pc.mu.Unlock()
	forget := func() {
		pc.mu.Lock()
		delete(pc.pending, id)
		pc.mu.Unlock()
	}
	pc.wmu.Lock()
	// The connection is every query's: one whose own time ran out while it waited
	// to write leaves without writing. The write deadline is the connection's and not
	// the query's, so only a peer that stops reading ends the connection.
	if err := ctx.Err(); err != nil {
		pc.wmu.Unlock()
		forget()
		return nil, fmt.Errorf("resolve: exchange: %w", err)
	}
	_ = pc.c.SetWriteDeadline(time.Now().Add(pc.writeLimit))
	err := pc.dc.WriteMsg(q)
	pc.wmu.Unlock()
	if err != nil {
		forget()
		pc.fail()
		return nil, errConnClosed
	}
	select {
	case b, ok := <-ch:
		if !ok {
			return nil, errConnClosed
		}
		return readReply(b)
	case <-ctx.Done():
		forget()
		if time.Since(time.Unix(0, pc.lastRead.Load())) > pc.deadAfter {
			pc.fail()
		}
		return nil, fmt.Errorf("resolve: exchange: %w", ctx.Err())
	}
}

// ---- a bound in front of another client

// limitedSlot puts a bound on the queries in flight in front of an Exchanger. The
// redial rate of its client is held by the client's own dial limit (DoH), never by
// a pause after an error: an error of one query says nothing of the connection
// the others ride on (p4n-W9-r1-1).
type limitedSlot struct {
	x      Exchanger
	cap    int
	closer interface{ Close() error }
	// retryDial is for a client whose dial the pool refuses while it still has a
	// connection to give the request: the request is tried again, briefly.
	retryDial bool

	n atomic.Int64

	mu      sync.Mutex
	dialing *dialAttempt // the query redial has out
	closed  bool
}

func (s *limitedSlot) exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	if s.n.Add(1) > int64(s.cap) {
		s.n.Add(-1)
		return nil, errSlotFull
	}
	defer s.n.Add(-1)
	if !s.retryDial {
		return s.x.Exchange(ctx, req)
	}
	return retryRedial(ctx, s.x, req)
}

// retryRedial asks x, and again briefly while its pool refuses the dial the request
// would need.
func retryRedial(ctx context.Context, x Exchanger, req *dns.Msg) (*dns.Msg, error) {
	resp, err := x.Exchange(ctx, req)
	for try := 0; errors.Is(err, errRedial) && try < 4; try++ {
		select {
		case <-time.After(20 * time.Millisecond):
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		resp, err = x.Exchange(ctx, req)
	}
	return resp, err
}

// up is true for a client that does not say, so that no slot is passed over for it.
func (s *limitedSlot) up() bool {
	c, ok := s.x.(interface{ usable() bool })
	return !ok || c.usable()
}

// redial sends req on a goroutine of its own: net/http dials for a request and for
// nothing else. The reply is dropped, one such query is out at a time, and the dial it
// asks for is held to the redial rate by the client's dialer like any other. It does
// not count against cap: it goes out when the slot holds no connection.
func (s *limitedSlot) redial(req *dns.Msg) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.dialing != nil || s.up() {
		return
	}
	ctx, stop := context.WithCancel(context.Background())
	d := &dialAttempt{done: make(chan struct{}), stop: stop}
	s.dialing = d
	q := req.Copy()
	go func() {
		defer close(d.done)
		defer stop()
		_, _ = s.x.Exchange(ctx, q) // within the client's own timeout
		s.mu.Lock()
		defer s.mu.Unlock()
		s.dialing = nil
	}()
}

func (s *limitedSlot) Close() error {
	s.mu.Lock()
	s.closed = true
	d := s.dialing
	s.mu.Unlock()
	d.end()
	return s.closer.Close()
}

// dialLimit is a token bucket for connection attempts.
type dialLimit struct {
	mu     sync.Mutex
	every  time.Duration
	burst  int
	tokens float64
	at     time.Time
}

func newDialLimit(every time.Duration, burst int) *dialLimit {
	return &dialLimit{every: every, burst: burst, tokens: float64(burst), at: time.Now()}
}

func (l *dialLimit) allow() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.every > 0 {
		l.tokens = min(float64(l.burst), l.tokens+float64(now.Sub(l.at))/float64(l.every))
	}
	l.at = now
	if l.tokens < 1 {
		return false
	}
	l.tokens--
	return true
}

// poolOpen is how many connections the client holds or is dialling right now.
func (c *dohClient) poolOpen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.conns) + c.dialing
}

// connected says whether the client holds a connection, one whose TCP dial is still
// out not counted. It is what bounds the dials, so a connection counts from the
// moment it is there, its TLS handshake done or not.
func (c *dohClient) connected() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.conns) > 0
}

// usable says whether the client of a pool holds a connection past its TLS handshake.
// A health check goes by this and not by connected: sent to a connection whose
// handshake hangs, it would wait there until its time is gone, beside another one that
// answers.
func (c *dohClient) usable() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.conns) > 0 && c.ready
}

func (c *dohClient) markReady() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.ready = true
}

// ---- a health check

type checkKey struct{}

// asCheck marks ctx as a health check, which may use the stream a pool keeps from
// its misses. Only the Router's probes carry it.
func asCheck(ctx context.Context) context.Context { return context.WithValue(ctx, checkKey{}, true) }

func isCheck(ctx context.Context) bool {
	v, _ := ctx.Value(checkKey{}).(bool)
	return v
}

type lineKey struct{}

// inLine marks a health check that has asked every connection once and found none
// with room: from now on it may wait for one (openStream).
func inLine(ctx context.Context) context.Context { return context.WithValue(ctx, lineKey{}, true) }

func waitsInLine(ctx context.Context) bool {
	v, _ := ctx.Value(lineKey{}).(bool)
	return v
}

// ---- which lookup met a full pool

type fullMarkKey struct{}

// FullMark records, for one lookup, that a free pool it used was full. The free
// path needs it to answer REFUSED instead of SERVFAIL for exactly the lookup that
// was turned away, and a counter of the whole node cannot say that: another
// query's full pool, or a health probe's, would move it too (p4n-W9-r1-3).
type FullMark struct{ v atomic.Bool }

// Full says whether a pool of the lookup was full.
func (m *FullMark) Full() bool { return m.v.Load() }

// WithFullMark returns a context whose pools mark m when they turn a call away.
func WithFullMark(ctx context.Context) (context.Context, *FullMark) {
	m := new(FullMark)
	return context.WithValue(ctx, fullMarkKey{}, m), m
}

func markFull(ctx context.Context) {
	if m, ok := ctx.Value(fullMarkKey{}).(*FullMark); ok {
		m.v.Store(true)
	}
}
