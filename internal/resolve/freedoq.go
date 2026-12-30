package resolve

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// The free path's own DoQ client (RFC 9250), one per slot of the pool.
//
// dnsproxy's DoQ upstream closes the whole QUIC connection after any error of one
// query, a read timeout included, and redials on the next call. For the free pool
// that is a flood amplifier: one name whose servers never answer would tear down
// the connection every other free miss rides on, and every such name would make
// the next query dial again, whatever rate the pool promises (p4n-W9-r1-1 and
// p4n-W9-r1-5). So, as for DoH (D66), the free pool has its own client: a query
// that times out ends its own stream and nothing else, and a slot dials again only
// when its connection is gone, no oftener than gap.

// doqCodeCancelled is DOQ_REQUEST_CANCELLED (RFC 9250 section 4.3.3).
const doqCodeCancelled = quic.StreamErrorCode(0x3)

// doqCodeNoError is DOQ_NO_ERROR, the code of a connection we close ourselves.
const doqCodeNoError = quic.ApplicationErrorCode(0x0)

// freeStreamWait is the part of a miss's wait for a stream that does not depend on
// the path (streamWait): the order of the 80 ms a DoH miss is tried again for.
const freeStreamWait = 100 * time.Millisecond

// streamWait is how long a miss waits for a stream of c before the slot counts as
// full. A server may allow fewer streams than FreeStreamCap. It gives a stream back
// only when its reply is acknowledged, so the new credit reaches us about a round
// trip after the reply, and a burst on a healthy server has to wait up to two round
// trips. A fixed short wait refused such a burst on a far upstream. Half of what is
// left of the deadline is the most, so no miss holds its place until the end.
func streamWait(ctx context.Context, c *quic.Conn) time.Duration {
	wait := freeStreamWait + 2*c.ConnectionStats().SmoothedRTT
	if dl, ok := ctx.Deadline(); ok {
		wait = min(wait, time.Until(dl)/2)
	}
	return wait
}

// doqSlot is one QUIC connection with up to FreeStreamCap queries in flight on it,
// one stream each.
type doqSlot struct {
	addr    string // bootstrap address and port: the only thing it dials
	tc      *tls.Config
	timeout time.Duration
	gap     time.Duration
	// dialHook is for tests: it runs before each dial.
	dialHook func()

	mu       sync.Mutex
	conn     *quic.Conn
	dialing  *dialAttempt
	lastDial time.Time
	inflight int
	closed   bool
}

func newDoQSlot(bootstrap netip.Addr, port string, tc *tls.Config, timeout, gap time.Duration) *doqSlot {
	tc = tc.Clone()
	tc.NextProtos = []string{"doq"}
	tc.MinVersion = tls.VersionTLS13
	return &doqSlot{addr: net.JoinHostPort(bootstrap.String(), port), tc: tc, timeout: timeout, gap: gap}
}

func (s *doqSlot) exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil, errConnClosed
	}
	if s.inflight >= FreeStreamCap {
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

	c, err := s.connection(ctx)
	if err != nil {
		return nil, err
	}
	// The message ID is 0 on a QUIC stream (RFC 9250 section 4.2.1); the stream
	// itself pairs the reply with the query.
	q := req.Copy()
	q.Id = 0
	wire, err := q.Pack()
	if err != nil {
		return nil, fmt.Errorf("resolve: free doq: %w", ErrBadQuery)
	}
	// The server's stream limit bounds the slot as its own cap does (SC 5.2a): a miss
	// that gets no stream finds the slot full. It does not hold its place in the pool
	// until its deadline and then count against the upstream. A health check is not
	// turned away for that, and waits as long as its deadline allows.
	wctx, stop := ctx, context.CancelFunc(func() {})
	if !isCheck(ctx) {
		wctx, stop = context.WithTimeout(ctx, streamWait(ctx, c))
	}
	st, err := c.OpenStreamSync(wctx)
	stop()
	if err != nil {
		if ctx.Err() == nil && wctx.Err() != nil {
			return nil, errSlotFull
		}
		return nil, fmt.Errorf("resolve: free doq: opening a stream: %w", err)
	}
	// An error below ends this stream only. The connection stays for the queries
	// that are still answering on it; a connection that is really gone shows in its
	// own context and is replaced by the next call, at the redial rate.
	fail := func(err error) (*dns.Msg, error) {
		st.CancelRead(doqCodeCancelled)
		st.CancelWrite(doqCodeCancelled)
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = st.SetDeadline(dl)
	}
	framed := append(binary.BigEndian.AppendUint16(make([]byte, 0, len(wire)+2), uint16(len(wire))), wire...)
	if _, err := st.Write(framed); err != nil {
		return fail(fmt.Errorf("resolve: free doq: write: %w", err))
	}
	if err := st.Close(); err != nil { // FIN: no more data from us
		return fail(fmt.Errorf("resolve: free doq: write: %w", err))
	}
	var l [2]byte
	if _, err := io.ReadFull(st, l[:]); err != nil {
		return fail(fmt.Errorf("resolve: free doq: read: %w", err))
	}
	n := int(binary.BigEndian.Uint16(l[:]))
	if n < 12 {
		return fail(ErrBadReply)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(st, buf); err != nil {
		return fail(fmt.Errorf("resolve: free doq: read: %w", err))
	}
	resp, err := readReply(buf)
	if err != nil {
		return fail(err)
	}
	resp.Id = req.Id
	return resp, nil
}

// connection returns the live connection, dialling one when there is none and the
// last dial is at least gap old. Queries that arrive while a dial is out wait for
// it; queries that find a failed dial inside the gap get errRedial at once. As for
// a connSlot, the dial runs on its own and no query waits past its own deadline.
func (s *doqSlot) connection(ctx context.Context) (*quic.Conn, error) {
	for {
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			return nil, errConnClosed
		}
		if c := s.conn; c != nil && c.Context().Err() == nil {
			s.mu.Unlock()
			return c, nil
		}
		d, started := s.dialing, false
		if d == nil {
			if time.Since(s.lastDial) < s.gap {
				s.mu.Unlock()
				return nil, errRedial
			}
			d, started = &dialAttempt{done: make(chan struct{})}, true
			s.dialing, s.lastDial = d, time.Now()
			go s.dialOne(d)
		}
		s.mu.Unlock()
		select {
		case <-d.done:
			if started && d.err != nil {
				return nil, d.err
			}
		case <-ctx.Done():
			return nil, fmt.Errorf("resolve: free doq: %w", ctx.Err())
		}
	}
}

func (s *doqSlot) dialOne(d *dialAttempt) {
	if s.dialHook != nil {
		s.dialHook()
	}
	ctx, cancel := context.WithTimeout(context.Background(), s.timeout)
	defer cancel()
	c, err := quic.DialAddr(ctx, s.addr, s.tc, &quic.Config{MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second})

	s.mu.Lock()
	defer s.mu.Unlock()
	switch {
	case err != nil:
		d.err = fmt.Errorf("resolve: free doq: dial: %w", err)
	case s.closed:
		_ = c.CloseWithError(doqCodeNoError, "")
		d.err = errConnClosed
	default:
		s.conn = c
	}
	s.dialing = nil
	close(d.done)
}

func (s *doqSlot) Close() error {
	s.mu.Lock()
	s.closed = true
	c := s.conn
	s.mu.Unlock()
	if c != nil {
		_ = c.CloseWithError(doqCodeNoError, "")
	}
	return nil
}
