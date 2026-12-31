package resolve

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

// The DoT upstream client is our own (Plan.md T-551 and D52: an upstream client
// that fails the load test is written here).
//
// Why not dnsproxy's: its DoT upstream sends one query on a connection at a time,
// keeps the idle ones in a list, and dials a new TLS connection for every query
// that finds the list empty, with no bound on connections or on handshakes. So a
// burst of misses toward a far upstream costs as many handshakes as there are
// queries in flight, each handshake delays the queries behind it, and a slow one
// makes more of them. A failed or late query also closes its connection and dials
// again. That is the storm in which docs/research/p4-t551.md saw refused
// connections, and the Panel's Upstream mode lets a tenant cause it at will.
//
// This client pipelines (RFC 7766) on at most dotMaxConns connections, with the
// connection code of the free pool (connSlot), and never more. Public resolvers
// and Unbound answer pipelined queries out of order; a resolver that answered
// them one by one would be slow through this client, and the Router's probes
// would show it as such.

const (
	// dotMaxConns bounds the connections to one DoT upstream, as dohMaxConns does
	// for DoH.
	dotMaxConns = 8
	// dotStreams is how many queries one connection carries at once: what public
	// resolvers allow a DoH connection, so eight connections hold the same 800
	// queries in flight that eight DoH connections do.
	dotStreams = 100
	// dotSpill is when another connection is brought into use: only once every one
	// before it has this many queries in flight. A quiet upstream then keeps one
	// connection instead of eight that the server closes as idle one after
	// another, and a busy one is spread out, so one lost segment does not hold
	// back every query.
	dotSpill = 16
	// dotRedialGap is the least time between two dials of one connection, so a
	// server that closes or refuses connections is not dialled in a loop.
	dotRedialGap = time.Second / FreeRedialRate
	// dotKeepAlive finds a peer that went away without closing.
	dotKeepAlive = 30 * time.Second
)

type dotClient struct {
	addr    string
	timeout time.Duration
	slots   []*connSlot
	// gate shares the streams out among the queries; health checks pass it by.
	gate *streamGate
	// failed is the error of the latest dial when that dial failed, nil when it
	// worked: it is what tells an upstream that cannot be reached from a
	// connection that was closed a moment ago and may not be dialled yet.
	failed atomic.Pointer[error]
}

// newDoTClient builds the client for rawURL (tls://name:port, the name being the
// TLS server name) that dials only dial.
func newDoTClient(rawURL string, dial netip.Addr, roots *x509.CertPool, timeout time.Duration) (*dotClient, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme != "tls" || u.Hostname() == "" || u.Port() == "" {
		return nil, fmt.Errorf("%w: dot url", ErrBadAddress)
	}
	target := net.JoinHostPort(dial.String(), u.Port())
	tc := tlsConfig(u.Hostname(), roots)
	// Some providers tell DoT from DoH on a shared port by ALPN, and a redialled
	// connection resumes the session of an earlier one.
	tc.NextProtos = []string{"dot"}
	tc.ClientSessionCache = tls.NewLRUClientSessionCache(dotMaxConns)

	c := &dotClient{addr: "tls://" + u.Host, timeout: timeout, gate: newStreamGate(dotMaxConns, dotStreams)}
	open := func(ctx context.Context) (net.Conn, error) {
		d := tls.Dialer{Config: tc, NetDialer: &net.Dialer{KeepAlive: dotKeepAlive}}
		conn, err := d.DialContext(ctx, "tcp", target)
		if err != nil {
			c.failed.Store(&err)
			return nil, err
		}
		c.failed.Store(nil)
		return conn, nil
	}
	for range dotMaxConns {
		s := newConnSlot(open, timeout, dotRedialGap)
		// A health check may take one stream more than the misses can, so a flood
		// of slow names that fills every stream does not make a working upstream
		// look dead.
		s.limit, s.checkRoom, s.everyWaiter = dotStreams, 1, true
		c.slots = append(c.slots, s)
	}
	return c, nil
}

// pick chooses the connection for one query: the first with fewer than dotSpill
// in flight, else the least loaded one that has a stream left. It returns nil
// when there is none; skip is a bit for each slot not to be chosen.
func (c *dotClient) pick(ctx context.Context, skip uint) (*connSlot, int) {
	best, at, least := (*connSlot)(nil), 0, 0
	for i, s := range c.slots {
		if skip&(1<<i) != 0 {
			continue
		}
		n, _ := s.load()
		if n >= s.room(ctx) {
			continue
		}
		if n < dotSpill {
			return s, i
		}
		if best == nil || n < least {
			best, at, least = s, i, n
		}
	}
	return best, at
}

// anyLive says whether some connection is up.
func (c *dotClient) anyLive() bool {
	for _, s := range c.slots {
		if _, live := s.load(); live {
			return true
		}
	}
	return false
}

// Exchange sends req and returns the reply, within one timeout. With every stream
// taken it waits its turn for one (gate.go) rather than opening a connection beyond
// the pool.
func (c *dotClient) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	if isCheck(ctx) {
		return c.send(ctx, req)
	}
	t, err := c.gate.acquire(ctx)
	if err != nil {
		return nil, fmt.Errorf("dot: %w", err)
	}
	// A connection carries what this client says it does, so the gate's limit never
	// moves and whether a reply came makes no difference to it.
	defer t.done(false)
	resp, err := c.send(t.ctx, req)
	if err != nil && t.recalled() {
		return nil, fmt.Errorf("dot: %w", ErrStreamShare)
	}
	return resp, err
}

// send puts the query on one of the connections, within ctx.
func (c *dotClient) send(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	var skip uint // connections that may not be dialled yet
	lost := 0     // connections that closed under this query
	for {
		if s, i := c.pick(ctx, skip); s != nil {
			resp, err := s.exchange(ctx, req)
			switch {
			case errors.Is(err, errSlotFull): // another query took the last stream
				continue
			case errors.Is(err, errRedial):
				skip |= 1 << i
				continue
			case errors.Is(err, errConnClosed) && lost < 2 && ctx.Err() == nil:
				// A server closes an idle connection when it likes, and the query
				// that was on its way over it is asked again.
				lost++
				continue
			}
			if err != nil {
				return nil, fmt.Errorf("dot: %w", err)
			}
			return resp, nil
		}
		// No connection to take. With none up and the latest dial failed, the
		// upstream cannot be reached and the caller should try another at once.
		if skip != 0 && !c.anyLive() {
			if e := c.failed.Load(); e != nil {
				return nil, fmt.Errorf("dot: dial: %w", *e)
			}
		}
		skip = 0
		// The gate gave this query a stream, so some slot has room: the one with
		// it was closed a moment ago and may not be dialled yet, or a health
		// check holds its last stream for a while.
		select {
		case <-time.After(dotRedialGap):
		case <-ctx.Done():
			return nil, fmt.Errorf("dot: %w", ctx.Err())
		}
	}
}

// Address is the scheme, host and port.
func (c *dotClient) Address() string { return c.addr }

// Close ends every connection. The upstream is not used after it.
func (c *dotClient) Close() error {
	for _, s := range c.slots {
		_ = s.Close()
	}
	return nil
}
