package resolve

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sync"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

// The client of the udp upstream kind is our own (Plan.md D66, extended by lane
// NWIRE). It is the path to both Unbounds, on the identified and on the free
// side, and dnsproxy's plain client parses a reply itself with no place to look
// at the bytes first (NODE-DNS-1).
//
// It keeps what dnsproxy's did: a new connected socket, so a new source port, for
// each exchange; a read buffer of the query's EDNS size; TCP after a truncated
// reply or a reply to another question; and one more attempt after a network
// error. It differs in that a datagram with another ID is passed over without
// being parsed, and in that a query with no reply at half of its time is sent
// once more (see resendBudget), so one lost datagram is not a SERVFAIL.

// headerSize is the length of a DNS message header.
const headerSize = 12

// A resend costs resendCost exchanges' worth of credit, and resendBurst resends
// can be saved up, of which one account can have accountBurst. resendAccounts
// bounds the accounts whose credit in use is remembered.
const (
	resendCost     = 5
	resendBurst    = 10
	accountBurst   = 2
	resendAccounts = 1024
)

// resendBudget bounds the load the resends add. A lost datagram is rare, so a
// small share of the queries is enough to repair loss; an upstream that is alive
// but slow to everything would otherwise get every query twice, which is the
// load it is least able to take. Over time at most one exchange in resendCost is
// sent again, plus a burst of resendBurst. The zero value is a full budget, so a
// quiet node's first lost datagram is repaired.
//
// One client serves every account of the node, and an account can pick names that
// never answer. So an account also has a credit of its own, earned by its own
// exchanges at the same rate, with a burst of accountBurst: past that burst it
// spends on resends no more than it brings in, and the other accounts keep
// theirs. A lookup of no account (a health check) is held to the node's alone.
type resendBudget struct {
	mu    sync.Mutex
	spent int                // credit in use; 0 is full
	of    map[account.ID]int // the same of each account; one not here has all of its own
}

// earn counts one exchange of the account ctx carries.
func (b *resendBudget) earn(ctx context.Context) {
	id, named := account.From(ctx)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.spent = max(b.spent-1, 0)
	if v, ok := b.of[id]; named && ok {
		if v > 1 {
			b.of[id] = v - 1
		} else {
			delete(b.of, id)
		}
	}
}

// take pays for one resend of the account ctx carries, or says there is no credit
// for it.
func (b *resendBudget) take(ctx context.Context) bool {
	id, named := account.From(ctx)
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.spent+resendCost > resendCost*resendBurst {
		return false
	}
	if named {
		v, ok := b.of[id]
		if v+resendCost > resendCost*accountBurst {
			return false
		}
		if !ok && len(b.of) >= resendAccounts {
			// One that is forgotten has all of its own again, which the node's
			// credit still bounds.
			for other := range b.of {
				delete(b.of, other)
				break
			}
		}
		if b.of == nil {
			b.of = map[account.ID]int{}
		}
		b.of[id] = v + resendCost
	}
	b.spent += resendCost
	return true
}

type plainClient struct {
	addr    string // numeric ip:port, so nothing is ever looked up
	timeout time.Duration
	resends resendBudget
}

// Exchange sends req as it is, its ID included, and returns the reply to that ID.
func (c *plainClient) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	wire, err := req.Pack()
	if err != nil {
		return nil, fmt.Errorf("plain: cannot pack the query: %w", ErrBadQuery)
	}
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	size := dns.MinMsgSize
	if o := req.IsEdns0(); o != nil {
		size = max(size, int(o.UDPSize()))
	}

	c.resends.earn(ctx)
	// Half of the time this exchange really has: the timeout, or less when the
	// caller's share of its deadline ends sooner. Nothing is extended, so a
	// second upstream is tried no later than without the resend.
	dl, _ := ctx.Deadline()
	resendAt := time.Now().Add(time.Until(dl) / 2)
	b, err := again(ctx, func() ([]byte, error) { return c.datagram(ctx, wire, size, resendAt) })
	if err != nil {
		return nil, err
	}
	// A truncated reply is not parsed: TCP has the whole of it, and a server may
	// have cut it in the middle of a record.
	if b[2]&0x02 == 0 {
		m, err := readReply(b)
		if err != nil {
			return nil, err
		}
		if len(m.Question) == 1 && sameQuestion(m.Question[0], req.Question[0]) {
			return m, nil
		}
	}
	b, err = again(ctx, func() ([]byte, error) { return c.stream(ctx, wire) })
	if err != nil {
		return nil, err
	}
	if binary.BigEndian.Uint16(b) != req.Id {
		return nil, ErrBadReply
	}
	return readReply(b)
}

// again makes one attempt, and a second one after a network error: a connection
// the upstream closed, or a refused datagram while it restarts. When the call's
// time is over its error is the context's, so a deadline stays a deadline.
func again(ctx context.Context, attempt func() ([]byte, error)) ([]byte, error) {
	b, err := attempt()
	var ne net.Error
	if err != nil && ctx.Err() == nil && (errors.As(err, &ne) || errors.Is(err, io.EOF)) {
		b, err = attempt()
	}
	if err == nil {
		return b, nil
	}
	if ctx.Err() != nil {
		err = ctx.Err()
	}
	return nil, fmt.Errorf("plain: %w", err)
}

// dial opens a socket for one attempt. The end of ctx, and no socket timer of its
// own, ends a read or a write on it.
func (c *plainClient) dial(ctx context.Context, network string) (net.Conn, func(), error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, c.addr)
	if err != nil {
		return nil, nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Unix(1, 0)) })
	return conn, func() { stop(); _ = conn.Close() }, nil
}

// datagram sends the query over UDP and returns the first datagram that carries
// its ID. Another ID is a late reply to an earlier query, or a forgery: it is not
// parsed and the read goes on.
//
// With no such reply at resendAt the same bytes are sent again on the same
// socket, once for the whole exchange: the second attempt of again starts after
// resendAt when the first one has resent, and then arms nothing. Same socket, same ID and same source port:
// a reply to either send is accepted by the checks above and by no looser ones, a
// forger has no more to guess than before and no more time, and the first
// acceptable reply ends the read, so a later one finds the socket closed.
func (c *plainClient) datagram(ctx context.Context, wire []byte, size int, resendAt time.Time) ([]byte, error) {
	conn, done, err := c.dial(ctx, "udp")
	if err != nil {
		return nil, err
	}
	defer done()
	if _, err := conn.Write(wire); err != nil {
		return nil, err
	}
	// After the one retry of a network error the time may be past: that attempt
	// has just been sent, and a send at once would be a duplicate, not a repair.
	if d := time.Until(resendAt); d > 0 {
		// A timer and no read deadline: the end of ctx is what sets the socket's
		// deadline (dial), and a second deadline here could undo it.
		t := time.AfterFunc(d, func() {
			if ctx.Err() != nil || !c.resends.take(ctx) {
				return
			}
			// A failed resend must not lose the reply to the first send, so its
			// error is not acted on: the read goes on to the same deadline.
			_, _ = conn.Write(wire)
		})
		defer t.Stop()
	}
	buf := make([]byte, size)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= headerSize && buf[0] == wire[0] && buf[1] == wire[1] {
			return buf[:n], nil
		}
	}
}

// stream sends the query over TCP and returns the one frame that comes back.
func (c *plainClient) stream(ctx context.Context, wire []byte) ([]byte, error) {
	conn, done, err := c.dial(ctx, "tcp")
	if err != nil {
		return nil, err
	}
	defer done()
	dc := &dns.Conn{Conn: conn}
	if _, err := dc.Write(wire); err != nil {
		return nil, err
	}
	// ReadMsgHeader reads the frame and parses nothing when it is given no header.
	return dc.ReadMsgHeader(nil)
}

// Address is the address it dials.
func (c *plainClient) Address() string { return c.addr }

// Close has nothing to release: each exchange closes its own socket.
func (c *plainClient) Close() error { return nil }
