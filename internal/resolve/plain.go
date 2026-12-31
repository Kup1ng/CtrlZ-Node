package resolve

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"github.com/miekg/dns"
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
// being parsed.

// headerSize is the length of a DNS message header.
const headerSize = 12

type plainClient struct {
	addr    string // numeric ip:port, so nothing is ever looked up
	timeout time.Duration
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

	b, err := again(ctx, func() ([]byte, error) { return c.datagram(ctx, wire, size) })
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
func (c *plainClient) datagram(ctx context.Context, wire []byte, size int) ([]byte, error) {
	conn, done, err := c.dial(ctx, "udp")
	if err != nil {
		return nil, err
	}
	defer done()
	if _, err := conn.Write(wire); err != nil {
		return nil, err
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
