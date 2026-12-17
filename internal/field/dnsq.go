package field

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

// Proto is a way of asking a node for a DNS answer.
type Proto string

const (
	PlainUDP Proto = "plain-udp"
	PlainTCP Proto = "plain-tcp"
	DoT      Proto = "dot"
	DoH      Proto = "doh"
	DoQ      Proto = "doq"
	DoH3     Proto = "doh3"
)

// Reply is the outcome of one question. A (the answer addresses) lives in memory only:
// no report type holds it, because an answer for a redirected name is PROXY_IP and an
// answer for the Endpoint host name is DNS_IP.
type Reply struct {
	Kind   string // one of the Kind constants; KindOK also for a REFUSED answer
	Rcode  int
	A      []netip.Addr
	TTL    int // smallest TTL of the A records, -1 when there is none
	Open   time.Duration
	Total  time.Duration
	Failed time.Duration // time from the start to the failure, when Kind is not ok
}

// OK reports that an answer came back, whatever its rcode.
func (r Reply) OK() bool { return r.Kind == KindOK }

// Querier asks the node and any plain resolver.
type Querier struct{ c *Config }

// NewQuerier is for a tool outside this package (cmd/ctrlz-probe) that asks one question with
// the same DoQ and DoH3 clients the field run uses, so there is one QUIC client to keep up to
// date and not two.
func NewQuerier(c *Config) *Querier { return &Querier{c} }

// Session is an open connection to a node that answers questions one after another.
// The failover run keeps one open to see when a dead node is noticed.
type Session interface {
	Ask(ctx context.Context, name string) (*dns.Msg, error)
	Close()
}

func question(name string) *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(name), dns.TypeA)
	m.RecursionDesired = true
	return m
}

func summarize(m *dns.Msg) Reply {
	r := Reply{Kind: KindOK, Rcode: m.Rcode, TTL: -1}
	for _, rr := range m.Answer {
		a, ok := rr.(*dns.A)
		if !ok {
			continue
		}
		if ad, ok := netip.AddrFromSlice(a.A); ok {
			r.A = append(r.A, ad.Unmap())
		}
		if t := int(a.Hdr.Ttl); r.TTL < 0 || t < r.TTL {
			r.TTL = t
		}
	}
	return r
}

func (q *Querier) tlsConf(name string, alpn ...string) *tls.Config {
	return &tls.Config{
		ServerName:         name,
		NextProtos:         alpn,
		RootCAs:            q.c.RootCAs,
		InsecureSkipVerify: q.c.Insecure, //nolint:gosec // a lab with a self-signed certificate, asked for by --insecure
		MinVersion:         tls.VersionTLS12,
	}
}

func (q *Querier) addr(ip netip.Addr, port int) string {
	return netip.AddrPortFrom(ip, uint16(port)).String()
}

// Ask opens a session, asks one question and closes it. Plain UDP and TCP have no
// session to open: they send the one packet or connection.
func (q *Querier) Ask(ctx context.Context, p Proto, ip netip.Addr, name string) Reply {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, q.c.Timeout)
	defer cancel()
	s, err := q.Open(ctx, p, ip)
	if err != nil {
		return Reply{Kind: classify(err), Failed: time.Since(start), TTL: -1}
	}
	defer s.Close()
	open := time.Since(start)
	m, err := s.Ask(ctx, name)
	if err != nil {
		return Reply{Kind: classify(err), Failed: time.Since(start), Open: open, TTL: -1}
	}
	r := summarize(m)
	r.Open, r.Total = open, time.Since(start)
	return r
}

// AskResolver asks a plain resolver at an address of its own (a resolver of the line).
func (q *Querier) AskResolver(ctx context.Context, ap netip.AddrPort, name string) Reply {
	start := time.Now()
	ctx, cancel := context.WithTimeout(ctx, q.c.Timeout)
	defer cancel()
	m, err := plainUDPAsk(ctx, ap.String(), question(name))
	if err != nil {
		return Reply{Kind: classify(err), Failed: time.Since(start), TTL: -1}
	}
	r := summarize(m)
	r.Total = time.Since(start)
	return r
}

// Open starts a session of the protocol on the node at ip. The names and ports are the
// Config ones.
func (q *Querier) Open(ctx context.Context, p Proto, ip netip.Addr) (Session, error) {
	pt := q.c.Ports
	switch p {
	case PlainUDP:
		return &plainSession{addr: q.addr(ip, pt.Plain), udp: true}, nil
	case PlainTCP:
		return &plainSession{addr: q.addr(ip, pt.Plain)}, nil
	case DoT:
		d := tls.Dialer{NetDialer: &net.Dialer{}, Config: q.tlsConf(q.c.DoTName, "dot")}
		c, err := d.DialContext(ctx, "tcp", q.addr(ip, pt.DoT))
		if err != nil {
			return nil, err
		}
		return &streamSession{c: c}, nil
	case DoH:
		return q.openDoH(ip), nil
	case DoQ:
		qc, err := quic.DialAddr(ctx, q.addr(ip, pt.DoQ), q.tlsConf(q.c.DoQName, "doq"),
			&quic.Config{HandshakeIdleTimeout: q.c.Timeout, MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second})
		if err != nil {
			return nil, err
		}
		return &doqSession{c: qc}, nil
	case DoH3:
		return q.openDoH3(ip), nil
	}
	return nil, fmt.Errorf("unknown protocol %q", p)
}

// ---- plain ----

type plainSession struct {
	addr string
	udp  bool
}

func (s *plainSession) Close() {}

func (s *plainSession) Ask(ctx context.Context, name string) (*dns.Msg, error) {
	if s.udp {
		return plainUDPAsk(ctx, s.addr, question(name))
	}
	var d net.Dialer
	c, err := d.DialContext(ctx, "tcp", s.addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return framedAsk(ctx, c, question(name))
}

func deadlineOf(ctx context.Context) time.Time {
	if d, ok := ctx.Deadline(); ok {
		return d
	}
	return time.Now().Add(10 * time.Second)
}

// plainUDPAsk sends one datagram and waits for the answer with the same id. A datagram
// with another id is ignored, as a resolver does.
func plainUDPAsk(ctx context.Context, addr string, m *dns.Msg) (*dns.Msg, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	b, err := m.Pack()
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(deadlineOf(ctx))
	if _, err := c.Write(b); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := c.Read(buf)
		if err != nil {
			return nil, err
		}
		r := new(dns.Msg)
		if r.Unpack(buf[:n]) != nil || r.Id != m.Id {
			continue
		}
		return r, nil
	}
}

// framedAsk is a DNS message over a stream: two bytes of length, then the message.
// DoT, plain TCP and a DoQ stream all use it.
func framedAsk(ctx context.Context, c net.Conn, m *dns.Msg) (*dns.Msg, error) {
	b, err := m.Pack()
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(deadlineOf(ctx))
	if _, err := c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)); err != nil {
		return nil, err
	}
	var lb [2]byte
	if _, err := io.ReadFull(c, lb[:]); err != nil {
		return nil, err
	}
	body := make([]byte, binary.BigEndian.Uint16(lb[:]))
	if _, err := io.ReadFull(c, body); err != nil {
		return nil, err
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, errBadReply
	}
	return r, nil
}

var errBadReply = errors.New("bad reply")

type streamSession struct{ c net.Conn }

func (s *streamSession) Close() { _ = s.c.Close() }
func (s *streamSession) Ask(ctx context.Context, name string) (*dns.Msg, error) {
	return framedAsk(ctx, s.c, question(name))
}

// ---- DoQ ----

type doqSession struct{ c *quic.Conn }

func (s *doqSession) Close() { _ = s.c.CloseWithError(0, "") }

func (s *doqSession) Ask(ctx context.Context, name string) (*dns.Msg, error) {
	str, err := s.c.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	m := question(name)
	m.Id = 0 // RFC 9250 section 4.2.1
	b, err := m.Pack()
	if err != nil {
		return nil, err
	}
	_ = str.SetDeadline(deadlineOf(ctx))
	if _, err := str.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...)); err != nil {
		return nil, err
	}
	_ = str.Close()
	all, err := io.ReadAll(io.LimitReader(str, 70000))
	if err != nil {
		return nil, err
	}
	if len(all) < 2 {
		return nil, io.ErrUnexpectedEOF
	}
	r := new(dns.Msg)
	if err := r.Unpack(all[2:]); err != nil {
		return nil, errBadReply
	}
	return r, nil
}

// ---- DoH and DoH3 ----

type dohSession struct {
	cl    *http.Client
	url   string
	close func()
}

func (s *dohSession) Close() { s.close() }

func (s *dohSession) Ask(ctx context.Context, name string) (*dns.Msg, error) {
	m := question(name)
	m.Id = 0 // RFC 8484 section 4.1: the HTTP cache key is the message
	b, err := m.Pack()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.url, bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	resp, err := s.cl.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 70000))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errHTTP
	}
	r := new(dns.Msg)
	if err := r.Unpack(body); err != nil {
		return nil, errBadReply
	}
	return r, nil
}

var errHTTP = errors.New("http status")

func (q *Querier) dohURL(port int) string {
	// The host in the URL is the Endpoint name, so it is the TLS name and the Host
	// header; the connection goes to the address given, not to what the name resolves to.
	return "https://" + q.c.DoHName + ":" + strconv.Itoa(port) + q.c.DoHPath
}

func (q *Querier) openDoH(ip netip.Addr) Session {
	to := q.addr(ip, q.c.Ports.DoH)
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", to)
		},
		TLSClientConfig:     q.tlsConf(q.c.DoHName, "h2", "http/1.1"),
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: q.c.Timeout,
		Proxy:               nil, // never through a proxy of this laptop: the line is the subject
	}
	return &dohSession{cl: &http.Client{Transport: tr}, url: q.dohURL(q.c.Ports.DoH), close: tr.CloseIdleConnections}
}

func (q *Querier) openDoH3(ip netip.Addr) Session {
	to := q.addr(ip, q.c.Ports.DoH3)
	tr := &http3.Transport{
		TLSClientConfig: q.tlsConf(q.c.DoHName),
		QUICConfig:      &quic.Config{HandshakeIdleTimeout: q.c.Timeout, MaxIdleTimeout: 30 * time.Second, KeepAlivePeriod: 10 * time.Second},
		Dial: func(ctx context.Context, _ string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			return quic.DialAddr(ctx, to, tc, qc)
		},
	}
	return &dohSession{cl: &http.Client{Transport: tr}, url: q.dohURL(q.c.Ports.DoH3), close: func() { _ = tr.Close() }}
}
