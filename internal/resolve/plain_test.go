package resolve

// The client of the udp kind (plain.go).

import (
	"context"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
)

// packedReply is the test answer to the query q, after change.
func packedReply(q []byte, change func(*dns.Msg)) []byte {
	req := new(dns.Msg)
	if req.Unpack(q) != nil {
		return nil
	}
	m := answerA(req)
	if change != nil {
		change(m)
	}
	b, err := m.Pack()
	if err != nil {
		return nil
	}
	return b
}

func plainUpstream(t *testing.T, at netip.AddrPort) *Upstream {
	t.Helper()
	u, err := NewUpstream(Config{Kind: commonv1.UpstreamKind_UPSTREAM_KIND_UDP, Address: at.String(), Timeout: 3 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = u.Close() })
	return u
}

// A datagram with another ID, or too short to have one, is passed over without
// being parsed, and the reply behind it is used. Mutations: the library's read
// of a datagram before its ID is matched; a short datagram ending the exchange.
func TestPlainPassesOverAnotherID(t *testing.T) {
	at, pc, ln := plainPair(t)
	var tcp atomic.Int32
	servePlainRaw(pc, ln, func(q []byte) [][]byte {
		// One question whose name runs past the end: it does not parse.
		forged := []byte{q[0] ^ 0xff, q[1], 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0x3f}
		return [][]byte{{q[0], q[1], 0x81}, forged, packedReply(q, nil)}
	}, func(int, []byte) []byte { tcp.Add(1); return nil })
	mustAnswer(t, plainUpstream(t, at), "example.com")
	if n := tcp.Load(); n != 0 {
		t.Fatalf("%d queries went over TCP", n)
	}
}

// The read buffer is the query's EDNS size, so a reply within it needs no TCP.
// Mutation: a buffer of 512 bytes whatever the query says.
func TestPlainReadsUpToTheQuerysSize(t *testing.T) {
	at, pc, ln := plainPair(t)
	servePlainRaw(pc, ln, func(q []byte) [][]byte {
		return [][]byte{packedReply(q, func(m *dns.Msg) {
			for len(m.Answer) < 30 {
				m.Answer = append(m.Answer, m.Answer[0])
			}
		})}
	}, func(int, []byte) []byte { return nil })
	req := query("a-name-long-enough-to-fill.example.com")
	req.SetEdns0(4096, false)
	resp, err := plainUpstream(t, at).Exchange(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Answer) != 30 || resp.Len() <= dns.MinMsgSize {
		t.Fatalf("%d records in %d bytes", len(resp.Answer), resp.Len())
	}
}

// A reply to another question over UDP is asked again over TCP, where a forger
// off the path has nothing to race. Mutation: the reply's question not compared.
func TestPlainAsksAgainOverTCPForAnotherQuestion(t *testing.T) {
	at, pc, ln := plainPair(t)
	var tcp atomic.Int32
	servePlainRaw(pc, ln, func(q []byte) [][]byte {
		return [][]byte{packedReply(q, func(m *dns.Msg) { m.Question[0].Name = "other.example." })}
	}, func(_ int, q []byte) []byte { tcp.Add(1); return packedReply(q, nil) })
	mustAnswer(t, plainUpstream(t, at), "example.com")
	if n := tcp.Load(); n != 1 {
		t.Fatalf("%d queries over TCP, want 1", n)
	}
}

// A connection the upstream closes is tried once more, and once only.
// Mutations: no second attempt; attempts until the deadline.
func TestPlainTriesANetworkErrorOnceMore(t *testing.T) {
	for name, tc := range map[string]struct {
		closed, want int
		ok           bool
	}{
		"the first connection closed": {closed: 1, want: 2, ok: true},
		"every connection closed":     {closed: 1000, want: 2},
	} {
		t.Run(name, func(t *testing.T) {
			at, pc, ln := plainPair(t)
			var conns atomic.Int32
			counted := &countingListener{Listener: ln, n: &conns}
			servePlainRaw(pc, counted, func(q []byte) [][]byte { return [][]byte{truncated(q)} },
				func(conn int, q []byte) []byte {
					if conn < tc.closed {
						return nil
					}
					return packedReply(q, nil)
				})
			resp, err := plainUpstream(t, at).Exchange(context.Background(), query("example.com"))
			if (err == nil) != tc.ok {
				t.Fatalf("%v %v", resp, err)
			}
			if n := conns.Load(); n != int32(tc.want) {
				t.Fatalf("%d connections, want %d", n, tc.want)
			}
		})
	}
}

type countingListener struct {
	net.Listener
	n *atomic.Int32
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err == nil {
		l.n.Add(1)
	}
	return c, err
}
