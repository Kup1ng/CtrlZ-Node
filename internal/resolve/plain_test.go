package resolve

// The client of the udp kind (plain.go).

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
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

// udpSeen is one datagram the silent part of a test upstream read.
type udpSeen struct {
	q    []byte
	from net.Addr
}

// udpUpstream is a plain upstream over UDP only: serve is called for the n-th
// datagram (from 1) with all read so far, and count says how many arrived.
func udpUpstream(t *testing.T, serve func(pc net.PacketConn, seen []udpSeen)) (netip.AddrPort, func() []udpSeen) {
	t.Helper()
	at, pc, _ := plainPair(t)
	var mu sync.Mutex
	var seen []udpSeen
	go func() {
		buf := make([]byte, 4096)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			mu.Lock()
			seen = append(seen, udpSeen{append([]byte(nil), buf[:n]...), from})
			all := slices.Clone(seen)
			mu.Unlock()
			if serve != nil {
				serve(pc, all)
			}
		}
	}()
	return at, func() []udpSeen {
		mu.Lock()
		defer mu.Unlock()
		return slices.Clone(seen)
	}
}

func plainWithin(t *testing.T, at netip.AddrPort, timeout time.Duration) *Upstream {
	t.Helper()
	u, err := NewUpstream(Config{Kind: commonv1.UpstreamKind_UPSTREAM_KIND_UDP, Address: at.String(), Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = u.Close() })
	return u
}

func firstAddr(t *testing.T, m *dns.Msg) string {
	t.Helper()
	if m == nil || len(m.Answer) == 0 {
		t.Fatalf("no answer: %v", m)
	}
	a, ok := m.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("not an address: %v", m.Answer[0])
	}
	return a.A.String()
}

func addrReply(q []byte, addr string) []byte {
	return packedReply(q, func(m *dns.Msg) { m.Answer[0].(*dns.A).A = net.ParseIP(addr) })
}

// A lost datagram is repaired by the same query, ID included, from the same
// socket, and a forged reply ahead of the real one is still passed over.
// Mutations: no resend; a resend with another ID; a resend on a new socket that
// the read does not follow.
func TestPlainSendsALostQueryAgain(t *testing.T) {
	at, seen := udpUpstream(t, func(pc net.PacketConn, s []udpSeen) {
		if len(s) < 2 {
			return // the first datagram is lost
		}
		forged := addrReply(s[1].q, "192.0.2.66")
		forged[0] ^= 0xff
		_, _ = pc.WriteTo(forged, s[1].from)
		_, _ = pc.WriteTo(addrReply(s[1].q, "192.0.2.7"), s[1].from)
	})
	start := time.Now()
	resp, err := plainWithin(t, at, 2*time.Second).Exchange(context.Background(), query("example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if got := firstAddr(t, resp); got != "192.0.2.7" {
		t.Fatalf("answered %s", got)
	}
	if d := time.Since(start); d < 900*time.Millisecond {
		t.Fatalf("answered after %s: the resend did not wait for half of the timeout", d)
	}
	s := seen()
	if len(s) != 2 || !bytes.Equal(s[0].q, s[1].q) || s[0].from.String() != s[1].from.String() {
		t.Fatalf("%d datagrams, or not the same query from the same port", len(s))
	}
}

// A slow upstream that answers the first send after the resend went out: that
// reply wins and the one to the resend is ignored. Mutation: the first socket
// given up at the resend; the later reply taking the place of the first.
func TestPlainTakesTheFirstReplyAfterAResend(t *testing.T) {
	at, _ := udpUpstream(t, func(pc net.PacketConn, s []udpSeen) {
		if len(s) != 2 {
			return
		}
		_, _ = pc.WriteTo(addrReply(s[0].q, "192.0.2.1"), s[0].from)
		_, _ = pc.WriteTo(addrReply(s[1].q, "192.0.2.2"), s[0].from)
	})
	resp, err := plainWithin(t, at, 2*time.Second).Exchange(context.Background(), query("example.com"))
	if err != nil {
		t.Fatal(err)
	}
	if got := firstAddr(t, resp); got != "192.0.2.1" {
		t.Fatalf("answered %s, want the first reply", got)
	}
}

// An upstream that never answers gets the query exactly twice, and the exchange
// ends at its own deadline. One that answers at once gets it once. Mutations: a
// timer that repeats; a resend that does not wait; a resend that pushes the
// deadline out.
func TestPlainSendsTwiceAtMost(t *testing.T) {
	at, seen := udpUpstream(t, nil)
	start := time.Now()
	_, err := plainWithin(t, at, time.Second).Exchange(context.Background(), query("example.com"))
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("%v", err)
	}
	if d := time.Since(start); d > 1900*time.Millisecond {
		t.Fatalf("gave up after %s with a timeout of 1s", d)
	}
	time.Sleep(200 * time.Millisecond)
	if n := len(seen()); n != 2 {
		t.Fatalf("%d datagrams, want 2", n)
	}

	at, seen = udpUpstream(t, func(pc net.PacketConn, s []udpSeen) {
		_, _ = pc.WriteTo(packedReply(s[len(s)-1].q, nil), s[len(s)-1].from)
	})
	mustAnswer(t, plainWithin(t, at, time.Second), "example.com")
	time.Sleep(700 * time.Millisecond)
	if n := len(seen()); n != 1 {
		t.Fatalf("%d datagrams to an upstream that answered at once", n)
	}
}

// The half is of the time the exchange has: a caller whose share ends before the
// upstream's timeout still gets its resend, and one that has given up gets none.
// Mutations: half of the upstream's timeout whatever the context says; a resend
// sent at once.
func TestPlainResendsWithinTheCallersDeadline(t *testing.T) {
	at, seen := udpUpstream(t, nil)
	u := plainWithin(t, at, 20*time.Second)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	_, _ = u.Exchange(ctx, query("example.com"))
	time.Sleep(200 * time.Millisecond)
	if n := len(seen()); n != 2 {
		t.Fatalf("%d datagrams within a 1s share, want 2", n)
	}

	at, seen = udpUpstream(t, nil)
	ctx, cancel = context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	time.AfterFunc(200*time.Millisecond, cancel)
	_, _ = plainWithin(t, at, 20*time.Second).Exchange(ctx, query("example.com"))
	time.Sleep(1200 * time.Millisecond)
	if n := len(seen()); n != 1 {
		t.Fatalf("%d datagrams for a call that was given up, want 1", n)
	}
}

// One client serves every account. An account whose names never answer gets its
// own share of the saved resends and, after that, what its own lookups earn, so
// another account's lost datagram is still repaired. Mutations: no share for an
// account; a share of the whole burst.
func TestPlainResendsAreSharedBetweenAccounts(t *testing.T) {
	const calls = 30
	var lost atomic.Bool // the second account's first datagram has been lost
	at, seen := udpUpstream(t, func(pc net.PacketConn, s []udpSeen) {
		last := s[len(s)-1]
		m := new(dns.Msg)
		if m.Unpack(last.q) != nil || m.Question[0].Name != "other.example." || lost.CompareAndSwap(false, true) {
			return
		}
		_, _ = pc.WriteTo(packedReply(last.q, nil), last.from)
	})
	u := plainWithin(t, at, time.Second)
	silent := account.With(context.Background(), account.ID{1})
	var wg sync.WaitGroup
	for range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = u.Exchange(silent, query("silent.example.com"))
		}()
	}
	wg.Wait()
	time.Sleep(200 * time.Millisecond)
	// A call that starts late earns credit after others have spent some.
	if n := len(seen()); n < calls+accountBurst || n > calls+accountBurst+calls/resendCost {
		t.Fatalf("%d datagrams for %d silent queries of one account", n, calls)
	}
	ctx, cancel := context.WithTimeout(account.With(context.Background(), account.ID{2}), 5*time.Second)
	defer cancel()
	if _, err := u.Exchange(ctx, query("other.example")); err != nil {
		t.Fatalf("the other account's lost datagram was not repaired: %v", err)
	}
}

// The accounts that are remembered are bounded, and an account whose exchanges
// have paid its credit back is not one of them. Mutations: no bound; an entry
// kept when nothing of it is in use.
func TestPlainRemembersABoundedNumberOfAccounts(t *testing.T) {
	var b resendBudget
	as := func(i int) context.Context {
		return account.With(context.Background(), account.ID{byte(i), byte(i >> 8)})
	}
	for i := range resendAccounts + 50 {
		if !b.take(as(i)) {
			t.Fatalf("account %d got no resend", i)
		}
		for range resendCost { // other lookups refill the node's credit
			b.earn(context.Background())
		}
	}
	if n := len(b.of); n != resendAccounts {
		t.Fatalf("%d accounts remembered", n)
	}
	for i := range resendAccounts + 50 {
		for range resendCost {
			b.earn(as(i))
		}
	}
	if n := len(b.of); n != 0 {
		t.Fatalf("%d accounts remembered with nothing in use", n)
	}
}

// An upstream that is slow to everything is not sent everything twice: after the
// burst, one exchange in resendCost is. Mutation: no budget on the resends.
func TestPlainResendsAreBounded(t *testing.T) {
	const calls = 40
	at, seen := udpUpstream(t, nil)
	u := plainWithin(t, at, time.Second)
	var wg sync.WaitGroup
	for range calls {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = u.Exchange(context.Background(), query("example.com"))
		}()
	}
	wg.Wait()
	time.Sleep(200 * time.Millisecond)
	// A call that starts late earns credit after others have spent some, so
	// there is room above the burst.
	if n := len(seen()); n < calls+resendBurst || n > calls+resendBurst+calls/resendCost {
		t.Fatalf("%d datagrams for %d queries", n, calls)
	}
}
