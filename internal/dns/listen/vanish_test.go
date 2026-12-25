package listen

// A QUIC peer that vanishes, a phone that loses its network, says nothing: no CONNECTION_CLOSE and
// no reset. While an answer is due to it, neither of the node's own deadlines runs (quiet.go: they
// are armed only with nothing unread or unanswered), so the transport's idle timer, QUICMaxIdle, is
// the only thing that ends the connection and gives back its place on the connection limits.

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
)

// cutRelay forwards datagrams both ways between one client and a listener until cut, and from then
// on drops everything, which is all a vanished peer looks like from the listener.
type cutRelay struct {
	addr string
	cut  atomic.Bool
}

func newCutRelay(t *testing.T, server string) *cutRelay {
	t.Helper()
	l, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close(); _ = s.Close() })
	r := &cutRelay{addr: l.LocalAddr().String()}
	sa := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(server))
	var client atomic.Pointer[net.UDPAddr]
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := l.ReadFromUDP(buf)
			if err != nil {
				return
			}
			client.Store(from)
			if !r.cut.Load() {
				_, _ = s.WriteToUDP(buf[:n], sa)
			}
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for {
			n, _, err := s.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if c := client.Load(); c != nil && !r.cut.Load() {
				_, _ = l.WriteToUDP(buf[:n], c)
			}
		}
	}()
	return r
}

// askThrough sends one query over a new connection of tr through addr, on a goroutine, and does not
// wait for the reply. The client ends with the test.
func askThrough(t *testing.T, f *fixture, tr Transport, addr, name string) {
	t.Helper()
	done := make(chan struct{})
	var c qclient
	switch tr {
	case DoQ:
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		conn, err := quic.DialAddr(ctx, addr, f.tlsConf("", "doq"), &quic.Config{})
		if err != nil {
			t.Fatal(err)
		}
		c = &doqClient{conn: conn}
	case DoH3:
		h3 := &http3.Transport{TLSClientConfig: f.tlsConf("", "h3"), QUICConfig: &quic.Config{}}
		c = &doh3Client{f: f, tr: h3, cl: &http.Client{Transport: h3, Timeout: 10 * time.Second}, base: "https://" + addr + "/dns-query"}
	}
	go func() { defer close(done); _, _ = c.exchange(mkq(name, dns.TypeA)) }()
	t.Cleanup(func() { c.close(); <-done })
}

// The place is the connection's slot on the limits. The peer is cut after its query reached the
// handler and before the answer, so what releases the slot is the transport's timer; a peer left
// connected for longer than that timer, with the same answer pending, keeps it (the control).
//
// Mutations caught: MaxIdleTimeout left out of the quic.Config in newQUICBase (the library's own
// 30 s), and a quic-go that does not apply it.
func TestVanishedQUICPeerGivesItsPlaceBack(t *testing.T) {
	// Long enough that a loaded machine does not leave a live peer silent for it, short enough for a test.
	const maxIdle = 1500 * time.Millisecond
	short := withSettings(func(s *limits.ListenerSettings) {
		if s.Transport == DoQ || s.Transport == DoH3 {
			// Our own idle deadline stays at its 10 s, far past the bound below, so it
			// cannot be what ends the connection.
			s.QUICMaxIdle, s.QUICKeepAlive = maxIdle, maxIdle/6
		}
	})
	for _, tr := range []Transport{DoQ, DoH3} {
		t.Run(tr.String(), func(t *testing.T) {
			f := newFixture(t, withTransports(tr), short)
			gate := make(chan struct{})
			f.stub.Gate = gate
			var answered atomic.Bool
			answer := func() {
				if answered.CompareAndSwap(false, true) {
					close(gate)
				}
			}
			t.Cleanup(answer) // before the server closes, which would wait for the handler
			places := func() int { return f.set.Open(tr, "enc-conn-open-node") }

			r := newCutRelay(t, f.addr(tr))
			askThrough(t, f, tr, r.addr, "slow-vanish.example.org.")
			for end := time.Now().Add(5 * time.Second); f.stub.cur.Load() != 1 || places() != 1; time.Sleep(time.Millisecond) {
				if time.Now().After(end) {
					t.Fatalf("the query never reached the handler (%d in it, %d places): the test measured nothing", f.stub.cur.Load(), places())
				}
			}
			// The control: a peer that is there keeps its place well past the transport
			// timer while its answer is due, so what releases it below is the cut.
			for end := time.Now().Add(maxIdle * 3 / 2); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
				if n := places(); n != 1 {
					t.Fatalf("%d places for a peer that answers the keep-alive, want 1", n)
				}
			}
			var transportEnded <-chan struct{}
			if tr == DoH3 {
				transportEnded = onlyConn(t, f.srv.doh3).Context().Done()
			}

			r.cut.Store(true)
			start := time.Now()
			if tr == DoQ {
				for ; places() != 0; time.Sleep(10 * time.Millisecond) {
					if time.Since(start) > 3*maxIdle {
						t.Fatalf("a vanished peer still holds its place %v after it went, QUICMaxIdle is %v", time.Since(start), maxIdle)
					}
				}
				if f.stub.cur.Load() != 1 {
					t.Fatal("the answer was no longer pending when the place came back: the test measured nothing")
				}
			} else {
				select {
				case <-transportEnded:
				case <-time.After(3 * maxIdle):
					t.Fatalf("the connection of a vanished peer still lives after %v, QUICMaxIdle is %v", time.Since(start), maxIdle)
				}
				// On HTTP/3 the connection's goroutine waits for its handlers (doh3.go,
				// serveConn), so the place comes back with the handler's return, which
				// HandlerTimeout bounds; in production it equals QUICMaxIdle.
				t.Logf("connection ended with %d handler pending and %d place held", f.stub.cur.Load(), places())
				answer()
				for ; places() != 0; time.Sleep(10 * time.Millisecond) {
					if time.Since(start) > 3*maxIdle+2*time.Second {
						t.Fatal("the place did not come back after the answer of a connection that had ended")
					}
				}
			}
			d := time.Since(start)
			t.Logf("the place came back %v after the peer went", d)
			// Far sooner would mean that something else than the timer closed it.
			if d < maxIdle/2 {
				t.Fatalf("released after %v, before the transport timer of %v could have run", d, maxIdle)
			}
		})
	}
}

// onlyConn is the one connection a QUIC listener holds.
func onlyConn(t *testing.T, s *doh3Server) *quic.Conn {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.conns) != 1 {
		t.Fatalf("%d connections, want 1", len(s.conns))
	}
	for c := range s.conns {
		return c
	}
	return nil
}
