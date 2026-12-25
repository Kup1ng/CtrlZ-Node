package listen

// The anti-amplification limit of the QUIC listeners (RFC 9000 8.1): until the address of a client
// is validated, the server may send it at most three times what it received from it. The node asks
// for a Retry only under load (quic.go, handshakes.verify), so in ordinary running this limit is all
// that keeps DoQ and DoH3 from being a reflector: an Initial with a victim's address as its source
// makes the node send its certificate to the victim. The limit is quic-go's, so a bump of it can
// weaken it without a line of ours changing.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
)

// countingRelay stands between a QUIC client and a listener, forwards only the first allow
// datagrams of the client and, of the listener's, only the first back, and counts the bytes of both
// directions as they cross it. Everything dropped is what a peer that does not own the address
// would never have sent or seen.
type countingRelay struct {
	addr string
	// in is what reached the listener, out what the listener sent: the two sides of the limit.
	in, out atomic.Int64
}

func newCountingRelay(t *testing.T, server string, allow, back int) *countingRelay {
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
	r := &countingRelay{addr: l.LocalAddr().String()}
	sa := net.UDPAddrFromAddrPort(netip.MustParseAddrPort(server))
	var client atomic.Pointer[net.UDPAddr]
	go func() {
		buf := make([]byte, 65535)
		for sent := 0; ; {
			n, from, err := l.ReadFromUDP(buf)
			if err != nil {
				return
			}
			if sent == allow {
				continue
			}
			sent++
			client.Store(from)
			r.in.Add(int64(n)) // before the write, so no answer is ever counted ahead of its cause
			_, _ = s.WriteToUDP(buf[:n], sa)
		}
	}()
	go func() {
		buf := make([]byte, 65535)
		for got := 0; ; got++ {
			n, _, err := s.ReadFromUDP(buf)
			if err != nil {
				return
			}
			r.out.Add(int64(n))
			if c := client.Load(); got < back && c != nil {
				_, _ = l.WriteToUDP(buf[:n], c)
			}
		}
	}()
	return r
}

// largeChain makes the fixture serve a certificate chain far past three Initials, so that the limit
// is what stops the server and not the end of what it has to say. It repeats the leaf: nobody
// verifies it here, the replies never reach the client.
func largeChain(size int) fixOpt {
	return func(f *fixture) {
		inner := f.cfg.GetCertificate
		f.cfg.GetCertificate = func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
			c, err := inner(h)
			if err != nil || c == nil {
				return c, err
			}
			big := *c
			big.Certificate = nil
			for n := 0; n < size; n += len(c.Certificate[0]) {
				big.Certificate = append(big.Certificate, c.Certificate[0])
			}
			return &big, nil
		}
	}
}

// serverDatagram is the size of the datagrams the listeners send during a handshake: quic-go's
// default, which quic.go does not change.
const serverDatagram = 1280

// One Initial that is never followed up gets at most three times its own size back, plus what is
// left of one datagram, retransmissions included, until the listener gives the handshake up. quic-go
// looks at the limit before each datagram it writes and then writes a whole one, so the last datagram
// may cross the line. To the byte three times holds for an Initial of 1280 (quic-go's own client).
// The smallest Initial QUIC allows, 1200 bytes, gets 3840, which is 3.2 times; one of 1281 gets four
// datagrams, 5120 bytes, which is just under 4 times and the worst an attacker can choose. A smaller
// server datagram would only move that size (with datagrams of 1200, 1201 in gives 4800 out). The
// bound here is three times the Initial, rounded up to the server's next whole datagram, and no
// datagram more.
//
// The control runs the same client, relay and certificate with Retry forced: there the second Initial
// carries a token, the address is validated, and the listener sends far more than three times what it
// got. So the certificate is large enough, and the counter sees enough, for a listener without the
// limit to fail the first half.
//
// Mutations caught (all in a copy of quic-go, this is the library's rule): isAmplificationLimited
// returning false, amplificationFactor 4, and a server that takes an address for validated on its
// first Initial.
func TestQUICSendsAtMostThreeTimesToAnUnvalidatedAddress(t *testing.T) {
	short := withSettings(func(s *limits.ListenerSettings) {
		if s.Transport == DoQ || s.Transport == DoH3 {
			s.HandshakeTimeout = 2 * time.Second // long enough for several probe timeouts
		}
	})
	for _, c := range []struct {
		tr   Transport
		alpn string
	}{{DoQ, "doq"}, {DoH3, "h3"}} {
		// initial starts a handshake through r with a first datagram of size bytes and returns:
		// nothing of it is waited for.
		initial := func(t *testing.T, f *fixture, r *countingRelay, size uint16) {
			conf := f.tlsConf("", c.alpn)
			// The post-quantum key share would take the ClientHello into a second datagram, and
			// the server has nothing to answer with until it holds all of it.
			conf.CurvePreferences = []tls.CurveID{tls.X25519}
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() {
				defer close(done)
				if conn, err := quic.DialAddr(ctx, r.addr, conf, &quic.Config{InitialPacketSize: size}); err == nil {
					_ = conn.CloseWithError(0, "")
				}
			}()
			t.Cleanup(func() { cancel(); <-done })
		}

		// The last size is the worst case: one byte past what three datagrams cover in full.
		for _, size := range []uint16{1200, serverDatagram, serverDatagram + 1} {
			t.Run(fmt.Sprintf("%s/unvalidated, Initial of %d", c.tr, size), func(t *testing.T) {
				f := newFixture(t, withTransports(c.tr), short, largeChain(12<<10))
				r := newCountingRelay(t, f.addr(c.tr), 1, 0)
				initial(t, f, r, size)
				for end := time.Now().Add(3 * time.Second); f.srv.hs.pending.Load() == 0; time.Sleep(time.Millisecond) {
					if time.Now().After(end) {
						t.Fatal("the handshake never started: the test measured nothing")
					}
				}
				for end := time.Now().Add(6 * time.Second); f.srv.hs.pending.Load() != 0; time.Sleep(10 * time.Millisecond) {
					if time.Now().After(end) {
						t.Fatal("the listener did not give the handshake up")
					}
				}
				// It sends nothing after that; wait until what it did send has all arrived.
				last, since := r.out.Load(), time.Now()
				for ; time.Since(since) < 200*time.Millisecond; time.Sleep(10 * time.Millisecond) {
					if n := r.out.Load(); n != last {
						last, since = n, time.Now()
					}
				}
				in, out := r.in.Load(), r.out.Load()
				t.Logf("%d bytes in, %d bytes out", in, out)
				if in != int64(size) {
					t.Fatalf("%d bytes reached the listener, want one datagram of %d", in, size)
				}
				// Under two times its size the server did not get as far as its certificate, and
				// the limit was never reached.
				if out <= 2*in {
					t.Fatalf("%d bytes out for %d in: the server did not send its flight, the test measured nothing", out, in)
				}
				limit := (3*in + serverDatagram - 1) / serverDatagram * serverDatagram
				if out > limit {
					t.Fatalf("%d bytes sent to an unvalidated address that sent %d, the bound is %d", out, in, limit)
				}
			})
		}

		t.Run(c.tr.String()+"/control, validated by Retry", func(t *testing.T) {
			f := newFixture(t, withTransports(c.tr), short, largeChain(12<<10), withForceRetry())
			r := newCountingRelay(t, f.addr(c.tr), 2, 1) // Initial, Retry, Initial with the token
			initial(t, f, r, serverDatagram)
			for end := time.Now().Add(5 * time.Second); ; time.Sleep(10 * time.Millisecond) {
				in, out := r.in.Load(), r.out.Load()
				if in >= 2*serverDatagram && out > 3*in {
					t.Logf("%d bytes in, %d bytes out", in, out)
					return
				}
				if time.Now().After(end) {
					t.Fatalf("%d bytes out for %d in from a validated address: this measure cannot see an amplification", out, in)
				}
			}
		})
	}
}
