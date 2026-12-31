package resolve

// The class split of a free pool (T-403-node-dns-1), against a real DoT, DoH and
// DoQ server that holds the slow names it is asked, on ports of freepool_test.go.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/freelimit"
)

// holder answers every query, the ones for a "slow" name only once released.
type holder struct {
	held    atomic.Int64 // slow queries the server has and has not answered
	release chan struct{}
}

func newHolder() *holder { return &holder{release: make(chan struct{})} }

func (h *holder) answer(req *dns.Msg) *dns.Msg {
	if strings.HasPrefix(req.Question[0].Name, "slow") {
		h.held.Add(1)
		<-h.release
		h.held.Add(-1)
	}
	return answerA(req)
}

// The servers answer each query on a goroutine of its own, so a held name holds
// its stream and nothing behind it.

func startHoldingDoT(t *testing.T, h *holder, cert tls.Certificate) int {
	t.Helper()
	ln, port := freeListen(t, func(a string) (net.Listener, error) { return net.Listen("tcp", a) })
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	t.Cleanup(func() { _ = tlsLn.Close() })
	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				var wmu sync.Mutex
				for {
					var l [2]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					b := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(c, b); err != nil {
						return
					}
					req := new(dns.Msg)
					if req.Unpack(b) != nil || len(req.Question) != 1 {
						return
					}
					go func() {
						out, err := h.answer(req).Pack()
						if err != nil {
							return
						}
						wmu.Lock()
						defer wmu.Unlock()
						_, _ = c.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
					}()
				}
			}()
		}
	}()
	return port
}

func startHoldingDoH(t *testing.T, h *holder, cert tls.Certificate) int {
	t.Helper()
	ln, port := freeListen(t, func(a string) (net.Listener, error) { return net.Listen("tcp", a) })
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, err := io.ReadAll(io.LimitReader(r.Body, 65535))
			req := new(dns.Msg)
			if err != nil || req.Unpack(raw) != nil || len(req.Question) != 1 {
				http.Error(w, "bad", http.StatusBadRequest)
				return
			}
			out, err := h.answer(req).Pack()
			if err != nil {
				http.Error(w, "pack", http.StatusInternalServerError)
				return
			}
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(out)
		}),
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return port
}

func startHoldingDoQ(t *testing.T, h *holder) (int, *x509.CertPool) {
	t.Helper()
	f, roots := startDoQFake(t, h.answer)
	return f.port, roots.RootCAs
}

// A flood of slow names from spoofable sources takes at most half of the streams
// of a dot, doh or doq upstream; a proven client is answered beside it, and the
// health check is answered when the proven ones hold all they may.
//
// Mutations: admit without the class test (the flood reaches the server with 127
// names and the proven client is refused); WithUnverified not read by admit
// (the same); no stream kept for the check (the proven fill takes 128 and the
// check is refused); release that does not give the class count back (the last
// unverified query is refused).
func TestFreePoolSlowUnverifiedMissesLeaveStreamsForTheProven(t *testing.T) {
	for _, c := range []struct {
		name  string
		kind  commonv1.UpstreamKind
		start func(*testing.T, *holder) (int, *x509.CertPool)
	}{
		{"dot", commonv1.UpstreamKind_UPSTREAM_KIND_DOT, func(t *testing.T, h *holder) (int, *x509.CertPool) {
			cert, roots := testCert(t)
			return startHoldingDoT(t, h, cert), roots
		}},
		{"doh", commonv1.UpstreamKind_UPSTREAM_KIND_DOH, func(t *testing.T, h *holder) (int, *x509.CertPool) {
			cert, roots := testCert(t)
			return startHoldingDoH(t, h, cert), roots
		}},
		{"doq", commonv1.UpstreamKind_UPSTREAM_KIND_DOQ, startHoldingDoQ},
	} {
		t.Run(c.name, func(t *testing.T) {
			h := newHolder()
			port, roots := c.start(t, h)
			var once sync.Once
			release := func() { once.Do(func() { close(h.release) }) }
			// Registered after the server's, so it runs before the server closes.
			t.Cleanup(release)

			// The timeout is far past the test, so no held query frees its stream by
			// itself while the counts are read.
			p, err := NewFreePool(Config{Kind: c.kind, Address: fmt.Sprintf("%s:%d", testHost, port),
				BootstrapIP: netip.MustParseAddr("127.0.0.1"), RootCAs: roots, Timeout: 60 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Close() })
			const streams = FreeTLSConns * FreeStreamCap
			proven := context.Background()
			spoofable := freelimit.WithUnverified(proven)
			// One query at a time until both connections are up, so that a cold dial is
			// no part of the counts below.
			for i := range 8 {
				if _, err := p.Exchange(proven, qn(i)); err != nil {
					t.Fatalf("warm-up %d: %v", i, err)
				}
			}

			var wg sync.WaitGroup
			var refused, failed atomic.Int64
			slow := func(ctx context.Context, name string) {
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, err := p.Exchange(ctx, query(name))
					switch {
					case errors.Is(err, ErrFreePoolFull):
						refused.Add(1)
					case err != nil:
						failed.Add(1)
						t.Logf("%s: %v", name, err)
					}
				}()
			}
			settle := func(what string, held, full int64) {
				t.Helper()
				deadline := time.Now().Add(30 * time.Second)
				for h.held.Load() != held || refused.Load() != full {
					if time.Now().After(deadline) {
						t.Fatalf("%s: the server holds %d (want %d), %d refused (want %d), %d failed",
							what, h.held.Load(), held, refused.Load(), full, failed.Load())
					}
					time.Sleep(5 * time.Millisecond)
				}
			}

			const flood = 200 // more than the 128 streams of the pool
			for i := range flood {
				slow(spoofable, fmt.Sprintf("slow%d.example.com", i))
			}
			settle("the spoofed flood", streams/2, flood-streams/2)

			if resp, err := p.Exchange(proven, query("fast.example.com")); err != nil || len(resp.Answer) != 1 {
				t.Fatalf("a proven miss beside the flood: %v %v", resp, err)
			}
			if _, err := p.Exchange(spoofable, query("fast2.example.com")); !errors.Is(err, ErrFreePoolFull) {
				t.Fatalf("a spoofable miss beside the flood: %v", err)
			}

			// The proven ones may take the rest but one.
			for i := range streams/2 - 1 {
				slow(proven, fmt.Sprintf("slowp%d.example.com", i))
			}
			settle("the proven fill", streams-1, flood-streams/2)
			if _, err := p.Exchange(proven, query("fast3.example.com")); !errors.Is(err, ErrFreePoolFull) {
				t.Fatalf("a miss when only the check's stream is left: %v", err)
			}
			if resp, err := p.Exchange(asCheck(proven), query("check.example.com")); err != nil || len(resp.Answer) != 1 {
				t.Fatalf("the health check on a full pool: %v %v", resp, err)
			}

			release()
			wg.Wait()
			if n := failed.Load(); n != 0 {
				t.Fatalf("%d held queries failed after the release", n)
			}
			if resp, err := p.Exchange(spoofable, query("fast4.example.com")); err != nil || len(resp.Answer) != 1 {
				t.Fatalf("a spoofable miss after the flood: %v %v", resp, err)
			}
		})
	}
}

// A refusal by the pool is our own bound, not a failure of the member: the router
// must not count it, or a flood moves a working upstream out of the order.
//
// Mutation: Router.Exchange counts ErrFreePoolFull in liveFails (the member's
// count goes up and a check is kicked).
func TestRouterDoesNotBlameAMemberForAFullPool(t *testing.T) {
	full := exchangerFunc(func(context.Context, *dns.Msg) (*dns.Msg, error) { return nil, ErrFreePoolFull })
	r := newTestRouter(t, RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM,
		Upstreams: []Member{{ID: [16]byte{1}, X: full, Every: 3600 * time.Second}}})
	for range 2 * failsToDown {
		_, _, _ = r.Exchange(context.Background(), query("a.example.com"))
	}
	if n := r.ups[0].liveFails.Load(); n != 0 {
		t.Fatalf("%d live failures counted for calls the pool turned away", n)
	}
}

// The dial of a pool connection belongs to the slot: the query that starts it
// waits no longer than its own deadline, so a first upstream that never finishes
// a handshake leaves time for the next one (T-403-node-dns-3).
//
// Mutation: conn (doqSlot.connection) dials on the caller's goroutine: the call
// returns after the pool's own 5 s.
func TestFreePoolDialDoesNotOutliveTheQueryThatStartedIt(t *testing.T) {
	// TCP that accepts and says nothing: the TLS handshake never ends. A UDP socket
	// nobody reads does the same to QUIC.
	ln, tcpPort := freeListen(t, func(a string) (net.Listener, error) { return net.Listen("tcp", a) })
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.Cleanup(func() { _ = c.Close() })
		}
	}()
	pc, udpPort := freeListen(t, func(a string) (net.PacketConn, error) { return net.ListenPacket("udp", a) })
	t.Cleanup(func() { _ = pc.Close() })
	_, roots := testCert(t)

	for _, c := range []struct {
		name string
		kind commonv1.UpstreamKind
		port int
	}{
		{"dot", commonv1.UpstreamKind_UPSTREAM_KIND_DOT, tcpPort},
		{"doq", commonv1.UpstreamKind_UPSTREAM_KIND_DOQ, udpPort},
	} {
		t.Run(c.name, func(t *testing.T) {
			p, err := NewFreePool(Config{Kind: c.kind, Address: fmt.Sprintf("%s:%d", testHost, c.port),
				BootstrapIP: netip.MustParseAddr("127.0.0.1"), RootCAs: roots, Timeout: 5 * time.Second})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = p.Close() })
			ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
			defer cancel()
			started := time.Now()
			if _, err := p.Exchange(ctx, query("a.example.com")); err == nil {
				t.Fatal("an answer from a server that says nothing")
			}
			if d := time.Since(started); d > 2*time.Second {
				t.Fatalf("returned after %v, the query's deadline was 200ms", d)
			}
		})
	}
}
