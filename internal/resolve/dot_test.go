package resolve

import (
	"context"
	"crypto/x509"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
)

// The DoT upstream client (dot.go, T-551). The server is startPipeDoT, which
// answers pipelined queries out of order as RFC 7766 asks.

func newDoTUpstream(t *testing.T, at netip.AddrPort, roots *x509.CertPool, timeout time.Duration) *Upstream {
	t.Helper()
	u, err := NewUpstream(Config{Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOT, Address: at.String(), RootCAs: roots, Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = u.Close() })
	return u
}

// atOnce sends n queries for name together and returns how many failed, with one
// of the errors.
func atOnce(ctx context.Context, u *Upstream, n int, name string) (failed int64, example error) {
	var wg sync.WaitGroup
	var bad atomic.Int64
	var first atomic.Pointer[error]
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := u.Exchange(ctx, query(name)); err != nil {
				bad.Add(1)
				first.CompareAndSwap(nil, &err)
			}
		}()
	}
	wg.Wait()
	if e := first.Load(); e != nil {
		example = *e
	}
	return bad.Load(), example
}

// serverHolds waits until a test server is answering n queries at once.
func serverHolds(t *testing.T, busy *atomic.Int64, n int64) {
	t.Helper()
	for end := time.Now().Add(10 * time.Second); busy.Load() != n; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the server holds %d queries, want %d", busy.Load(), n)
		}
	}
}

// A burst of misses toward a far upstream is carried by the pool, and the next
// burst by the same connections. Mutation caught: dnsproxy's client back in
// NewUpstream, or any that dials for a query with no idle connection (the server
// then sees about one handshake a query).
func TestDoTClientPipelinesOnItsPool(t *testing.T) {
	cert, roots := testCert(t)
	at, srv := startPipeDoT(t, cert, pipeDoTOptions{delay: 100 * time.Millisecond})
	u := newDoTUpstream(t, at, roots, 20*time.Second)
	for wave := range 3 {
		if n, err := atOnce(context.Background(), u, 400, "a.example.com"); n != 0 {
			t.Fatalf("wave %d: %d of 400 failed: %v", wave, n, err)
		}
		if got := srv.hits.conns.Load(); got > dotMaxConns {
			t.Fatalf("wave %d: %d handshakes, want at most %d", wave, got, dotMaxConns)
		}
	}
	if got := srv.peak.Load(); got > dotMaxConns {
		t.Fatalf("%d connections at once, want at most %d", got, dotMaxConns)
	}
}

// A quiet upstream keeps one connection. Mutation caught: pick choosing slots in
// turn, which opens eight that the server then closes as idle one after another.
func TestDoTClientKeepsOneConnectionWhenQuiet(t *testing.T) {
	cert, roots := testCert(t)
	at, srv := startPipeDoT(t, cert, pipeDoTOptions{})
	u := newDoTUpstream(t, at, roots, 10*time.Second)
	for i := range 20 {
		if _, err := u.Exchange(context.Background(), query("a.example.com")); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	if got := srv.hits.conns.Load(); got != 1 {
		t.Fatalf("%d handshakes for 20 queries one after another, want 1", got)
	}
}

// With every stream taken a query waits for one. Mutation caught: Exchange
// failing when pick finds nothing (some 200 queries here then fail), or opening a
// connection beyond the pool.
func TestDoTClientWaitsForAStream(t *testing.T) {
	cert, roots := testCert(t)
	at, srv := startPipeDoT(t, cert, pipeDoTOptions{delay: 200 * time.Millisecond})
	u := newDoTUpstream(t, at, roots, 20*time.Second)
	if n, err := atOnce(context.Background(), u, dotMaxConns*dotStreams+200, "a.example.com"); n != 0 {
		t.Fatalf("%d failed: %v", n, err)
	}
	if got := srv.hits.conns.Load(); got > dotMaxConns {
		t.Fatalf("%d handshakes, want at most %d", got, dotMaxConns)
	}
}

// A health check gets through when slow names hold every stream. Mutation caught:
// checkRoom 0, where the check waits for a stream and the Router would mark a
// working upstream as dead.
func TestDoTCheckHasItsOwnStream(t *testing.T) {
	cert, roots := testCert(t)
	// The server reads past the client's bound, so only the client can hold the
	// check back.
	at, srv := startPipeDoT(t, cert, pipeDoTOptions{delay: 4 * time.Second, perConn: 2 * dotStreams})
	u := newDoTUpstream(t, at, roots, 20*time.Second)
	done := make(chan int64, 1)
	go func() {
		n, _ := atOnce(context.Background(), u, dotMaxConns*dotStreams, "slow.example.com")
		done <- n
	}()
	serverHolds(t, &srv.busy, dotMaxConns*dotStreams)
	ctx, cancel := context.WithTimeout(asCheck(context.Background()), 2*time.Second)
	defer cancel()
	if _, err := u.Exchange(ctx, query("fast.example.com")); err != nil {
		t.Fatalf("the check did not get through: %v", err)
	}
	if n := <-done; n != 0 {
		t.Fatalf("%d of the slow queries failed", n)
	}
}

// A connection the server closes under a query costs that query nothing: it is
// asked again on another. Mutation caught: no retry on errConnClosed, or no other
// slot tried when the closed one may not be dialled yet.
func TestDoTClientAsksAgainWhenTheServerCloses(t *testing.T) {
	cert, roots := testCert(t)
	// Each connection answers one query and drops the next.
	at, srv := startPipeDoT(t, cert, pipeDoTOptions{dropAfter: 1})
	u := newDoTUpstream(t, at, roots, 10*time.Second)
	for i := range 12 {
		if _, err := u.Exchange(context.Background(), query("a.example.com")); err != nil {
			t.Fatalf("query %d: %v", i, err)
		}
	}
	if got := srv.hits.conns.Load(); got < 2 {
		t.Fatalf("%d handshakes, the server never closed a connection", got)
	}
}

// Queries that wait for a dial that fails all get its error, so each can go to
// the next upstream while it still has time. The listener takes a connection and
// closes it 300 ms later, so a dial is long and certain to fail. Mutation caught:
// everyWaiter false, where the waiting queries dial again one after another and
// the last of them gives up only at its deadline.
func TestDoTClientGivesEveryWaiterTheDialError(t *testing.T) {
	var ln net.Listener
	port := scanPorts(t, func(p int) error {
		var err error
		ln, err = net.Listen("tcp", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(p)).String())
		return err
	})
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				time.Sleep(300 * time.Millisecond)
				_ = c.Close()
			}()
		}
	}()
	_, roots := testCert(t)
	u := newDoTUpstream(t, netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)), roots, 10*time.Second)
	start := time.Now()
	n, _ := atOnce(context.Background(), u, 64, "a.example.com")
	if n != 64 {
		t.Fatalf("%d of 64 failed against a server that speaks no TLS", n)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("the last query gave up after %s, want about one dial", took)
	}
}
