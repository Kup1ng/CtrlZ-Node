package resolve

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

// The streams of the identified DoH and DoT clients (gate.go): waiting is free, and no
// account takes what another needs.

// viaRowUpstream is a DoH row through a location, its exit a plain dial to at.
func viaRowUpstream(t *testing.T, at netip.AddrPort, roots *x509.CertPool, timeout time.Duration) *Upstream {
	t.Helper()
	u, err := NewUpstream(Config{Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOH, Address: "named.invalid:8443",
		BootstrapIP: netip.MustParseAddr("192.0.2.9"), TLSName: testHost, RootCAs: roots, Timeout: timeout, ViaLocation: 7,
		Via: func(ctx context.Context, _ uint32, _ netip.AddrPort) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", at.String())
		}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = u.Close() })
	return u
}

// fastNames asks n fast names of ctx's account, 5 ms apart, and fails on one that is
// not answered within a second; then it sends a health check.
func fastNames(t *testing.T, u *Upstream, ctx context.Context, n int) {
	t.Helper()
	var failed atomic.Int64
	var first atomic.Pointer[error]
	var asked sync.WaitGroup
	for range n {
		asked.Add(1)
		go func() {
			defer asked.Done()
			ctx, cancel := context.WithTimeout(ctx, time.Second)
			defer cancel()
			if _, err := u.Exchange(ctx, query("fast.example.com")); err != nil {
				failed.Add(1)
				first.CompareAndSwap(nil, &err)
			}
		}()
		time.Sleep(5 * time.Millisecond)
	}
	check, cancel := context.WithTimeout(asCheck(context.Background()), time.Second)
	defer cancel()
	if _, err := u.Exchange(check, query("fast.example.com")); err != nil {
		t.Errorf("the health check during the flood: %v", err)
	}
	asked.Wait()
	if got := failed.Load(); got != 0 {
		t.Errorf("%d of %d fast names of the other account failed: %v", got, n, *first.Load())
	}
}

// A query whose loan is called back ends at once with ErrStreamShare, which moves no
// health, on both clients. Mutation caught: the cancelled exchange given to the Router as
// a failure of the upstream.
func TestRecalledQueryIsOurOwnRefusal(t *testing.T) {
	for _, kind := range []string{"dot", "doh"} {
		t.Run(kind, func(t *testing.T) {
			cert, roots := testCert(t)
			u, busy := shareUpstream(t, kind, cert, roots, 2*time.Second, 10*time.Second)
			// Ten streams in all, so a handful of queries fills the gate.
			switch c := u.u.(type) {
			case *dotClient:
				c.gate = newStreamGate(1, 10)
			case *dohClient:
				c.gate = newStreamGate(1, 10)
			}
			ended := make(chan error, 10)
			ask := func(ctx context.Context) {
				go func() {
					_, err := u.Exchange(ctx, query("slow.example.com"))
					ended <- err
				}()
			}
			// One account: 2 of its share and 3 loans; the rest of the gate is others'.
			for range 5 {
				ask(account.With(context.Background(), account.ID{1}))
			}
			serverHolds(t, busy, 5)
			for range 5 {
				ask(context.Background())
			}
			serverHolds(t, busy, 10)
			ctx, cancel := context.WithTimeout(account.With(context.Background(), account.ID{2}), time.Second)
			defer cancel()
			if _, err := u.Exchange(ctx, query("fast.example.com")); err != nil {
				t.Fatalf("a query within its share with every stream taken: %v", err)
			}
			if err := <-ended; !errors.Is(err, ErrStreamShare) {
				t.Fatalf("the query whose loan was called back: %v", err)
			}
			for range 9 {
				if err := <-ended; err != nil {
					t.Fatalf("another query: %v", err)
				}
			}
		})
	}
}

// A server with far fewer streams than the gate assumes: one account floods slow names
// from a fresh client, its loans with them, and the fast names of another account are
// all answered, on a plain row and on one through a location. Mutations caught: no loan
// called back (the loans hold every stream of the server until the timeout), a recalled
// query not ended, and, on the row through a location, a full pool told as a redial
// (the gate never learns the server and calls nothing back).
func TestLoansComeBackFromAServerWithFewStreams(t *testing.T) {
	for _, kind := range []string{"doh", "via"} {
		t.Run(kind, func(t *testing.T) {
			cert, roots := testCert(t)
			// 40 a connection is 320 in all, under the half of the streams one account may
			// hold; through a location, where that half is 256, 20 a connection is 160.
			streams := 40
			if kind == "via" {
				streams = 20
			}
			at, _ := startDoHStreams(t, cert, 3*time.Second, streams)
			u := newDoHStreamUpstream(t, at, roots, 5*time.Second)
			if kind == "via" {
				u = viaRowUpstream(t, at, roots, 5*time.Second)
			}
			flooder := account.With(context.Background(), account.ID{1})
			var wg sync.WaitGroup
			var shed, other atomic.Int64
			for range 450 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					switch _, err := u.Exchange(flooder, query("slow.example.com")); {
					case errors.Is(err, ErrStreamShare):
						shed.Add(1)
					case err != nil:
						other.Add(1)
					}
				}()
				time.Sleep(time.Millisecond)
			}
			time.Sleep(time.Second) // past dohDialSettle: a refusal now counts
			fastNames(t, u, account.With(context.Background(), account.ID{2}), 50)
			wg.Wait()
			t.Logf("the flooding account: %d turned away or called back, %d failed otherwise", shed.Load(), other.Load())
		})
	}
}

// A row through a location carries 512 exchanges, and they are shared out as the gate's
// streams: two accounts flood it with slow names, and the fast names of a third are all
// answered and the health check passes. Mutations caught: the gate left at the 800 of a
// direct row behind a bound that knows no account (the two accounts fill the row), and
// no bound at all.
func TestViaDoHStreamsAreSharedByAccount(t *testing.T) {
	cert, roots := testCert(t)
	at, srv := startDoHStreams(t, cert, 3*time.Second, 100)
	u := viaRowUpstream(t, at, roots, 5*time.Second)
	var wg sync.WaitGroup
	flood := func(id, endpoint byte, n int) {
		ctx := asSource(id, endpoint, false)
		for range n {
			wg.Add(1)
			go func() {
				defer wg.Done()
				_, _ = u.Exchange(ctx, query("slow.example.com"))
			}()
			time.Sleep(time.Millisecond)
		}
	}
	// The first account from two Endpoints, then a second one.
	flood(1, 1, 400)
	flood(1, 2, 100)
	flood(3, 1, 400)
	// Past half of the row, or as far as it gets on a slow runner: the server answers no
	// slow name for three seconds.
	for end := time.Now().Add(time.Second); srv.busy.Load() <= viaInflight*3/4 && time.Now().Before(end); {
		time.Sleep(5 * time.Millisecond)
	}
	held := srv.busy.Load()
	fastNames(t, u, as(2), 50)
	if now := srv.busy.Load(); held > viaInflight || now > viaInflight {
		t.Errorf("the server held %d, then %d, want at most %d", held, now, viaInflight)
	}
	if held <= viaInflight/2 {
		t.Errorf("the server held %d: the flood did not reach the row's bound", held)
	}
	t.Logf("the server held %d", held)
	wg.Wait()
}

// A health check that arrives while a row opens its connections is refused a place like
// anyone, and leaves the gate as it is. Once they stand, a refusal means that the server
// has no more, and the check does ask for room. Mutation caught: check calling makeRoom
// whatever settled says, which cut the row from 512 streams to what was in flight.
func TestCheckOnAnOpeningRowLeavesTheGate(t *testing.T) {
	cert, roots := testCert(t)
	at, _ := startDoHStreams(t, cert, 0, 100)
	u := viaRowUpstream(t, at, roots, 5*time.Second)
	c := u.u.(*boundedDoH).c
	const inFlight = 120
	for range inFlight {
		if _, err := c.gate.acquire(asSource(1, 1, false)); err != nil {
			t.Fatal(err)
		}
	}
	state := func() (limit, loans int) {
		c.gate.mu.Lock()
		defer c.gate.mu.Unlock()
		return c.gate.limit, c.gate.loans.Len()
	}
	_, lent := state()
	if lent == 0 {
		t.Fatal("no stream is on loan, so a recall would not show")
	}
	check := func() {
		t.Helper()
		before := c.refusals.Load()
		ctx, cancel := context.WithTimeout(asCheck(context.Background()), 200*time.Millisecond)
		defer cancel()
		if _, err := u.Exchange(ctx, query("a.example.com")); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("the check ended with %v, want its deadline: it was not refused a place", err)
		}
		if c.refusals.Load() == before {
			t.Fatal("the check was never refused a place")
		}
	}

	c.mu.Lock()
	c.dialing = viaConns
	c.mu.Unlock()
	check()
	if limit, loans := state(); limit != viaInflight || loans != lent {
		t.Fatalf("a check while the row opens: limit %d and %d loans, want %d and %d", limit, loans, viaInflight, lent)
	}

	c.mu.Lock()
	c.dialing = 0
	for range viaConns {
		mine, other := net.Pipe()
		t.Cleanup(func() { _ = other.Close() })
		c.track(mine)
	}
	c.dialed = time.Now().Add(-2 * dohDialSettle)
	c.mu.Unlock()
	check()
	if limit, loans := state(); limit >= inFlight || loans >= lent {
		t.Fatalf("a check on a full row: limit %d and %d loans, want both lowered (%d in flight, %d lent)", limit, loans, inFlight, lent)
	}
}

func newDoHStreamUpstream(t *testing.T, at netip.AddrPort, roots *x509.CertPool, timeout time.Duration) *Upstream {
	t.Helper()
	u, err := NewUpstream(Config{Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOH, Address: net.JoinHostPort("127.0.0.1", strconv.Itoa(int(at.Port()))),
		RootCAs: roots, Timeout: timeout})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = u.Close() })
	return u
}

// Queries that wait for a stream do not ask the dialer again and again. Mutation
// caught: the wait on a ticker, where each waiting query goes through net/http and is
// refused a dial every few milliseconds (tens of thousands of refusals here).
func TestDoHFullPoolDoesNotPollTheDialer(t *testing.T) {
	cert, roots := testCert(t)
	at, _ := startDoHStreams(t, cert, 300*time.Millisecond, 100)
	u := newDoHStreamUpstream(t, at, roots, 20*time.Second)
	c := u.u.(*dohClient)
	if n, err := atOnce(context.Background(), u, 800, "a.example.com"); n != 0 {
		t.Fatalf("%d of 800 failed: %v", n, err)
	}
	before := c.refusals.Load()
	// Fewer than the queue takes (800 behind 800 in flight): a refusal or two that
	// lowers the gate's limit for a moment must not turn a query away.
	const queries = 1400
	if n, err := atOnce(context.Background(), u, queries, "a.example.com"); n != 0 {
		t.Fatalf("%d of %d failed: %v", n, queries, err)
	}
	got := c.refusals.Load() - before
	t.Logf("%d refusals for %d queries, %d of which waited", got, queries, queries-800)
	if got > queries/4 {
		t.Fatalf("%d refusals of a dial for %d queries", got, queries)
	}
}

// A server that allows fewer streams than public resolvers do: the client learns it
// from a refusal and waits for a stream, instead of trying again and again. Mutation
// caught: refused not lowering the gate's limit (about ten refusals a waiting query),
// or looking again on a timer.
func TestDoHServerWithFewStreams(t *testing.T) {
	cert, roots := testCert(t)
	at, _ := startDoHStreams(t, cert, 200*time.Millisecond, 10)
	u := newDoHStreamUpstream(t, at, roots, 20*time.Second)
	c := u.u.(*dohClient)
	// The first wave opens the pool and learns the server. Some of it may fail: the
	// server resets a burst onto a connection whose settings are not read yet.
	n, err := atOnce(context.Background(), u, 800, "a.example.com")
	t.Logf("the first wave: %d of 800 failed (%v), %d refusals", n, err, c.refusals.Load())
	time.Sleep(2 * dohDialSettle)
	c.mu.Lock()
	dialled := c.total
	c.mu.Unlock()
	before := c.refusals.Load()
	const queries = 800
	if n, err := atOnce(context.Background(), u, queries, "a.example.com"); n != 0 {
		t.Fatalf("%d of %d failed: %v", n, queries, err)
	}
	got := c.refusals.Load() - before
	c.mu.Lock()
	redialled := c.total - dialled
	c.mu.Unlock()
	t.Logf("%d refusals for %d queries over 80 streams, %d connections dialled meanwhile", got, queries, redialled)
	if got > queries/2 {
		t.Fatalf("%d refusals of a dial for %d queries", got, queries)
	}
}

// Two accounts: one asks slow names a thousand a second, which would take every stream
// within a second; the other's fast names are all answered, and the upstream's health
// check passes. The first has the idle streams, up to half use and its share, and is
// refused at once above that. Mutations caught: no share by account (the fast names
// wait behind the slow ones and time out), a share not taken from the context, the share
// as a hard cap (one account alone is held to a tenth of an idle upstream), and a health
// check counted against the streams.
func TestUpstreamStreamsAreSharedByAccount(t *testing.T) {
	for _, kind := range []string{"dot", "doh"} {
		t.Run(kind, func(t *testing.T) {
			cert, roots := testCert(t)
			u, busy := shareUpstream(t, kind, cert, roots, 3*time.Second, 5*time.Second)
			slow := account.With(context.Background(), account.ID{1})
			fast := account.With(context.Background(), account.ID{2})

			var wg sync.WaitGroup
			var shed, other atomic.Int64
			stop := time.Now().Add(2500 * time.Millisecond)
			wg.Add(1)
			go func() {
				defer wg.Done()
				tick := time.NewTicker(10 * time.Millisecond)
				defer tick.Stop()
				for i := 0; time.Now().Before(stop); <-tick.C {
					for range 10 {
						i++
						name := fmt.Sprintf("slow-%d.example.com", i)
						wg.Add(1)
						go func() {
							defer wg.Done()
							_, err := u.Exchange(slow, query(name))
							switch {
							case errors.Is(err, ErrStreamShare):
								shed.Add(1)
							case err != nil:
								other.Add(1)
							}
						}()
					}
				}
			}()
			time.Sleep(1200 * time.Millisecond) // long enough to have taken every stream

			var failed atomic.Int64
			var first atomic.Pointer[error]
			var asked sync.WaitGroup
			for range 100 {
				asked.Add(1)
				go func() {
					defer asked.Done()
					ctx, cancel := context.WithTimeout(fast, time.Second)
					defer cancel()
					if _, err := u.Exchange(ctx, query("fast.example.com")); err != nil {
						failed.Add(1)
						first.CompareAndSwap(nil, &err)
					}
				}()
				time.Sleep(5 * time.Millisecond)
			}
			check, cancel := context.WithTimeout(asCheck(context.Background()), time.Second)
			defer cancel()
			if _, err := u.Exchange(check, query("fast.example.com")); err != nil {
				t.Errorf("the health check during the flood: %v", err)
			}
			held := busy.Load()
			asked.Wait()
			wg.Wait()
			if n := failed.Load(); n != 0 {
				t.Errorf("%d of 100 fast names of the other account failed: %v", n, *first.Load())
			}
			if most := int64(800/2+accountShare(800)) + 20; held > most { // half, and room for the check
				t.Errorf("the server held %d queries of one account, want at most %d", held, most)
			}
			if held <= int64(2*accountShare(800)) {
				t.Errorf("the server held %d queries of the one busy account: it was not lent the idle streams", held)
			}
			if shed.Load() < 500 {
				t.Errorf("%d queries of the flooding account were refused, the flood did not reach its share", shed.Load())
			}
			t.Logf("refused %d, failed otherwise %d, server held %d", shed.Load(), other.Load(), held)
		})
	}
}

// shareUpstream is an upstream of the kind with a test server that allows 100 streams a
// connection and delays every name but fast.*, and how many queries that server holds.
func shareUpstream(t *testing.T, kind string, cert tls.Certificate, roots *x509.CertPool, delay, timeout time.Duration) (*Upstream, *atomic.Int64) {
	t.Helper()
	if kind == "dot" {
		at, srv := startPipeDoT(t, cert, pipeDoTOptions{delay: delay})
		return newDoTUpstream(t, at, roots, timeout), &srv.busy
	}
	at, srv := startDoHStreams(t, cert, delay, 100)
	return newDoHStreamUpstream(t, at, roots, timeout), &srv.busy
}

// lateDeadline is a context whose time is up by its deadline alone: what a query sees
// whose deadline passes between the last look at Err and the write.
type lateDeadline struct{ context.Context }

func (lateDeadline) Deadline() (time.Time, bool) { return time.Now().Add(-time.Second), true }

// A query whose time has run out leaves the connection it shares alone, and the other
// queries on it are answered. Mutations caught: the write deadline taken from the
// query (the write fails and closes the connection), and no look at Err before the
// write (a query nobody waits for is sent).
func TestLateQueryKeepsTheSharedConnection(t *testing.T) {
	cert, roots := testCert(t)
	at, srv := startPipeDoT(t, cert, pipeDoTOptions{delay: 500 * time.Millisecond})
	u := newDoTUpstream(t, at, roots, 5*time.Second)
	c := u.u.(*dotClient)
	slow := make(chan error, 1)
	go func() {
		_, err := c.Exchange(context.Background(), query("slow.example.com"))
		slow <- err
	}()
	serverHolds(t, &srv.busy, 1)

	ended, cancel := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancel()
	if _, err := c.Exchange(ended, query("fast.ended.example.com")); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("a query whose time had run out: %v", err)
	}
	if _, err := c.Exchange(lateDeadline{context.Background()}, query("fast.late.example.com")); err != nil {
		t.Fatalf("a query whose deadline passed as it wrote: %v", err)
	}
	if err := <-slow; err != nil {
		t.Fatalf("the query already on the connection: %v", err)
	}
	if got := srv.hits.conns.Load(); got != 1 {
		t.Fatalf("%d handshakes, want 1: the connection was closed", got)
	}
	if got := srv.hits.n.Load(); got != 2 {
		t.Fatalf("the server answered %d queries, want 2: the ended one was sent", got)
	}
}

// A member with no stream for this account is passed over and not blamed: the walk
// asks the next one, and the error says why when none had one. Mutations caught: the
// refusal counted in liveFails (one account moves the order for all), and the cause
// lost from the router's error (a shared fetch is not asked again).
func TestRouterPassesOverAMemberWithNoStreamForTheAccount(t *testing.T) {
	shed := exchangerFunc(func(context.Context, *dns.Msg) (*dns.Msg, error) {
		return nil, fmt.Errorf("dot: %w", ErrStreamShare)
	})
	other := &fake{name: "other"}
	two := newTestRouter(t, RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, Upstreams: []Member{
		{ID: id(1), X: shed, Every: 3600 * time.Second}, {ID: id(2), X: other, Every: 3600 * time.Second}}})
	one := newTestRouter(t, RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, Upstreams: []Member{
		{ID: id(1), X: shed, Every: 3600 * time.Second}}})
	for range 2 * failsToDown {
		if got := who(t, two, "a.example.com", dns.TypeA); got != "other" {
			t.Fatalf("answered by %s", got)
		}
		_, _, err := one.Exchange(context.Background(), query("a.example.com"))
		if !errors.Is(err, ErrStreamShare) || !errors.Is(err, ErrNoPath) {
			t.Fatalf("no member had a stream: %v", err)
		}
	}
	for _, r := range []*Router{two, one} {
		if n := r.ups[0].liveFails.Load(); n != 0 {
			t.Fatalf("%d live failures counted for refusals of our own", n)
		}
	}
}

// A reply that fails the name, of a walk on which a member had no stream for the account, comes
// with ErrStreamShare: the member turned away might have answered, so whoever shared the fetch
// must not be told this reply. Without such a member the same reply comes alone, and so does one
// that ends the walk before the member is reached. Mutations caught: the error lost beside a
// reply, the one that ends the walk included, given although no member was turned away, or the
// reply dropped for it.
func TestAFailingReplyOfAWalkThatTurnedAMemberAwaySaysSo(t *testing.T) {
	shed := exchangerFunc(func(context.Context, *dns.Msg) (*dns.Msg, error) {
		return nil, fmt.Errorf("dot: %w", ErrStreamShare)
	})
	replies := func(rcode int) Exchanger {
		return exchangerFunc(func(_ context.Context, q *dns.Msg) (*dns.Msg, error) {
			m := new(dns.Msg)
			m.SetRcode(q, rcode)
			return m, nil
		})
	}
	// The caller's check refuses every reply that is no SERVFAIL and no REFUSED.
	ctx := WithReplyCheck(context.Background(), func(m *dns.Msg) bool {
		return m.Rcode != dns.RcodeSuccess
	})
	for name, rcode := range map[string]int{"SERVFAIL": dns.RcodeServerFailure, "REFUSED": dns.RcodeRefused,
		"a reply the check refuses": dns.RcodeSuccess, "NOTIMP": dns.RcodeNotImplemented, "FORMERR": dns.RcodeFormatError} {
		// The walk goes past a SERVFAIL, a REFUSED and a refused reply, and ends on any other.
		ends := rcode == dns.RcodeNotImplemented || rcode == dns.RcodeFormatError
		for order, members := range map[string][]Exchanger{
			"turned away first": {shed, replies(rcode)},
			"turned away last":  {replies(rcode), shed},
			"none turned away":  {replies(rcode), replies(rcode)},
		} {
			r := newTestRouter(t, RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, Upstreams: []Member{
				{ID: id(1), X: members[0], Every: 3600 * time.Second}, {ID: id(2), X: members[1], Every: 3600 * time.Second}}})
			resp, _, err := r.Exchange(ctx, query("a.example.com"))
			if resp == nil || resp.Rcode != rcode {
				t.Fatalf("%s, %s: reply %v", name, order, resp)
			}
			if order == "none turned away" || (ends && order == "turned away last") {
				if err != nil {
					t.Fatalf("%s, %s: %v", name, order, err)
				}
			} else if !errors.Is(err, ErrStreamShare) || errors.Is(err, ErrNoPath) {
				t.Fatalf("%s, %s: %v", name, order, err)
			}
		}
	}
}
