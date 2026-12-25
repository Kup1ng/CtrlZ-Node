package resolve

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

// The gate of the identified upstream clients (gate.go), with no network.

func as(id byte) context.Context {
	return account.With(context.Background(), account.ID{id})
}

// queued waits until n queries stand in the gate's queue.
func queued(t *testing.T, g *streamGate, n int) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
		g.mu.Lock()
		got := g.queue.Len()
		g.mu.Unlock()
		if got == n {
			return
		}
		if time.Now().After(end) {
			t.Fatalf("%d queries wait, want %d", got, n)
		}
	}
}

func mustTake(t *testing.T, g *streamGate, ctx context.Context) *streamTicket {
	t.Helper()
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	k, err := g.acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// asSource is a lookup of an account from one of its sources.
func asSource(id, endpoint byte, unverified bool) context.Context {
	return account.WithSource(as(id), account.Source{Endpoint: [16]byte{endpoint}, Unverified: unverified})
}

// takeAll takes streams for ctx until the gate refuses one, and returns them.
func takeAll(t *testing.T, g *streamGate, ctx context.Context) (got []*streamTicket) {
	t.Helper()
	for {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		k, err := g.acquire(ctx)
		cancel()
		if errors.Is(err, ErrStreamShare) {
			return got
		}
		if err != nil {
			t.Fatalf("after %d streams: %v", len(got), err)
		}
		if got = append(got, k); len(got) > g.max {
			t.Fatalf("%d streams of %d", len(got), g.max)
		}
	}
}

// takeShare takes streams for ctx while they are of its account's share, and returns
// them: the first loan, or a refusal, ends it.
func takeShare(t *testing.T, g *streamGate, ctx context.Context) (got []*streamTicket) {
	t.Helper()
	for {
		ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		k, err := g.acquire(ctx)
		cancel()
		if errors.Is(err, ErrStreamShare) {
			return got
		}
		if err != nil {
			t.Fatalf("after %d streams: %v", len(got), err)
		}
		if !k.counted {
			k.done(false)
			return got
		}
		if got = append(got, k); len(got) > g.max {
			t.Fatalf("%d streams of %d", len(got), g.max)
		}
	}
}

// inFlight gives every ticket of tickets back, and fails where a count is left behind.
func inFlight(t *testing.T, g *streamGate, tickets ...[]*streamTicket) {
	t.Helper()
	for _, some := range tickets {
		for _, k := range some {
			k.done(false)
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.busy != 0 || len(g.held) != 0 || len(g.unverified) != 0 || len(g.sources) != 0 || len(g.borrowed) != 0 || g.loans.Len() != 0 {
		t.Fatalf("after every stream was given back: busy %d, held %v, unverified %v, sources %v, borrowed %v, %d loans",
			g.busy, g.held, g.unverified, g.sources, g.borrowed, g.loans.Len())
	}
}

// One account alone uses half of an idle upstream, far more than its share, and every
// other account still finds its own. Mutations caught: the share as a hard cap (the
// first account stops at 80 of 800 idle streams), loans with no bound of what is free
// (it takes all 800), and a borrowed stream counted against the share.
func TestStreamGateLendsIdleStreams(t *testing.T) {
	g := newStreamGate(8, 100)
	one := takeAll(t, g, asSource(1, 1, false))
	// 40 of its own (the half of the share that one source has), the rest borrowed
	// while it holds less than is free.
	if len(one) != 400 {
		t.Fatalf("one account alone took %d of 800, want half", len(one))
	}
	// The second has its own 40 and borrows of the half that is left, by the same rule.
	two := takeAll(t, g, asSource(2, 1, false))
	if len(two) != 200 {
		t.Fatalf("a second account took %d while the first floods, want 200", len(two))
	}
	more := takeAll(t, g, asSource(2, 2, false))
	if len(more) != 40 {
		t.Fatalf("another source of the second account took %d, want the rest of its share", len(more))
	}
	// The first account's other source still has the rest of the first one's share.
	other := takeAll(t, g, asSource(1, 2, false))
	if len(other) != 40 {
		t.Fatalf("another source of the flooding account took %d, want 40", len(other))
	}
	inFlight(t, g, one, two, more, other)
}

// Under pressure one source holds at most half of its account's share, and so do the
// lookups that may be spoofed all together. Mutations caught: no cap on a source (one
// device takes the share of its tenant), no cap on the unverified (spoofed packets from
// two linked addresses take it), one source counted for a proven and a spoofed lookup
// of one Endpoint (spoofed packets shut out the Endpoint they claim to be), and no share
// of the account over its sources.
func TestStreamGateKeepsRoomInsideAShare(t *testing.T) {
	g := newStreamGate(8, 100)
	var busy []*streamTicket
	for range 400 {
		busy = append(busy, mustTake(t, g, context.Background()))
	}
	spoofed := takeShare(t, g, asSource(1, 1, true))
	if len(spoofed) != 40 {
		t.Fatalf("one unverified source has %d of its account's share, want 40", len(spoofed))
	}
	if got := takeShare(t, g, asSource(1, 2, true)); len(got) != 0 {
		t.Fatalf("a second unverified source took %d: the unverified have half of the share", len(got))
	}
	// The same Endpoint, proven, has the half that is left.
	proven := takeShare(t, g, asSource(1, 1, false))
	if len(proven) != 40 {
		t.Fatalf("the proven lookups took %d, want 40", len(proven))
	}
	if got := takeShare(t, g, asSource(1, 3, false)); len(got) != 0 {
		t.Fatalf("a further source took %d over the account's share", len(got))
	}
	// A proven source alone is held to half too.
	device := takeShare(t, g, asSource(2, 1, false))
	rest := takeShare(t, g, asSource(2, 2, false))
	if len(device) != 40 || len(rest) != 40 {
		t.Fatalf("a proven source took %d and another %d, want 40 each", len(device), len(rest))
	}
	inFlight(t, g, busy, spoofed, proven, device, rest)
}

// A share counts what waits for a stream as well as what holds one, what is over it is
// refused at once, and a waiter that leaves is no longer counted. Mutations caught: a
// share that does not count the waiting (an account fills the queue), a count that done
// or a cancelled wait does not give back, and a borrower that waits.
func TestStreamGateSharesByAccount(t *testing.T) {
	g := newStreamGate(4, 10)
	share := accountShare(40)
	if share != 8 {
		t.Fatalf("share of 40 streams %d, want 8", share)
	}
	var full []*streamTicket
	for range 40 {
		full = append(full, mustTake(t, g, context.Background()))
	}
	// Every stream is taken: each query of an account within its share waits.
	got := make(chan error, share)
	var cancels []context.CancelFunc
	for i := range share {
		ctx, cancel := context.WithCancel(asSource(1, byte(1+i*2/share), false))
		cancels = append(cancels, cancel)
		go func() { _, err := g.acquire(ctx); got <- err }()
		queued(t, g, i+1)
	}
	start := time.Now()
	if _, err := g.acquire(asSource(1, 3, false)); !errors.Is(err, ErrStreamShare) {
		t.Fatalf("over the share with every stream taken: %v", err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("the refusal of a share waited")
	}
	for _, cancel := range cancels {
		cancel()
	}
	for range share {
		if err := <-got; !errors.Is(err, context.Canceled) {
			t.Fatalf("the waiter whose context ended: %v", err)
		}
	}
	queued(t, g, 0)
	g.mu.Lock()
	left := g.held[account.ID{1}]
	g.mu.Unlock()
	if left != 0 {
		t.Fatalf("waiters that left still count %d", left)
	}
	full[0].done(true)
	full[0].done(true) // a second call gives nothing back
	if g.busy != 39 {
		t.Fatalf("%d streams taken, want 39", g.busy)
	}
	inFlight(t, g, full[1:])
}

// A query on a borrowed stream that the client cannot place is turned away, not queued:
// it would stand before the queries of accounts within their share. The limit it lowers
// stays. Mutation caught: a borrower waiting at the head of the queue.
func TestStreamGateBorrowerDoesNotWait(t *testing.T) {
	g := newStreamGate(8, 100)
	var mine []*streamTicket
	for range 100 {
		mine = append(mine, mustTake(t, g, asSource(1, 1, false)))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	borrowed := mine[99]
	if borrowed.counted {
		t.Fatal("the hundredth stream of one source is within its share")
	}
	if err := borrowed.refused(ctx, true); !errors.Is(err, ErrStreamShare) {
		t.Fatalf("a refused borrower: %v", err)
	}
	borrowed.done(false) // gives nothing back
	g.mu.Lock()
	limit, taken, waiting := g.limit, g.busy, g.queue.Len()
	g.mu.Unlock()
	if limit != 99 || taken != 99 || waiting != 0 {
		t.Fatalf("limit %d, busy %d, %d waiting, want 99, 99, 0", limit, taken, waiting)
	}
	inFlight(t, g, mine[:99])
}

// Waiting queries are woken in the order they came, and their number is bounded.
// Mutations caught: a queue with no bound, and a stream handed to the newest.
func TestStreamGateWakesInTurnAndBoundsTheQueue(t *testing.T) {
	g := newStreamGate(1, 2)
	a, b := mustTake(t, g, context.Background()), mustTake(t, g, context.Background())
	type turn struct {
		n int
		k *streamTicket
	}
	order := make(chan turn, 2)
	for i := range 2 {
		go func() {
			k, err := g.acquire(context.Background())
			if err == nil {
				order <- turn{i, k}
			}
		}()
		queued(t, g, i+1)
	}
	if _, err := g.acquire(context.Background()); !errors.Is(err, ErrStreamShare) {
		t.Fatalf("a third waiter on two streams: %v", err)
	}
	a.done(true)
	first := <-order
	b.done(true)
	second := <-order
	if first.n != 0 || second.n != 1 {
		t.Fatalf("woken in the order %d, %d", first.n, second.n)
	}
}

// A refused query lowers the limit to what the others hold and waits for one of
// them; replies raise the limit again. Mutations caught: refused returning at once
// (the query spins), a limit that never comes back, and one that drops below one
// stream a connection.
func TestStreamGateLowersItsLimitAndRaisesIt(t *testing.T) {
	g := newStreamGate(2, 50)
	var held []*streamTicket
	for range 20 {
		held = append(held, mustTake(t, g, context.Background()))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	woke := make(chan error, 1)
	// A refusal while connections are being made says nothing of the server.
	if err := held[19].refused(ctx, false); err != nil || g.limit != g.max {
		t.Fatalf("a refusal while dialling: limit %d, %v", g.limit, err)
	}
	go func() { woke <- held[19].refused(ctx, true) }()
	queued(t, g, 1)
	g.mu.Lock()
	limit := g.limit
	g.mu.Unlock()
	if limit != 19 {
		t.Fatalf("limit %d after a refusal with 19 others in flight", limit)
	}
	select {
	case <-woke:
		t.Fatal("the refused query looked again with no stream given back")
	case <-time.After(100 * time.Millisecond):
	}
	held[0].done(false)
	if err := <-woke; err != nil {
		t.Fatal(err)
	}
	for _, k := range held[1:] {
		k.done(false)
	}
	for range 3000 {
		mustTake(t, g, context.Background()).done(true)
	}
	if g.limit != g.max {
		t.Fatalf("limit %d after 3000 replies, want %d", g.limit, g.max)
	}
	// Alone in flight, a refusal says nothing of streams: the limit stays.
	k := mustTake(t, g, context.Background())
	if err := k.refused(ctx, true); err != nil {
		t.Fatal(err)
	}
	if g.limit != g.max || g.busy != 1 {
		t.Fatalf("limit %d, busy %d after a refusal of the only query", g.limit, g.busy)
	}
	k.done(false)
}

// A flooding account, spoofed lookups of its own among its sources, leaves the loans of
// the others: a healthy busy tenant behind one router with no cookie has 100 streams,
// and so has another after it. Mutation caught: lending only while fewer than half of
// all the streams are in use, where each of them is held to its 40.
func TestStreamGateOneAccountsLoansLeaveTheOthersTheirs(t *testing.T) {
	g := newStreamGate(8, 100)
	flood := takeAll(t, g, asSource(1, 1, false))
	flood = append(flood, takeAll(t, g, asSource(1, 2, true))...)
	var others []*streamTicket
	for _, id := range []byte{2, 3} {
		for range 100 {
			others = append(others, mustTake(t, g, asSource(id, 1, true)))
		}
	}
	inFlight(t, g, flood, others)
}

// A query within its share that finds no stream calls the oldest loan back, whether the
// gate is full, the dialer refused it or it is a health check, and no other stream.
// Mutations caught: no recall (the query waits for a name that never answers), one in
// any of the three places alone missing, the newest loan taken, a stream of an
// account's own share taken, and a refusal just after the wake by an unanswered stream taken
// for the server's.
func TestStreamGateCallsALoanBack(t *testing.T) {
	g := newStreamGate(1, 10)
	// Not takeAll: it ends the context a ticket was taken under, and a loan lives by it.
	var one []*streamTicket
	for {
		k, err := g.acquire(asSource(1, 1, false))
		if errors.Is(err, ErrStreamShare) {
			break
		}
		if err != nil || len(one) == 10 {
			t.Fatalf("after %d streams: %v", len(one), err)
		}
		one = append(one, k)
	}
	if len(one) != 5 || !one[1].counted || one[2].counted {
		t.Fatalf("one account took %d of 10, want 2 of its share and 3 loans", len(one))
	}
	var full []*streamTicket
	for range 5 {
		full = append(full, mustTake(t, g, context.Background()))
	}
	called := func(want ...bool) {
		t.Helper()
		g.mu.Lock()
		defer g.mu.Unlock()
		for i, k := range one {
			if k.recalled() != want[i] {
				t.Fatalf("stream %d of the flooding account: called back %v, want %v", i, k.recalled(), want[i])
			}
		}
	}
	called(false, false, false, false, false)

	ctx, cancel := context.WithTimeout(as(2), 5*time.Second)
	defer cancel()
	got := make(chan *streamTicket, 1)
	go func() {
		k, err := g.acquire(ctx)
		if err != nil {
			t.Error(err)
		}
		got <- k
	}()
	queued(t, g, 1) // the gate is full
	called(false, false, true, false, false)
	if one[2].ctx.Err() == nil {
		t.Fatal("the context of a recalled loan goes on")
	}
	one[2].done(false)
	k := <-got
	if k == nil {
		t.FailNow()
	}

	// Just woken with a stream given back unanswered, a refusal says nothing: the stream called back is still on its way. The
	// query looks again, with the limit and the loans as they were.
	if err := k.refused(ctx, true); err != nil || g.limit != g.max {
		t.Fatalf("a refusal just after waking: limit %d, %v", g.limit, err)
	}
	called(false, false, true, false, false)

	k.woken = time.Now().Add(-resetSettle)
	woke := make(chan error, 1)
	go func() { woke <- k.refused(ctx, true) }() // the server has fewer streams
	queued(t, g, 1)
	called(false, false, true, true, false)
	one[3].done(false)
	if err := <-woke; err != nil {
		t.Fatal(err)
	}

	g.makeRoom() // a health check the dialer refused
	called(false, false, true, true, true)
	k.done(false)
	inFlight(t, g, []*streamTicket{one[0], one[1], one[4]}, full)
}
