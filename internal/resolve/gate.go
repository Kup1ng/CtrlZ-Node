package resolve

import (
	"container/list"
	"context"
	"errors"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

// The streams of an identified upstream client (DoH and DoT) are shared by every
// tenant of the node, and a tenant picks its names: names whose servers never answer
// hold a stream for the whole timeout. Two things follow (p4-nodes 7.7).
//
// No account may take the streams of the others, so each is sure of a share of them.
// The share binds under pressure alone: a node used mainly by one tenant would else
// answer SERVFAIL with most of its streams free. So a query over its account's share
// borrows a stream, under two rules.
//
//   - An account borrows only while all it holds is less than what is still free. One
//     account alone stops at half of the streams, and what it leaves is lent to the
//     next by the same rule, so no account's borrowing switches another's off.
//   - A borrowed stream is a loan. When a query within its share finds no stream, at
//     the gate or at the dialer, the oldest loan is called back: its query ends at once
//     and gives the stream up. So a share does not depend on how many streams the gate
//     believes the server has, which it learns only by being refused.
//
// A borrowed stream is not counted against the share and never waited for. A query that
// may borrow none, or whose loan is called back, fails with ErrStreamShare: it moves no
// health and no order, and the Router asks the next upstream.
//
// Inside an account's share there is room from one source: one Endpoint takes at most
// half of it, and so do all the lookups that may be spoofed (UDP with no valid server
// cookie), as the free pools split their streams by class. Else one infected device, or
// spoofed packets from a tenant's linked address, would take the whole of the share and
// with it every other lookup of the tenant.
//
// A query that waits costs nothing while it waits. It stands in a queue of bounded
// length and is woken, in the order it came, when a stream is given back. A query that
// looked again on a timer instead cost a trip through net/http each time, and a
// thousand of them cost cores.

// ErrStreamShare is the refusal of a query that may not have a stream of an upstream:
// its account or its source holds its share of them and may borrow none, its loan was
// called back, or as many queries wait for one as may. It says nothing of the upstream:
// nothing was sent, or the node itself gave the query up.
var ErrStreamShare = errors.New("resolve: no stream of the upstream for this account")

// The wait of a query the client refused when the refusal tells nothing of the
// server's streams, as while connections are being made: it looks again, ever less
// often.
const (
	refusedWaitMin = 10 * time.Millisecond
	refusedWaitMax = 200 * time.Millisecond
)

// A stream given back with no reply, its query given up, is not free at once: the
// HTTP/2 client keeps it until the server has answered a PING sent with the reset. So a
// query that was woken with such a stream and is refused this soon looks again instead.
// Taken for a sign of the server, one loan called back cost one more with every look,
// and all of them went within one round trip.
const resetSettle = 500 * time.Millisecond

type streamGate struct {
	mu sync.Mutex
	// max is what the connections carry when the server allows streams of them as
	// public resolvers do, floor what they carry whatever it allows: one a
	// connection. limit is what they are taken to carry now, between the two.
	max, floor, limit int
	busy              int
	// replies counts those since limit last changed, to raise it again.
	replies int
	// The streams held or waited for within a share, the borrowed ones left out: of each
	// account, of its lookups that may be spoofed, and of each of its sources.
	held, unverified map[account.ID]int
	sources          map[streamSource]int
	// borrowed counts the streams each account has on loan, and loans holds the
	// tickets of those not yet called back, the oldest first.
	borrowed map[account.ID]int
	loans    list.List // of *streamTicket
	queue    list.List // of *streamWaiter
}

// streamSource is one source of one account.
type streamSource struct {
	id  account.ID
	src account.Source
}

type streamWaiter struct {
	ready chan struct{}
	// Written under the gate's mu before ready is closed. unanswered says that the stream
	// was given back with no reply (resetSettle).
	granted, unanswered bool
}

// streamTicket is one query's place in the gate. It belongs to that query's goroutine.
type streamTicket struct {
	g     *streamGate
	from  streamSource
	named bool
	// counted says that the stream is within the account's share. A query of an account
	// without it holds a loan.
	counted, holds bool
	wait           time.Duration
	woken          time.Time // when it was last woken with a stream given back unanswered
	// ctx is what the query is sent under. That of a loan is cancelled, with
	// ErrStreamShare as the cause, when the gate calls the stream back.
	ctx    context.Context
	cancel context.CancelCauseFunc // set for a loan
	loan   *list.Element           // its place in loans, nil once called back
}

func newStreamGate(conns, streamsPerConn int) *streamGate {
	most := conns * streamsPerConn
	return &streamGate{max: most, floor: conns, limit: most,
		held: map[account.ID]int{}, unverified: map[account.ID]int{}, sources: map[streamSource]int{},
		borrowed: map[account.ID]int{}}
}

// accountShare is what one account is sure of: a tenth of what the upstream carries,
// and on a small one more than that but never over half.
func accountShare(limit int) int { return max(1, limit/10, min(limit/2, 8)) }

// acquire takes a stream, waiting in turn for one until ctx ends. ErrStreamShare means
// the query was turned away without waiting.
func (g *streamGate) acquire(ctx context.Context) (*streamTicket, error) {
	t := &streamTicket{g: g, ctx: ctx}
	t.from.id, t.named = account.From(ctx)
	t.from.src = account.SourceFrom(ctx)
	g.mu.Lock()
	t.counted = t.named && g.inShare(t.from)
	if t.named && !t.counted {
		if !g.mayBorrow(t.from.id) {
			g.mu.Unlock()
			return nil, ErrStreamShare
		}
		// mayBorrow left a stream free and nobody waiting: a loan is taken at once.
		t.ctx, t.cancel = context.WithCancelCause(ctx)
		t.loan = g.loans.PushBack(t)
		g.busy++
		g.count(t, 1)
		g.mu.Unlock()
		t.holds = true
		return t, nil
	}
	if g.busy < g.limit && g.queue.Len() == 0 {
		g.busy++
		g.count(t, 1)
		g.mu.Unlock()
		t.holds = true
		return t, nil
	}
	if g.queue.Len() >= g.max {
		g.mu.Unlock()
		return nil, ErrStreamShare
	}
	g.count(t, 1)
	w := &streamWaiter{ready: make(chan struct{})}
	e := g.queue.PushBack(w)
	g.recall()
	g.mu.Unlock()
	if err := g.await(ctx, t, w, e); err != nil {
		return nil, err
	}
	t.holds = true
	return t, nil
}

// inShare, mayBorrow, recall, count and grant need g.mu.

// inShare says whether one more stream of s is within the share of its account.
func (g *streamGate) inShare(s streamSource) bool {
	share := accountShare(g.limit)
	half := max(1, share/2)
	return g.held[s.id] < share && g.sources[s] < half && (!s.src.Unverified || g.unverified[s.id] < half)
}

// mayBorrow says whether an account over its share may have a stream: nobody waits for
// one, and all the account holds is less than what is still free.
func (g *streamGate) mayBorrow(id account.ID) bool {
	return g.queue.Len() == 0 && g.held[id]+g.borrowed[id] < g.limit-g.busy
}

// recall calls back the oldest loan, for a query that found no stream and is not on a
// loan itself. The query on the loan ends at once and its stream goes to the head of
// the queue. The oldest is taken: it is the likeliest to hold a stream of the server,
// and to be a name that never answers.
func (g *streamGate) recall() {
	if e := g.loans.Front(); e != nil {
		t := g.loans.Remove(e).(*streamTicket)
		t.loan = nil
		t.cancel(ErrStreamShare)
	}
}

// count adds by to the figures of the account of t: what it holds within its share, or
// what it has on loan. A loan given back can no longer be called back.
func (g *streamGate) count(t *streamTicket, by int) {
	if !t.named {
		return
	}
	if !t.counted {
		add(g.borrowed, t.from.id, by)
		if by < 0 {
			if t.loan != nil {
				g.loans.Remove(t.loan)
				t.loan = nil
			}
			t.cancel(nil)
		}
		return
	}
	add(g.held, t.from.id, by)
	add(g.sources, t.from, by)
	if t.from.src.Unverified {
		add(g.unverified, t.from.id, by)
	}
}

// add keeps no entry at zero, so the maps hold only what is in flight.
func add[K comparable](m map[K]int, k K, by int) {
	if m[k] += by; m[k] <= 0 {
		delete(m, k)
	}
}

func (g *streamGate) grant(unanswered bool) {
	for g.busy < g.limit && g.queue.Len() > 0 {
		w := g.queue.Remove(g.queue.Front()).(*streamWaiter)
		g.busy++
		w.granted, w.unanswered = true, unanswered
		close(w.ready)
	}
}

// await waits for the waiter's turn. When ctx ends first the query leaves the queue
// and the counts of its account.
func (g *streamGate) await(ctx context.Context, t *streamTicket, w *streamWaiter, e *list.Element) error {
	select {
	case <-w.ready:
		if w.unanswered {
			t.woken = time.Now()
		}
		return nil
	case <-ctx.Done():
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if w.granted { // the stream arrived as the time ran out: it goes to the next
		g.busy--
		g.grant(w.unanswered)
	} else {
		g.queue.Remove(e)
	}
	g.count(t, -1)
	return ctx.Err()
}

// recalled says that the query's loan was called back.
func (t *streamTicket) recalled() bool { return errors.Is(context.Cause(t.ctx), ErrStreamShare) }

// done gives the stream back. replied says the upstream answered over it, which is
// what raises a lowered limit again: by a sixteenth after each limit's worth of
// replies, so a server that does carry more is found, and one that does not costs one
// refused dial in sixteen queries.
func (t *streamTicket) done(replied bool) {
	if !t.holds {
		return
	}
	t.holds = false
	g := t.g
	g.mu.Lock()
	defer g.mu.Unlock()
	g.busy--
	g.count(t, -1)
	if replied && g.limit < g.max {
		if g.replies++; g.replies >= g.limit {
			g.limit, g.replies = min(g.max, g.limit+max(1, g.limit/16)), 0
		}
	}
	g.grant(!replied)
}

// refused is for a query the client could not place although the gate let it through.
// Where settled, with every connection made and no stream it was woken for still on its
// way back, the server allows fewer streams than the gate took it to: the limit drops to
// what the others hold, a loan is called back, and the query waits at the head of the
// queue. A query on a borrowed stream does not wait: there was none to lend, and it
// would stand before the queries of other accounts.
// After an error, ErrStreamShare for that or ctx's, the stream is given back.
func (t *streamTicket) refused(ctx context.Context, settled bool) error {
	g := t.g
	g.mu.Lock()
	if !settled || g.busy <= g.floor || time.Since(t.woken) < resetSettle {
		// No sign of full streams: connections are being made, the stream this query was
		// woken for is still on its way back, or so few queries are in flight that there
		// may be none whose end would wake this one.
		g.mu.Unlock()
		t.wait = min(max(2*t.wait, refusedWaitMin), refusedWaitMax)
		timer := time.NewTimer(t.wait)
		defer timer.Stop()
		select {
		case <-timer.C:
			return nil
		case <-ctx.Done():
			t.done(false)
			return ctx.Err()
		}
	}
	g.limit, g.replies = max(g.floor, min(g.limit, g.busy-1)), 0
	g.busy--
	if t.named && !t.counted {
		t.holds = false
		g.count(t, -1)
		g.mu.Unlock()
		return ErrStreamShare
	}
	w := &streamWaiter{ready: make(chan struct{})}
	e := g.queue.PushFront(w)
	g.recall()
	g.mu.Unlock()
	if err := g.await(ctx, t, w, e); err != nil {
		t.holds = false
		return err
	}
	return nil
}

// makeRoom keeps the next stream that is given back from the queue, and calls a loan
// back, for a health check the client could not place: a check is not counted here, so
// that a flood cannot make a working upstream look dead.
func (g *streamGate) makeRoom() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.busy > g.floor {
		g.limit, g.replies = max(g.floor, min(g.limit, g.busy-1)), 0
		g.recall()
	}
}
