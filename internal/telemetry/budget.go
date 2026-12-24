package telemetry

import "time"

// The row budget of an Endpoint on one node (p5-analytics 4.3, D31, D167 item 4). Cost is
// wire.LogRowCost, so the budget bounds bytes as well as rows. It is a flood bound and not the
// plan's cap, which the hub applies: the day of an account (account.go) is what keeps one user
// from the others.
const (
	budgetRate  = 500     // cost units a second; the day needs it, since 100 a second is 8,640,000
	budgetBurst = 100_000 // and the burst, 200 seconds of the rate
	budgetDay   = 15_000_000
)

// bucket is a token bucket with a day count. It is not safe for concurrent use: the shard's
// lock guards it.
type bucket struct {
	rate, burst float64
	dayMax      int64

	tokens  float64
	last    int64 // unix nanoseconds of the last refill, 0 before the first use
	day     int64 // the UTC day the count belongs to
	dayUsed int64
}

func newBucket(rate, burst float64, dayMax int64) bucket {
	return bucket{rate: rate, burst: burst, dayMax: dayMax, tokens: burst}
}

// can refills the bucket to time t and says whether it and its day have room for n units. It
// charges nothing: a row is charged only when its account takes it too. The refill follows
// the hub's clock: a step back refills nothing, and a step forward refills at most to the
// burst.
func (b *bucket) can(t time.Time, n int64) bool {
	b.advance(t)
	return b.tokens >= float64(n) && b.dayUsed+n <= b.dayMax
}

// charge deducts n units. admitLocked calls it for the 1 of a row that can found room for,
// and the encoder for the rest of the row's cost, which it never refuses: the row was admitted
// already. Tokens may go below zero, which is the debt that makes the next rows wait. The day
// count may pass its limit by the rest of the cost of every row admitted on 1 unit and not yet
// encoded, and the account's share of the queue bounds how many those are.
//
// charge never moves the bucket's clock. It runs from the encoder for a row that can saw
// already, so it is always behind. If it could step the clock back, the next new query would
// refill the bucket to its burst again, and a drain of the queue after a step of hub time
// would leave the budget off (B1-r2-3). Only can, at the time of the current query, moves it.
func (b *bucket) charge(n int64) {
	b.tokens -= float64(n)
	b.dayUsed += n
}

// maxLag is how far behind its newest time a bucket still takes a late one for reordering.
// Rows reach a bucket out of order in normal running: Record charges at the time the query
// began, and the encoder charges the rest of the cost from its own goroutine, behind by the
// queue's lag. Anything further back than this is a step of hub time (the agent corrected its
// offset).
const maxLag = 5 * time.Minute

// advance moves the bucket to time t. A late time (inside maxLag) refills nothing and moves
// nothing: the span it falls in was refilled already, and moving back would refill it a second
// time at the next row, which a tenant with a slow upstream could use to log at the queue's
// speed (p5-analytics 4.7, "a step back refills nothing"). A real step back moves the clock
// of the bucket without a refill, so the bucket does not wait for the old time to come round.
func (b *bucket) advance(t time.Time) {
	ns := t.UnixNano()
	d := t.Unix() / 86400
	if b.last != 0 && ns < b.last {
		if b.last-ns > int64(maxLag) {
			// The day count is kept, and so is the day number: lowering it would reset the
			// count when time crosses midnight again and forgive the rows (B1-r2-1).
			b.last, b.day = ns, max(b.day, d)
		}
		return
	}
	if d > b.day {
		b.day, b.dayUsed = d, 0
	}
	if b.last != 0 {
		b.tokens += float64(ns-b.last) / 1e9 * b.rate
		if b.tokens > b.burst {
			b.tokens = b.burst
		}
	}
	b.last = ns
}

// logBudget is the two buckets of an Endpoint: one for every transport but Plain UDP, and
// one of their own at half the size for udp, whose source address may be spoofed, so that a
// forged flood cannot end the log of the Endpoint's other transports (p5-analytics 4.3).
type logBudget struct {
	other, udp bucket
}

func newLogBudget() *logBudget {
	return &logBudget{
		other: newBucket(budgetRate, budgetBurst, budgetDay),
		udp:   newBucket(budgetRate/2, budgetBurst/2, budgetDay/2),
	}
}

func (l *logBudget) of(udp bool) *bucket {
	if udp {
		return &l.udp
	}
	return &l.other
}
