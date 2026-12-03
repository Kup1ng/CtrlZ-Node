package telemetry

import "time"

// The row budget of an Endpoint on one node (p5-analytics 4.3, D31). Cost is wire.LogRowCost,
// so the budget bounds bytes as well as rows.
const (
	budgetRate  = 100    // cost units a second
	budgetBurst = 20_000 // and the burst
	budgetDay   = 750_000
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

// take charges n units at time t and says whether the row may go on. A row that finds the
// bucket or the day empty is not charged. The refill follows the hub's clock: a step back
// refills nothing, and a step forward refills at most to the burst.
func (b *bucket) take(t time.Time, n int64) bool {
	b.advance(t)
	if b.tokens < float64(n) || b.dayUsed+n > b.dayMax {
		return false
	}
	b.tokens -= float64(n)
	b.dayUsed += n
	return true
}

// charge takes the rest of a row's cost once it is encoded. It never refuses: the row is
// already in the queue. Tokens may go below zero, which is the debt that makes the next
// rows wait, and the day count may pass its limit by one row's cost.
func (b *bucket) charge(t time.Time, n int64) {
	b.advance(t)
	b.tokens -= float64(n)
	b.dayUsed += n
}

func (b *bucket) advance(t time.Time) {
	ns := t.UnixNano()
	if d := t.Unix() / 86400; d != b.day {
		b.day, b.dayUsed = d, 0
	}
	if b.last != 0 && ns > b.last {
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
