package limits

import (
	"math/rand/v2"
	"net/netip"
	"testing"
	"time"
)

// The two-bucket cross-check of p4-nodes 11.4: the per-source limit of the encrypted transports
// against a token bucket written here, in whole numbers and keyed by the IPv4 address or the IPv6
// /64, so that the two share no code. Both must give the same verdict to every query of one long
// sequence. The clock moves in multiples of 1/64 s, which is exact in the engine's floating point
// and in the whole numbers, so a difference is a difference of behaviour and never of rounding.
//
// Mutations caught: the key is /128 or /56 instead of /64 (two hosts of one /64 share a bucket, and
// the two /64s of one /56 do not); the bucket is not capped at the burst after a pause; a query that
// is stopped spends a token.
func TestSourceBucketAgreesWithAPlainTokenBucket(t *testing.T) {
	var entry Entry
	for _, e := range Default() {
		if e.Name == "enc-query-src" {
			entry = e
		}
	}
	if entry.Name == "" || entry.Rate <= 0 || entry.Rate != float64(int64(entry.Rate)) {
		t.Fatalf("no entry enc-query-src with a whole rate: %+v", entry)
	}
	s, clk := mustSet(t, Registry{entry})
	tr := entry.Transports[0]

	const (
		tick = int64(time.Second) / 64
		one  = 64 // a token, in units of 1/64 of a token: one tick refills `rate` of them
	)
	rate, burst := int64(entry.Rate), int64(entry.Burst)*one
	type bucket struct{ level, at int64 }
	ref := map[netip.Prefix]*bucket{}
	now := int64(0) // in ticks
	take := func(src netip.Addr) Answer {
		bits := 64
		if src.Is4() {
			bits = 32
		}
		key := netip.PrefixFrom(src, bits).Masked()
		b := ref[key]
		if b == nil {
			b = &bucket{level: burst, at: now}
			ref[key] = b
		}
		b.level, b.at = min(burst, b.level+(now-b.at)*rate), now
		if b.level < one {
			return AnswerRefused
		}
		b.level -= one
		return AnswerNone
	}

	// Four buckets: two IPv4 addresses, and two /64s of one /56 with two hosts each.
	keys := [4][]netip.Addr{
		{addr("192.0.2.1")},
		{addr("192.0.2.2")},
		{addr("2001:db8:0:1::1"), addr("2001:db8:0:1:ffff::2")},
		{addr("2001:db8:0:2::1"), addr("2001:db8:0:2:ffff::2")},
	}
	rnd := rand.New(rand.NewPCG(1, 2))
	var passed, stopped [4]int
	for step := range 6000 {
		switch {
		case step%1500 == 1499:
			// A pause long enough to fill a bucket many times over, then a run of queries longer
			// than the burst.
			now += 20 * 64
			clk.ns.Add(20 * 64 * tick)
		case rnd.IntN(50) == 0:
			now++
			clk.ns.Add(tick)
		}
		k := rnd.IntN(len(keys))
		src := keys[k][rnd.IntN(len(keys[k]))]
		want := take(src)
		if got := s.Query(tr, src); got != want {
			t.Fatalf("step %d, %v at tick %d: the limit answered %v, the plain bucket %v", step, src, now, got, want)
		}
		if want == AnswerNone {
			passed[k]++
		} else {
			stopped[k]++
		}
	}
	for k := range keys {
		if passed[k] == 0 || stopped[k] == 0 {
			t.Fatalf("bucket %d saw %d passed and %d stopped: the sequence measures too little", k, passed[k], stopped[k])
		}
	}
}
