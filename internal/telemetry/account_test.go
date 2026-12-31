package telemetry

import (
	"math/rand/v2"
	"runtime"
	"strconv"
	"testing"
	"time"
	"unsafe"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns"
)

// Two accounts of the tests below. Account A owns the Endpoints 1 and 2, account B the
// Endpoint 4.
var acctA, acctB = epID(0xaa), epID(0xbb)

func (w *world) of(account [16]byte, ep byte, proto commonv1.Protocol) *dns.Event {
	e := w.event(lvlFull, ep, proto, aBlock)
	e.Account = account
	return e
}

// queued records e and says whether its row went to the queue. It then takes the row off
// again as the batching goroutine would, so that the rows of a test of the day hold no place
// of their account's share. The queue must be empty when it is called.
func (w *world) queued(e *dns.Event) bool {
	w.rec.Record(e)
	if len(w.rec.logs) == 0 {
		return false
	}
	w.rec.leftQueue(<-w.rec.logs)
	return true
}

// spend records one row of e and then adds cost to it the way the encoder does, so that the
// account and the Endpoint of e are at n units more.
func (w *world) spend(e *dns.Event, n int64) {
	w.t.Helper()
	if !w.queued(e) {
		w.t.Fatal("the row that carries the cost was refused")
	}
	w.rec.chargeRest(e, n-1)
}

func (d *accountDays) peek(id [16]byte) (accountDay, bool) {
	s := d.shardOf(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	a, ok := s.m[id]
	return a, ok
}

func (d *accountDays) size() (n int) {
	for i := range d.shards {
		s := &d.shards[i]
		s.mu.Lock()
		n += len(s.m)
		s.mu.Unlock()
	}
	return n
}

// The numbers of 4.3 (D167 item 4), which the hub's 5.6 is written against.
//
// Mutations: any of the five numbers changed; udp given a budget of the whole size; a day that
// the rate cannot reach.
func TestTheBudgetsOfAnEndpointAndOfAnAccount(t *testing.T) {
	if budgetRate != 500 || budgetBurst != 100_000 || budgetDay != 15_000_000 {
		t.Fatalf("Endpoint budget %d, %d, %d", budgetRate, budgetBurst, budgetDay)
	}
	if budgetBurst != 200*budgetRate || budgetRate*86400 < budgetDay {
		t.Fatal("the burst is not 200 seconds of the rate, or the rate never reaches the day")
	}
	if accountDayRows != 60_000_000 || accountDayUDP != 30_000_000 {
		t.Fatalf("account day %d, udp %d", accountDayRows, accountDayUDP)
	}
	l := newLogBudget()
	for _, c := range []struct {
		b                *bucket
		rate, burst, day int64
	}{{&l.other, 500, 100_000, 15_000_000}, {&l.udp, 250, 50_000, 7_500_000}} {
		if c.b.can(t0, c.burst+1) || !c.b.take(t0, c.burst) || c.b.can(t0, 1) {
			t.Fatalf("the burst is not %d", c.burst)
		}
		if at := t0.Add(time.Second); !c.b.take(at, c.rate) || c.b.can(at, 1) {
			t.Fatalf("the rate is not %d a second", c.rate)
		}
		c.b.charge(c.day - c.burst - c.rate - 1)
		at := t0.Add(10 * time.Hour) // the bucket is full again; only the day is left to refuse
		if c.b.can(at, 2) || !c.b.take(at, 1) || c.b.can(at, 1) {
			t.Fatalf("the day is not %d", c.day)
		}
	}
}

// One account is held to its day over all its Endpoints, and takes nothing from another
// account.
//
// Mutations: no account bound; the count keyed by Endpoint (the second Endpoint of A is taken
// again); one count for every account (B is refused); the refusal not counted, or counted as
// the Endpoint's.
func TestOneAccountsDayIsBoundAndTheOtherAccountsIsNot(t *testing.T) {
	w := newWorld(t, nil)
	w.spend(w.of(acctA, 1, pDoT), accountDayRows-1)
	if !w.queued(w.of(acctA, 2, pDoT)) {
		t.Fatal("the last unit of A's day was refused")
	}
	if w.queued(w.of(acctA, 2, pDoT)) {
		t.Fatal("A went past its day through its second Endpoint")
	}
	if !w.queued(w.of(acctB, 4, pDoT)) {
		t.Fatal("A's day took B's")
	}
	if s := w.rec.Stats(); s.AccountDenied != 1 || s.BudgetDenied != 0 {
		t.Fatalf("%+v", s)
	}
	total := uint64(0)
	for i := range w.rec.c.shards {
		for _, a := range w.rec.c.shards[i].acc {
			for _, n := range a.c {
				total += n
			}
		}
	}
	if total != 4 {
		t.Fatalf("counted %d: a refused row is still a counted query", total)
	}
}

// udp may spend half of an account's day, so a forged flood leaves the other half to the
// transports whose source is proven.
//
// Mutations: udp bounded by the whole day; udp not counted in the day (the other transports
// would then have a whole day beside it, 90,000,000 in all).
func TestUDPSpendsAtMostHalfOfAnAccountsDay(t *testing.T) {
	w := newWorld(t, nil)
	w.spend(w.of(acctA, 1, pUDP), accountDayUDP)
	if w.queued(w.of(acctA, 2, pUDP)) {
		t.Fatal("udp went past half of A's day")
	}
	if !w.queued(w.of(acctB, 4, pUDP)) {
		t.Fatal("A's udp flood took B's udp")
	}
	w.spend(w.of(acctA, 2, pDoT), accountDayRows-accountDayUDP)
	// An Endpoint of A with a budget nobody has touched: only A's day can refuse it.
	if w.queued(w.of(acctA, 3, pDoT)) {
		t.Fatal("A went past its whole day: udp was not counted in it")
	}
}

// A row is charged to both or to neither.
//
// Mutations: the Endpoint's bucket charged before the account's day is asked (an account at its
// bound would run its Endpoints into debt); the account charged for a row the Endpoint refused.
func TestARefusedRowIsChargedNowhere(t *testing.T) {
	w := newWorld(t, nil)
	if !w.queued(w.of(acctA, 1, pDoT)) {
		t.Fatal("refused")
	}
	w.rec.c.shardOf(epID(1)).bud[epID(1)].other.tokens = 0
	if w.queued(w.of(acctA, 1, pDoT)) {
		t.Fatal("an empty bucket admitted a row")
	}
	if a, _ := w.rec.c.accounts.peek(acctA); a.used != 1 {
		t.Fatalf("the Endpoint refused a row and the account was charged: %d", a.used)
	}
	w.spend(w.of(acctB, 4, pDoT), accountDayRows)
	if w.queued(w.of(acctB, 5, pDoT)) {
		t.Fatal("past the day")
	}
	if b := w.rec.c.shardOf(epID(5)).bud[epID(5)].other; b.dayUsed != 0 || b.tokens != budgetBurst {
		t.Fatalf("the account refused a row and the Endpoint was charged: %d used, %.0f tokens", b.dayUsed, b.tokens)
	}
}

// The rest of a row's cost, known once it is encoded, is taken from both.
//
// Mutations: the encoder charging the Endpoint alone, or the account alone.
func TestTheRestOfARowsCostIsChargedToBoth(t *testing.T) {
	w := newWorld(t, nil)
	e := w.of(acctA, 1, pDoT)
	for range 20 {
		e.Chain = append(e.Chain, qname("a-target-with-a-long-enough-name.cdn.example.net"))
	}
	stop := w.run()
	w.rec.Record(e)
	stop()
	got := w.read()
	if len(got.logs) != 1 {
		t.Fatalf("%d rows", len(got.logs))
	}
	cost := int64(wire.LogRowCost(got.logs[0]))
	if cost < 2 {
		t.Fatalf("the row costs %d; the test needs one above 1", cost)
	}
	a, _ := w.rec.c.accounts.peek(acctA)
	b := w.rec.c.shardOf(epID(1)).bud[epID(1)].other
	if a.used != cost || b.dayUsed != cost {
		t.Fatalf("a row of cost %d: the account was charged %d, the Endpoint %d", cost, a.used, b.dayUsed)
	}
}

// An account that sent nothing today holds no memory, and nothing that could still refuse a
// row is dropped.
//
// Mutations: the windows' swap forgetting every count (A is admitted again after it); never
// dropping one (the map stays); a count made just after midnight dropped when hub time has
// stepped back over it, which admits the day twice; a count of a day far ahead kept for good.
func TestIdleAccountDaysAreDroppedAndNoneEarly(t *testing.T) {
	w := newWorld(t, nil)
	w.spend(w.of(acctA, 1, pDoT), accountDayRows)
	w.rec.c.swap(w.clk.now())
	// An Endpoint of A with a budget nobody has touched, so that only A's day can refuse it.
	if w.queued(w.of(acctA, 2, pDoT)) {
		t.Fatal("a window's end forgave the day")
	}
	w.clk.add(24 * time.Hour)
	if !w.queued(w.of(acctA, 2, pDoT)) {
		t.Fatal("the next day did not start again")
	}
	w.rec.c.swap(w.clk.now().Add(24 * time.Hour))
	if n := w.rec.c.accounts.size(); n != 0 {
		t.Fatalf("%d counts of a day that is over are kept", n)
	}

	// Just after midnight, then hub time is corrected back to before it.
	mid := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	w.clk.set(mid.Add(3 * time.Minute))
	w.spend(w.of(acctB, 4, pDoT), accountDayRows)
	w.rec.c.swap(mid.Add(-10 * time.Minute))
	w.clk.set(mid.Add(time.Hour))
	// An Endpoint of B with a budget nobody has touched: only B's day can refuse it. The one
	// that spent it is refused by its own budget, whatever became of the account's count.
	if w.queued(w.of(acctB, 5, pDoT)) {
		t.Fatal("a step back across midnight forgave the account's day")
	}
	if b := w.rec.c.shardOf(epID(4)).bud[epID(4)]; b == nil || b.other.dayUsed != accountDayRows {
		t.Fatal("a step back across midnight dropped the Endpoint's budget")
	}

	// A count from a clock that was days ahead goes at the next window.
	w.rec.c.swap(mid.Add(-72 * time.Hour))
	if n := w.rec.c.accounts.size(); n != 0 {
		t.Fatalf("%d counts of a day far ahead are kept", n)
	}
}

// Past the bound of the map the further accounts share one count. They stay bounded, and the
// accounts with a count of their own lose nothing.
//
// Mutations: the map growing past its bound; an account without a place admitted uncounted (the
// third is taken after the second spent the shared day), or refused outright.
func TestAccountsPastTheMapsBoundShareOneDay(t *testing.T) {
	w := newWorld(t, nil)
	w.rec.c.accounts.perShard = 1
	var ids [][16]byte // three accounts of one shard
	for i := uint32(1); len(ids) < 3; i++ {
		id := [16]byte{byte(i), byte(i >> 8), byte(i >> 16), 0xac}
		if hashID(id)%accountShards == 0 {
			ids = append(ids, id)
		}
	}
	if !w.queued(w.of(ids[0], 1, pDoT)) {
		t.Fatal("refused")
	}
	w.spend(w.of(ids[1], 2, pDoT), accountDayRows)
	if w.queued(w.of(ids[2], 3, pDoT)) {
		t.Fatal("an account without a place was admitted past the shared day")
	}
	if !w.queued(w.of(ids[0], 1, pDoT)) {
		t.Fatal("the account with its own count was refused for the others")
	}
	if n := w.rec.c.accounts.size(); n != 1 {
		t.Fatalf("%d accounts in a shard bound to 1", n)
	}
}

// An Event with no account set counts under its Endpoint, so no two of them share a count.
//
// Mutation: the zero account used as a key.
func TestAnUnsetAccountCountsUnderTheEndpoint(t *testing.T) {
	w := newWorld(t, nil)
	w.spend(w.event(lvlFull, 1, pDoT, aBlock), accountDayRows)
	if !w.queued(w.event(lvlFull, 2, pDoT, aBlock)) {
		t.Fatal("two Endpoints with no account shared one day")
	}
	if a, ok := w.rec.c.accounts.peek(epID(2)); !ok || a.used != 1 {
		t.Fatal("the count is not under the Endpoint id")
	}
}

// No lock is shared by every account: with the lock of A's shard held, a query of B goes
// through.
//
// Mutation: one lock, or one shard, for every account.
func TestTheQueryOfOneAccountDoesNotWaitForAnothersLock(t *testing.T) {
	w := newWorld(t, nil)
	if hashID(acctB)%accountShards == hashID(acctA)%accountShards {
		t.Fatal("the two accounts of this test hash to one shard")
	}
	held := w.rec.c.accounts.shardOf(acctA)
	held.mu.Lock()
	defer held.mu.Unlock()
	done := make(chan struct{})
	e := w.of(acctB, 4, pDoT)
	go func() { w.rec.Record(e); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("B's query waited for A's lock")
	}
}

// The account check is on the query path: it allocates nothing for an account that has a
// count, whether it admits or refuses.
//
// Mutation: an entry held by pointer and made anew for each row, or a key built as a string.
func TestTheAccountCheckAllocatesNothing(t *testing.T) {
	w := newWorld(t, nil)
	d := w.rec.c.accounts
	if v, _ := d.take(acctA, false, t0, 1); v != accountOK {
		t.Fatalf("verdict %d", v)
	}
	if n := testing.AllocsPerRun(1000, func() {
		_, rest := d.take(acctA, true, t0, 1)
		d.charge(acctA, true, 3)
		d.release(acctA, true, rest)
	}); n != 0 {
		t.Fatalf("%.1f allocations a row", n)
	}
	if a, _ := d.peek(acctA); a.used != 1+4*1001 {
		t.Fatalf("the rows measured were not admitted: %d used", a.used)
	}
	w.spend(w.of(acctB, 4, pDoT), accountDayRows)
	e := w.of(acctB, 5, pDoT)
	w.rec.Record(e) // makes the Endpoint's counter and budget
	if n := testing.AllocsPerRun(1000, func() { w.rec.Record(e) }); n != 0 {
		t.Fatalf("%.1f allocations a refused row", n)
	}
}

// ---- an account's share of the log queue (p5-analytics 4.3, LOGCAPN-S1-1)

// drain takes every row off the queue, as the batching goroutine does.
func (w *world) drain() {
	for len(w.rec.logs) > 0 {
		w.rec.leftQueue(<-w.rec.logs)
	}
}

// inQueue records e, leaves its row in the queue and says whether it got there.
func (w *world) inQueue(e *dns.Event) bool {
	before := len(w.rec.logs)
	w.rec.Record(e)
	return len(w.rec.logs) == before+1
}

// sameShard gives n accounts of one account shard.
func sameShard(n int) (ids [][16]byte) {
	for i := uint32(1); len(ids) < n; i++ {
		id := [16]byte{byte(i), byte(i >> 8), byte(i >> 16), 0xac}
		if hashID(id)%accountShards == 0 {
			ids = append(ids, id)
		}
	}
	return ids
}

// One account holds at most a quarter of the log queue over all its Endpoints, so it cannot
// fill it and cost another account its rows. A row refused for the share is charged nowhere
// and counted as such, and the places come back as the batching goroutine takes the rows.
//
// Mutations: no share bound (B's row finds the queue full); the share kept by Endpoint; the
// refused row charged to the day or to the bucket; the refusal not counted, or counted as
// another one; logLoop not giving the place back (A is refused for good).
func TestOneAccountCannotFillTheQueue(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.QueueCap = 64 })
	const offered, share = 200, 64 / accountQueueDivisor
	for i := range offered {
		w.rec.Record(w.of(acctA, byte(1+i%3), pDoT))
	}
	if n := len(w.rec.logs); n != share {
		t.Fatalf("A holds %d places of the queue, want %d", n, share)
	}
	if !w.inQueue(w.of(acctB, 4, pDoT)) {
		t.Fatal("A's rows cost B its own")
	}
	if s := w.rec.Stats(); s.ShareDenied != offered-share || s.QueueDropped != 0 || s.AccountDenied != 0 || s.BudgetDenied != 0 {
		t.Fatalf("%+v", s)
	}
	used := int64(0)
	for ep := byte(1); ep <= 3; ep++ {
		used += w.rec.c.shardOf(epID(ep)).bud[epID(ep)].other.dayUsed
	}
	if a, _ := w.rec.c.accounts.peek(acctA); a.used != share || used != share {
		t.Fatalf("%d rows were admitted and A was charged %d, its Endpoints %d", share, a.used, used)
	}

	stop := w.run()
	stop()
	if !w.inQueue(w.of(acctA, 1, pDoT)) {
		t.Fatal("A's share did not come back when its rows left the queue")
	}
	if a, _ := w.rec.c.accounts.peek(acctA); a.queued != 1 {
		t.Fatalf("%d places of A are held for one row in the queue", a.queued)
	}
}

// Of an account's share udp holds at most half, so a spoofed flood that the batching
// goroutine cannot keep up with leaves the proven transports their places. The same holds in
// the count that the accounts past the map's bound share.
//
// Mutations: no udp half (A's DoT rows find the share full); the half applied to every
// transport; a udp row's place not given back to the half, in its own count or in the shared
// one (A's udp is refused for good); a DoT row's departure freeing a udp place.
func TestAUDPFloodHoldsAtMostHalfOfAnAccountsShare(t *testing.T) {
	for name, perShard := range map[string]int{"its own count": accountsPerShard, "the shared count": 0} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, func(c *Config) { c.QueueCap = 64 })
			w.rec.c.accounts.perShard = perShard
			const offered, share = 200, 64 / accountQueueDivisor
			for i := range offered {
				w.rec.Record(w.of(acctA, byte(1+i%3), pUDP))
			}
			if n := len(w.rec.logs); n != share/2 {
				t.Fatalf("udp holds %d places of A, want %d", n, share/2)
			}
			for i := range share / 2 {
				if !w.inQueue(w.of(acctA, 4, pDoT)) {
					t.Fatalf("DoT row %d of A found no place", i)
				}
			}
			if w.inQueue(w.of(acctA, 4, pDoT)) {
				t.Fatal("A holds more than its share")
			}
			if s := w.rec.Stats(); s.ShareDenied != offered-share/2+1 || s.QueueDropped != 0 {
				t.Fatalf("%+v", s)
			}
			w.drain()
			// DoT rows that come and go must not widen the half, and udp's places come back.
			for range share {
				w.rec.Record(w.of(acctA, 4, pDoT))
				w.drain()
			}
			for range offered {
				w.rec.Record(w.of(acctA, 1, pUDP))
			}
			if n := len(w.rec.logs); n != share/2 {
				t.Fatalf("after a drain udp holds %d places of A, want %d", n, share/2)
			}
		})
	}
}

// A row dropped because the channel itself was full gives its place back.
//
// Mutation: the place kept, so an account that met a full queue often enough is refused for
// good.
func TestARowTheFullQueueDropsHoldsNoPlace(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.QueueCap = 8 })
	for ep := byte(1); ep <= 8; ep++ {
		w.rec.Record(w.event(lvlFull, ep, pDoT, aBlock)) // eight accounts fill it
	}
	for range 5 {
		w.rec.Record(w.of(acctA, 1, pDoT))
	}
	if s := w.rec.Stats(); s.QueueDropped != 5 || s.ShareDenied != 0 {
		t.Fatalf("%+v", s)
	}
	if a, _ := w.rec.c.accounts.peek(acctA); a.queued != 0 {
		t.Fatalf("%d places of A are held by rows that were dropped", a.queued)
	}
}

// A count whose rows still wait is not dropped, even when its day is over: a count made anew
// would give the account a second share. It goes at the next window once they have left.
//
// Mutation: sweep looking at the day alone.
func TestACountWithRowsInTheQueueIsKept(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.QueueCap = 8 }) // a share of 2
	for range 2 {
		if !w.inQueue(w.of(acctA, 1, pDoT)) {
			t.Fatal("refused")
		}
	}
	w.clk.add(48 * time.Hour)
	w.rec.c.swap(w.clk.now())
	if w.inQueue(w.of(acctA, 2, pDoT)) {
		t.Fatal("the window's end gave A a second share")
	}
	w.drain()
	w.rec.c.swap(w.clk.now())
	if n := w.rec.c.accounts.size(); n != 0 {
		t.Fatalf("%d counts of a day that is over are kept", n)
	}
}

// The accounts that found their shard full share one share too, and a row gives its place back
// to the count it took it from, though its account may have a count of its own by then.
//
// Mutations: no share bound on the shared count; its places not given back; release asking the
// map which count the row was in.
func TestTheSharedCountHasOneShareOfTheQueue(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.QueueCap = 8 }) // a share of 2
	d := w.rec.c.accounts
	d.perShard = 1
	ids := sameShard(3)
	for i, c := range []struct {
		account int
		queued  bool
	}{{0, true}, {1, true}, {2, true}, {1, false}, {2, false}, {0, true}, {0, false}} {
		if got := w.inQueue(w.of(ids[c.account], byte(1+c.account), pDoT)); got != c.queued {
			t.Fatalf("row %d of account %d: queued %t", i, c.account, got)
		}
	}
	// Room in the map: the second account now has a count of its own, with its own share,
	// while a row of it is still in the shared one.
	d.perShard = 2
	if !w.inQueue(w.of(ids[1], 2, pDoT)) {
		t.Fatal("an account with a new count of its own has no share")
	}
	w.drain()
	s := d.shardOf(ids[0])
	own0, _ := d.peek(ids[0])
	own1, _ := d.peek(ids[1])
	if s.rest.queued != 0 || own0.queued != 0 || own1.queued != 0 {
		t.Fatalf("places held with an empty queue: shared %d, own %d and %d", s.rest.queued, own0.queued, own1.queued)
	}
}

// ---- what the node holds at these rates (p5-analytics 4.3)

// The map of the account days is bounded in entries, and this is what the bound costs.
//
// Mutations: the bound raised far past the accounts a node has; an entry that grows large.
func TestTheAccountDaysAreBoundedInMemory(t *testing.T) {
	heap := func() uint64 {
		var m runtime.MemStats
		runtime.GC()
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	d := newAccountDays(8192)
	r := rand.New(rand.NewPCG(3, 4))
	for range 2 * accountShards * accountsPerShard { // twice what the map holds
		var id [16]byte
		for i := range id {
			id[i] = byte(r.Uint32())
		}
		d.take(id, false, t0, 1)
	}
	used := int64(heap()) - int64(before)
	n := d.size()
	t.Logf("%d accounts, %d bytes", n, used)
	if n != 131_072 {
		t.Fatalf("%d accounts held", n)
	}
	if used > 24<<20 {
		t.Fatalf("%d bytes for %d accounts", used, n)
	}
}

// The log queue is bounded in events and an event in bytes, so the memory of the queue does
// not follow the rates of the budget.
//
// Mutations: the queue's default capacity raised; an event that holds the whole chain of a
// hostile zone.
func TestTheLogQueueIsBoundedInMemory(t *testing.T) {
	w := newWorld(t, nil)
	if got, want := cap(w.rec.logs), 8192*runtime.GOMAXPROCS(0); got != want {
		t.Fatalf("queue of %d events, want %d", got, want)
	}
	e := w.of(acctA, 1, pDoT)
	long := make([]byte, 255)
	e.QName = long
	for range 40 {
		e.Chain = append(e.Chain, long)
	}
	l := &logEvent{}
	l.fill(e)
	held := int(unsafe.Sizeof(*l)) + cap(l.qname) + cap(l.cbuf) + cap(l.chain)*int(unsafe.Sizeof([]byte(nil)))
	t.Logf("%d bytes an event at worst", held)
	if held > 4<<10 {
		t.Fatalf("a queued event holds %d bytes", held)
	}
}

// name is a canonical wire name of exactly n bytes (3 to 255) of random bytes.
func name(r *rand.Rand, n int) []byte {
	out := make([]byte, 0, n)
	for left := n - 1; left > 0; {
		l := min(left-1, 63)
		if left-1-l == 1 {
			l-- // a rest of one byte holds no label
		}
		out = append(out, byte(l))
		for range l {
			c := byte(r.Uint32())
			if c >= 'A' && c <= 'Z' {
				c += 'a' - 'A'
			}
			out = append(out, c)
		}
		left -= l + 1
	}
	return append(out, 0)
}

// sealed seals rows as the recorder does, in batches cut at its limits, and gives the bytes of
// the files.
func (w *world) sealed(rows []*telemetryv1.LogRow) (bytes, cost int) {
	w.t.Helper()
	for len(rows) > 0 {
		n, size := 0, 0
		for n < len(rows) && n < batchRows && size < batchBytes {
			size += proto.Size(rows[n])
			cost += wire.LogRowCost(rows[n])
			n++
		}
		b, err := w.rec.sealLogs(1, rows[:n])
		if err != nil {
			w.t.Fatal(err)
		}
		bytes += proto.Size(b)
		rows = rows[n:]
	}
	return bytes, cost
}

// What a row costs the spool, which the arithmetic of 4.3 is written with: the spool's cap is
// min(20 GiB, a fifth of the disk), and an account at its bound sends 60,000,000 units a day.
// An ordinary row is one unit and under 100 bytes in a file (22 measured), so such a day is
// under 6 GB. The largest rows of random names measured 171 bytes a unit, and 260 is the
// ceiling the hub holds too, so no day of one account is over 15.6 GB.
//
// Mutations: rows that no longer compress or grow large (a new field, the compression lost);
// LogRowCost counting more than 256 bytes a unit.
func TestWhatARowCostsTheSpool(t *testing.T) {
	w := newWorld(t, nil)
	r := rand.New(rand.NewPCG(1, 2))
	hosts := make([][]byte, 5_000)
	words := []string{"www", "api", "cdn", "img", "static", "edge", "mail", "app", "video", "login"}
	sites := []string{"example", "shop-online", "news-daily", "social-net", "streaming", "game-hub", "bank", "search"}
	for i := range hosts {
		hosts[i] = qname(words[r.IntN(len(words))] + "-" + strconv.FormatInt(int64(i), 36) + "." + sites[r.IntN(len(sites))] + ".com")
	}
	row := func(e *dns.Event) *telemetryv1.LogRow {
		l := &logEvent{}
		l.fill(e)
		out := w.rec.row(l)
		if err := wire.ValidateLogRow(out, e.At.Unix()+1); err != nil {
			t.Fatal(err)
		}
		return out
	}
	ordinary := make([]*telemetryv1.LogRow, 20_000)
	for i := range ordinary {
		e := w.of(acctA, byte(1+r.IntN(40)), pDoT)
		e.At = t0.Add(time.Duration(i) * 2 * time.Millisecond)
		e.Client = epID(byte(r.IntN(8)))
		// Some names are far more asked than others.
		e.QName = hosts[int(float64(len(hosts))*r.Float64()*r.Float64()*r.Float64())]
		e.Latency = time.Duration(r.IntN(40_000)) * time.Microsecond
		if r.IntN(4) == 0 {
			e.Chain = [][]byte{e.QName, hosts[r.IntN(200)], hosts[r.IntN(200)]}
		}
		ordinary[i] = row(e)
		ordinary[i].SourceCountry, ordinary[i].SourceAsn = "IR", 58224
		ordinary[i].AnswerCountry, ordinary[i].Asn = "DE", uint32(13000+r.IntN(300))
	}
	encoded := 0
	for _, row := range ordinary {
		encoded += proto.Size(row)
	}
	began := time.Now()
	bytes, cost := w.sealed(ordinary)
	t.Logf("ordinary rows: %d encoded bytes a row, sealed at %.0f rows a second", encoded/len(ordinary), float64(len(ordinary))/time.Since(began).Seconds())
	perRow := float64(bytes) / float64(len(ordinary))
	t.Logf("ordinary rows: %.1f sealed bytes a row, %.3f units a row", perRow, float64(cost)/float64(len(ordinary)))
	if perRow > 100 || cost > len(ordinary)*11/10 {
		t.Fatalf("an ordinary row is %.1f sealed bytes and %d units in %d rows", perRow, cost, len(ordinary))
	}
	// The two shapes that carry the most bytes a unit: the longest rows a node writes (the chain
	// begins with the qname, so that name compresses away), and rows of one unit that are full.
	long := func() *dns.Event {
		e := w.of(acctA, 1, pDoT)
		e.QName = name(r, 255)
		e.Chain = [][]byte{e.QName}
		for total := len(e.QName); total+3 <= wire.MaxLogChainBytes; {
			c := name(r, min(255, wire.MaxLogChainBytes-total))
			e.Chain, total = append(e.Chain, c), total+len(c)
		}
		return e
	}
	full := func() *dns.Event {
		e := w.of(acctA, 1, pDoT)
		e.QName = name(r, 105)
		return e
	}
	most := 0.0
	for _, shape := range []func() *dns.Event{long, full} {
		rows := make([]*telemetryv1.LogRow, 2_000)
		for i := range rows {
			rows[i] = row(shape())
		}
		bytes, cost = w.sealed(rows)
		perUnit := float64(bytes) / float64(cost)
		t.Logf("rows of random names: %.1f sealed bytes a unit, %.2f units a row", perUnit, float64(cost)/float64(len(rows)))
		most = max(most, perUnit)
	}
	// 260 is the ceiling the arithmetic uses: a unit is under 256 encoded bytes and sealing adds
	// little. Far under 150 the test would no longer be measuring bytes that do not compress.
	if most > 260 || most < 150 {
		t.Fatalf("a unit of the largest rows is %.1f sealed bytes, want 150 to 260", most)
	}
}
