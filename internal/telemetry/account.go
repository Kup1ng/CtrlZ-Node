package telemetry

import (
	"sync"
	"time"
)

// What an account is held to on this node (p5-analytics 4.3, D167 item 4): its day, and its
// place in the log queue. The budget of an Endpoint is only a flood bound and an account owns
// many Endpoints. The hub charges what a node sends before it can open a row, so only the node
// can keep one account from spending the day that all the accounts of the node share; and the
// queue is one for all of them, so only a bound by account keeps one from filling it and
// costing the others their rows. Of both, udp takes at most half, so that a forged source
// cannot end the account's log on the transports that prove theirs.
const (
	accountDayRows = 60_000_000         // cost units a UTC day, all transports together
	accountDayUDP  = accountDayRows / 2 // of which udp, whose source may be spoofed, at most this

	// accountQueueDivisor gives the rows of one account that may wait in the log queue at
	// once: its capacity divided by this. So it takes four accounts at their share to fill it.
	// The udp rows among them are at most half of that: a fast spoofed burst outruns the
	// batching goroutine and would otherwise hold every place the account has.
	accountQueueDivisor = 4

	// accountShards splits the locks, so that no one lock is taken by every account.
	accountShards = 64
	// accountsPerShard bounds the memory: 131,072 accounts with a count of their own.
	accountsPerShard = 2_048
)

// accountDay is what an account was admitted on one UTC day and what it has waiting.
type accountDay struct {
	// day is the UTC day of used and udp. queued is the rows that wait in the log queue, of
	// whatever day, and queuedUDP the udp ones among them.
	day, queued, queuedUDP int32
	used, udp              int64
}

// hold takes a place in the log queue for a row, and leave gives it back.
func (a *accountDay) hold(udp bool) {
	a.queued++
	if udp {
		a.queuedUDP++
	}
}

func (a *accountDay) leave(udp bool) {
	a.queued--
	if udp {
		a.queuedUDP--
	}
}

// roll starts the count again on a later day. A late row, or a step of hub time back, keeps
// the day number and the count, as a bucket does: the next midnight must not forgive them.
// The rows that wait are not of a day and stay.
func (a *accountDay) roll(day int64) {
	if day > int64(a.day) {
		a.day, a.used, a.udp = int32(day), 0, 0
	}
}

type accountShard struct {
	mu sync.Mutex
	m  map[[16]byte]accountDay
	// rest is the one count of the accounts that found the shard full. They stay bounded,
	// together: an account past the bound of the map is never admitted uncounted, and never
	// takes from an account that has a count of its own.
	rest accountDay
}

// of gives the count an account is charged to and whether that is the shared one. It adds
// nothing to the map, so a row that is refused makes no entry.
func (s *accountShard) of(id [16]byte, limit int) (a accountDay, shared bool) {
	if a, ok := s.m[id]; ok {
		return a, false
	}
	if len(s.m) >= limit {
		return s.rest, true
	}
	return accountDay{}, false
}

func (s *accountShard) put(id [16]byte, a accountDay, shared bool) {
	if shared {
		s.rest = a
		return
	}
	s.m[id] = a
}

// accountDays is the counts of the accounts. A count is kept apart from the Endpoint shards,
// which are chosen by Endpoint id: the Endpoints of one account are spread over them.
type accountDays struct {
	perShard   int   // accountsPerShard; a test makes it small
	queueShare int32 // the most rows of one count that may wait in the log queue
	udpShare   int32 // of which udp, at most this
	shards     [accountShards]accountShard
}

// newAccountDays makes the counts for a log queue of queueCap events. A queue too small to
// divide still takes one row of each account, on any transport.
func newAccountDays(queueCap int) *accountDays {
	d := &accountDays{perShard: accountsPerShard, queueShare: int32(max(queueCap/accountQueueDivisor, 1))}
	d.udpShare = max(d.queueShare/2, 1)
	for i := range d.shards {
		d.shards[i].m = map[[16]byte]accountDay{}
	}
	return d
}

func (d *accountDays) shardOf(id [16]byte) *accountShard {
	return &d.shards[hashID(id)%accountShards]
}

// verdict is what take says of a row.
type verdict uint8

const (
	accountOK        verdict = iota // the day and a place in the queue are the account's
	accountDayFull                  // the account's day on this node is spent
	accountShareFull                // its rows already hold its share of the log queue, or udp its half
)

// take charges n units to the account's day at time t and takes a place in the log queue for
// the row, or refuses and takes neither. The place is given back with release, with the same
// udp, and rest says to which count: the caller keeps it with the row. A caller may hold an Endpoint shard's
// lock; nothing here takes one, so the order is one way.
func (d *accountDays) take(id [16]byte, udp bool, t time.Time, n int64) (v verdict, rest bool) {
	s := d.shardOf(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	a, shared := s.of(id, d.perShard)
	a.roll(t.Unix() / 86400)
	if a.used+n > accountDayRows || udp && a.udp+n > accountDayUDP {
		return accountDayFull, shared
	}
	if a.queued >= d.queueShare || udp && a.queuedUDP >= d.udpShare {
		return accountShareFull, shared
	}
	a.hold(udp)
	a.used += n
	if udp {
		a.udp += n
	}
	s.put(id, a, shared)
	return accountOK, shared
}

// release gives back the place of a row that left the log queue, or never got into it. rest
// is what take said for that row and is not asked of the map again: an account that found its
// shard full may have a count of its own by now, and the place is the shared count's.
func (d *accountDays) release(id [16]byte, udp, rest bool) {
	s := d.shardOf(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	if rest {
		s.rest.leave(udp)
		return
	}
	// sweep keeps a count whose rows wait, so it is there.
	if a, ok := s.m[id]; ok {
		a.leave(udp)
		s.m[id] = a
	}
}

// charge takes the rest of a row's cost once it is encoded. Like a bucket's, it never refuses
// and moves no time: the row was admitted already. A count that was dropped since take
// belonged to a day that is over, and the charge goes with it.
func (d *accountDays) charge(id [16]byte, udp bool, n int64) {
	s := d.shardOf(id)
	s.mu.Lock()
	defer s.mu.Unlock()
	a, shared := s.of(id, d.perShard)
	if _, own := s.m[id]; !own && !shared {
		return
	}
	a.used += n
	if udp {
		a.udp += n
	}
	s.put(id, a, shared)
}

// sweep drops the counts of the days that are over: an account that sent nothing today holds
// no memory. It never drops a count that could still refuse a row, nor one whose rows wait
// in the queue: a count made anew would give the account a second share.
func (d *accountDays) sweep(today int64) {
	for i := range d.shards {
		s := &d.shards[i]
		s.mu.Lock()
		for id, a := range s.m {
			if a.queued == 0 && dayOver(int64(a.day), today) {
				delete(s.m, id)
			}
		}
		s.mu.Unlock()
	}
}

// dayOver says whether a count of day may be forgotten on today. The day after today is kept:
// that is a count made just after midnight and looked at after hub time stepped back over it,
// and dropping it would admit the same day twice. A day further ahead comes only from a clock
// that was badly wrong, and keeping it would hold the count until that day has passed.
func dayOver(day, today int64) bool { return day != today && day != today+1 }
