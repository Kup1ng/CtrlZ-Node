package grant

import (
	"bytes"
	"net/netip"
	"slices"
	"sync"
	"time"
)

// FwdItem is one GrantForward waiting to go to the pair node (4.5).
type FwdItem struct {
	ID      [16]byte
	Payload []byte // marshalled GrantForward
	Account [16]byte
	New     bool // a new holder goes before an account's others
	Ask     bool // only confirms a copy the peer accepted before (PutResult.Ask)
	Down    bool // made while the answer may rest on the peer's copy alone (PutResult.Down)
	// Later says the item gives way: it is sent only when no other forward waits, and it finds a
	// place only while the queue is less than half full.
	Later bool
	// Done, when not nil, is closed once what became of the forward is in the table, for a query
	// that waits for it.
	Done chan struct{}
	// Replaced are the Done channels of older forwards this one took the place of: the answer to
	// this one is theirs too.
	Replaced []chan struct{}

	// Ref says which holder the result of the forward belongs to.
	Name     []byte
	Src      netip.Addr
	Endpoint [16]byte
	Client   [16]byte

	sentAt time.Time
}

type acctQ struct {
	news, olds []*FwdItem
}

// FwdQueue is the queue of 4.5: at most ForwardQueue items under the share rule of
// 5.4, served one account at a time in turn so that one account that floods
// forwards does not delay the first Grant of another, an account's new holders
// before its others. At most ForwardUnanswered forwards wait for an answer.
//
// Items marked Later form a second class with turns of their own. The share rule and the turns
// bound one account, but a location that is down makes every account that uses it offer each
// minute, and together they must not take the places and the rate of a first Grant for a location
// that works.
type FwdQueue struct {
	lim Limits

	mu      sync.Mutex
	pool    *pool // both classes
	first   turns
	later   turns
	pending map[[16]byte]*FwdItem
}

// turns is one class of the queue: the accounts that have an item, served in a ring.
type turns struct {
	accts map[[16]byte]*acctQ
	ring  [][16]byte
	next  int
}

// NewFwdQueue makes a queue.
func NewFwdQueue(lim Limits) *FwdQueue {
	return &FwdQueue{lim: lim, pool: newPool(lim.ForwardQueue), pending: map[[16]byte]*FwdItem{},
		first: turns{accts: map[[16]byte]*acctQ{}}, later: turns{accts: map[[16]byte]*acctQ{}}}
}

// Offer queues an item and reports whether it found a place; a holder that finds
// none is `unsent` (4.5).
func (q *FwdQueue) Offer(it *FwdItem) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.replace(it) {
		return true
	}
	c := &q.first
	if it.Later {
		if q.pool.total >= q.lim.ForwardQueue/2 {
			return false
		}
		c = &q.later
	}
	if !q.pool.add(it.Account) {
		return false
	}
	c.put(it)
	return true
}

// replace puts it in the place of a waiting forward of the same holder and reports whether
// there was one. A holder has at most one forward waiting: the classes and the new-before-old
// rule would otherwise let a newer one leave first, and the receiver, which orders the forwards
// of a holder by their arrival, would keep the older outcome.
//
// The place in the pool stays the holder's, so this cannot fail. The one that remains is as
// urgent as the more urgent of the two, and keeps the older one's position unless that moves it
// up, so that a holder offered again and again still gets sent.
func (q *FwdQueue) replace(it *FwdItem) bool {
	if len(it.Name) == 0 {
		return false // names no holder
	}
	same := func(o *FwdItem) bool {
		return o.Endpoint == it.Endpoint && o.Client == it.Client && o.Src == it.Src && bytes.Equal(o.Name, it.Name)
	}
	for _, c := range []*turns{&q.first, &q.later} {
		a := c.accts[it.Account]
		if a == nil {
			continue
		}
		for _, lane := range []*[]*FwdItem{&a.news, &a.olds} {
			i := slices.IndexFunc(*lane, same)
			if i < 0 {
				continue
			}
			old := (*lane)[i]
			wasNew := old.New
			it.Replaced = old.Replaced
			if old.Done != nil {
				it.Replaced = append(it.Replaced, old.Done)
			}
			it.New = it.New || old.New
			it.Ask = it.Ask && old.Ask
			it.Later = it.Later && c == &q.later
			if it.New == wasNew && it.Later == (c == &q.later) {
				(*lane)[i] = it
				return true
			}
			*lane = slices.Delete(*lane, i, i+1)
			to := c
			if !it.Later {
				to = &q.first
			}
			to.put(it)
			c.prune(it.Account)
			return true
		}
	}
	return false
}

func (c *turns) put(it *FwdItem) {
	a := c.accts[it.Account]
	if a == nil {
		a = &acctQ{}
		c.accts[it.Account] = a
		c.ring = append(c.ring, it.Account)
	}
	if it.New {
		a.news = append(a.news, it)
	} else {
		a.olds = append(a.olds, it)
	}
}

// prune takes an account that has no item left out of the ring.
func (c *turns) prune(acct [16]byte) {
	a := c.accts[acct]
	if a == nil || len(a.news)+len(a.olds) != 0 {
		return
	}
	delete(c.accts, acct)
	i := slices.Index(c.ring, acct)
	c.ring = slices.Delete(c.ring, i, i+1)
	if i < c.next {
		c.next--
	}
}

// Next takes the next item to send, or false when none waits or the unanswered
// limit is reached.
func (q *FwdQueue) Next(now time.Time) (*FwdItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.pending) >= q.lim.ForwardUnanswered {
		return nil, false
	}
	it := q.first.take()
	if it == nil {
		it = q.later.take()
	}
	if it == nil {
		return nil, false
	}
	q.pool.sub(it.Account)
	it.sentAt = now
	q.pending[it.ID] = it
	return it, true
}

// take removes the next item of the account whose turn it is, or returns nil when none waits.
// An account leaves the ring with its last item, so every account in it has one.
func (c *turns) take() *FwdItem {
	if len(c.ring) == 0 {
		return nil
	}
	if c.next >= len(c.ring) {
		c.next = 0
	}
	acct := c.ring[c.next]
	a := c.accts[acct]
	var it *FwdItem
	if len(a.news) > 0 {
		it, a.news = a.news[0], a.news[1:]
	} else {
		it, a.olds = a.olds[0], a.olds[1:]
	}
	if len(a.news)+len(a.olds) == 0 {
		c.prune(acct) // c.next now names the account after it
	} else {
		c.next++
	}
	return it
}

// Answer ends a forward that was answered and returns its item.
func (q *FwdQueue) Answer(id [16]byte) (*FwdItem, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	it, ok := q.pending[id]
	delete(q.pending, id)
	return it, ok
}

// Expire returns the forwards that have waited longer than d for an answer, which
// the caller takes as `unsent`; a late answer for one is dropped. now, like the one of
// Next, is of a clock of elapsed time; a forward dated after it is from a clock that
// has gone back and is expired too, or it would hold one of the unanswered places
// until the old time came back.
func (q *FwdQueue) Expire(now time.Time, d time.Duration) []*FwdItem {
	q.mu.Lock()
	defer q.mu.Unlock()
	var out []*FwdItem
	for id, it := range q.pending {
		if now.Sub(it.sentAt) > d || now.Before(it.sentAt) {
			out = append(out, it)
			delete(q.pending, id)
		}
	}
	return out
}

// Len is the number of queued and unanswered items.
func (q *FwdQueue) Len() (queued, pending int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.pool.total, len(q.pending)
}
