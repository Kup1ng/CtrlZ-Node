package grant

// The marks of 5.7 (p4b-proxy): for one client of an Endpoint, a family whose page and redirected
// name have met. While a mark lives no page of the family is given, so that rule 3 refuses the
// working site no second time.
//
// No live mark is ever dropped to make room: a refusal whose mark is gone comes back at the next
// visit, so a bound that evicts turns an Endpoint with many clients into one that refuses its
// redirected sites without end (S4-1). The bounds are on giving pages instead (room): when one is
// full the page is withheld, which costs only the page, the name stays blocked. A mark for a page
// that was given is always kept, so a bound can be passed by the pages in flight when it fills.
// Those live two minutes (ReuseTTL and noteExtra) and each needs a holder of the table (12).

import (
	"container/heap"
	"time"
)

// markKey is a shareKey inside its Endpoint. It has no source: a mark only hides a page, so what
// one address of the client met holds for its next one (a phone behind carrier NAT).
type markKey struct {
	client [16]byte
	family string
}

type mark struct {
	ep, acct [16]byte // acct is the one whose share the mark counts in
	key      markKey
	until    time.Time
	at       int // position in the queue
}

// epMarks is the marks of one Endpoint.
type epMarks struct {
	byKey    map[markKey]*mark
	byClient map[[16]byte]int // how many each client has
}

type marks struct {
	perClient, perEndpoint int
	byEp                   map[[16]byte]*epMarks
	// due orders them by their end, so that the ended ones go without walking the node's.
	due markQueue
	// pool is the node's bound with the share rule of 5.4, so that one account cannot use up the
	// room of the others.
	pool *pool
}

func newMarks(lim Limits) marks {
	return marks{perClient: lim.MarksPerClient, perEndpoint: lim.MarksPerEndpoint,
		byEp: map[[16]byte]*epMarks{}, pool: newPool(lim.MarksNode)}
}

// live says that the key is marked.
func (m *marks) live(k shareKey, now time.Time) bool {
	e := m.byEp[k.ep]
	if e == nil {
		return false
	}
	mk := e.byKey[markKey{k.client, k.family}]
	return mk != nil && mk.until.After(now)
}

// room says that one more mark of the key is inside every bound. It is asked before a page is
// given, not when the mark is made.
func (m *marks) room(k shareKey, acct [16]byte) bool {
	if e := m.byEp[k.ep]; e != nil && (len(e.byKey) >= m.perEndpoint || e.byClient[k.client] >= m.perClient) {
		return false
	}
	return m.pool.hasRoom(acct, false, [16]byte{})
}

// set marks the key until the given time, or renews its mark.
func (m *marks) set(k shareKey, acct [16]byte, until time.Time) {
	e := m.byEp[k.ep]
	if e == nil {
		e = &epMarks{byKey: map[markKey]*mark{}, byClient: map[[16]byte]int{}}
		m.byEp[k.ep] = e
	}
	key := markKey{k.client, k.family}
	if mk := e.byKey[key]; mk != nil {
		mk.until = until
		heap.Fix(&m.due, mk.at)
		return
	}
	mk := &mark{ep: k.ep, acct: acct, key: key, until: until}
	e.byKey[key] = mk
	e.byClient[k.client]++
	m.pool.force(acct)
	heap.Push(&m.due, mk)
}

// unlink takes a mark that left the queue out of the rest.
func (m *marks) unlink(mk *mark) {
	m.pool.sub(mk.acct)
	e := m.byEp[mk.ep]
	delete(e.byKey, mk.key)
	dec(e.byClient, mk.key.client)
	if len(e.byKey) == 0 {
		delete(m.byEp, mk.ep)
	}
}

// expire drops the marks that have ended.
func (m *marks) expire(now time.Time) {
	for len(m.due) > 0 && !m.due[0].until.After(now) {
		m.unlink(heap.Pop(&m.due).(*mark))
	}
}

// forget drops up to limit marks of an Endpoint and says whether it has any left.
func (m *marks) forget(ep [16]byte, limit int) bool {
	e := m.byEp[ep]
	if e == nil {
		return false
	}
	for _, mk := range e.byKey { // unlink deletes from the map it walks, which Go allows
		if limit == 0 {
			return true
		}
		limit--
		heap.Remove(&m.due, mk.at)
		m.unlink(mk)
	}
	return false
}

type markQueue []*mark

func (q markQueue) Len() int           { return len(q) }
func (q markQueue) Less(i, j int) bool { return q[i].until.Before(q[j].until) }
func (q markQueue) Swap(i, j int)      { q[i], q[j] = q[j], q[i]; q[i].at, q[j].at = i, j }
func (q *markQueue) Push(x any)        { mk := x.(*mark); mk.at = len(*q); *q = append(*q, mk) }
func (q *markQueue) Pop() any {
	old := *q
	n := len(old)
	mk := old[n-1]
	old[n-1] = nil
	*q = old[:n-1]
	return mk
}

// forgetBatch is how many marks one hold of the lock drops at most. Every Grant answer and proxy
// verdict of the node waits for that lock, one Endpoint may have 32,768 marks, and each is taken
// out of the node's whole queue.
const forgetBatch = 500

// ForgetMarks drops the marks of the Endpoints that the image no longer has: no query of theirs
// comes any more, and a tenant who creates and deletes Endpoints would otherwise leave a set
// behind each time. known is asked outside the lock, before each batch.
func (c *Conns) ForgetMarks(known func(ep [16]byte) bool) {
	c.mu.Lock()
	eps := make([][16]byte, 0, len(c.marks.byEp))
	for ep := range c.marks.byEp {
		eps = append(eps, ep)
	}
	c.mu.Unlock()
	for _, ep := range eps {
		for !known(ep) && c.forgetSome(ep) {
		}
	}
}

// forgetSome is one hold of the lock of ForgetMarks.
func (c *Conns) forgetSome(ep [16]byte) (more bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.marks.forget(ep, forgetBatch)
}
