package telemetry

import (
	"bytes"
	"hash/fnv"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
)

// Limits of one counter window (p5-analytics 4.3, D31). Past one of them a query is still
// counted, under its key with the split removed, so a flood of client labels costs the split
// by client and never a count.
const (
	shardCount     = 64
	maxCounterKeys = 2_000   // for one Endpoint in one window
	maxCategoryKey = 800     // likewise
	maxNodeKeys    = 500_000 // counter keys of the node in one window
)

type counterKey struct {
	client, p1, p2 [16]byte
	proto          commonv1.Protocol
	action         commonv1.Action
	refusal        telemetryv1.RefusalReason
}

type categoryKey struct {
	p1, p2 [16]byte
	action commonv1.Action
	cat    uint16
}

// epCounts is what one Endpoint counted in the window in progress.
type epCounts struct {
	c map[counterKey]uint64
	g map[categoryKey]uint64
}

type shard struct {
	mu  sync.Mutex
	acc map[[16]byte]*epCounts
	// bud outlives the windows: the budget of an Endpoint runs a UTC day.
	bud map[[16]byte]*logBudget
}

// counters is the 64 shards. A shard is chosen by Endpoint id, so one Endpoint's counts and
// its budget share one lock.
type counters struct {
	shards   [shardCount]shard
	keys     atomic.Int64 // counter keys of the window in progress, all shards
	accounts *accountDays // the day counts of the accounts, under locks of their own
}

// newCounters makes the counts of a recorder whose log queue holds queueCap events.
func newCounters(queueCap int) *counters {
	c := &counters{accounts: newAccountDays(queueCap)}
	for i := range c.shards {
		c.shards[i].acc = map[[16]byte]*epCounts{}
		c.shards[i].bud = map[[16]byte]*logBudget{}
	}
	return c
}

// hashID picks the shard of an Endpoint or an account. Ids are hashed because an Endpoint id
// may start with its creation time.
func hashID(id [16]byte) uint32 {
	h := fnv.New32a()
	_, _ = h.Write(id[:])
	return h.Sum32()
}

func (c *counters) shardOf(ep [16]byte) *shard { return &c.shards[hashID(ep)%shardCount] }

// countLocked adds one query to the window under the shard's lock. client and the profile
// ids are what the query had; they are dropped when a limit is met.
func (c *counters) countLocked(s *shard, ep [16]byte, ck counterKey, gk categoryKey, withCategory bool) {
	a := s.acc[ep]
	if a == nil {
		a = &epCounts{c: map[counterKey]uint64{}, g: map[categoryKey]uint64{}}
		s.acc[ep] = a
	}
	c.addCounter(a, ck)
	if withCategory {
		if _, ok := a.g[gk]; !ok && len(a.g) >= maxCategoryKey {
			gk.p1, gk.p2 = [16]byte{}, [16]byte{}
		}
		a.g[gk]++
	}
}

func (c *counters) addCounter(a *epCounts, ck counterKey) {
	if _, ok := a.c[ck]; !ok {
		if len(a.c) >= maxCounterKeys || c.keys.Load() >= maxNodeKeys {
			ck.client = [16]byte{}
		}
		if _, ok := a.c[ck]; !ok {
			c.keys.Add(1)
		}
	}
	a.c[ck]++
}

// swap takes the window's counts and starts an empty one. Budgets and account days stay,
// except those of a day that is over.
func (c *counters) swap(now time.Time) []epRows {
	var out []epRows
	today := now.Unix() / 86400
	for i := range c.shards {
		s := &c.shards[i]
		s.mu.Lock()
		old := s.acc
		s.acc = map[[16]byte]*epCounts{}
		for ep, b := range s.bud {
			if dayOver(b.other.day, today) && dayOver(b.udp.day, today) {
				delete(s.bud, ep)
			}
		}
		s.mu.Unlock()
		for ep, a := range old {
			out = append(out, epRows{ep: ep, counts: a})
		}
	}
	c.accounts.sweep(today)
	c.keys.Store(0)
	return out
}

type epRows struct {
	ep     [16]byte
	counts *epCounts
}

// rowsOf turns the swapped counts into items, sorted by key so equal windows compress alike
// and a test can compare files.
func rowsOf(in []epRows) (counters []*telemetryv1.Counter, cats []*telemetryv1.CategoryCounter) {
	for _, e := range in {
		ep := append([]byte(nil), e.ep[:]...)
		for k, n := range e.counts.c {
			counters = append(counters, &telemetryv1.Counter{
				EndpointId: ep, Protocol: k.proto, Action: k.action, Count: n,
				ClientId: idBytes(k.client), ProfileId: idBytes(k.p1), Profile2Id: idBytes(k.p2), Refusal: k.refusal,
			})
		}
		for k, n := range e.counts.g {
			cats = append(cats, &telemetryv1.CategoryCounter{
				EndpointId: ep, ProfileId: idBytes(k.p1), Profile2Id: idBytes(k.p2), Action: k.action, TrafficCat: uint32(k.cat), Count: n,
			})
		}
	}
	sort.Slice(counters, func(i, j int) bool { return counterLess(counters[i], counters[j]) })
	sort.Slice(cats, func(i, j int) bool { return categoryLess(cats[i], cats[j]) })
	return counters, cats
}

func idBytes(id [16]byte) []byte {
	if id == ([16]byte{}) {
		return nil
	}
	return append([]byte(nil), id[:]...)
}

func counterLess(a, b *telemetryv1.Counter) bool {
	if c := bytes.Compare(a.EndpointId, b.EndpointId); c != 0 {
		return c < 0
	}
	if c := bytes.Compare(a.ClientId, b.ClientId); c != 0 {
		return c < 0
	}
	if c := bytes.Compare(a.ProfileId, b.ProfileId); c != 0 {
		return c < 0
	}
	if c := bytes.Compare(a.Profile2Id, b.Profile2Id); c != 0 {
		return c < 0
	}
	if a.Protocol != b.Protocol {
		return a.Protocol < b.Protocol
	}
	if a.Action != b.Action {
		return a.Action < b.Action
	}
	return a.Refusal < b.Refusal
}

func categoryLess(a, b *telemetryv1.CategoryCounter) bool {
	if c := bytes.Compare(a.EndpointId, b.EndpointId); c != 0 {
		return c < 0
	}
	if c := bytes.Compare(a.ProfileId, b.ProfileId); c != 0 {
		return c < 0
	}
	if c := bytes.Compare(a.Profile2Id, b.Profile2Id); c != 0 {
		return c < 0
	}
	if a.Action != b.Action {
		return a.Action < b.Action
	}
	return a.TrafficCat < b.TrafficCat
}
