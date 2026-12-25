package cache

import (
	"errors"
	"hash/fnv"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/lru"
)

type Segment uint8

const (
	Shared Segment = iota
	Free
	nSegments
)

func (s Segment) String() string {
	if s == Free {
		return "free"
	}
	return "shared"
}

const (
	DefaultSharedBytes int64 = 512 << 20
	DefaultFreeBytes   int64 = 64 << 20

	DefaultMaxTTL = 24 * time.Hour

	shards = 16
)

type Key struct {
	QName       string
	QType       uint16
	Class       uint16
	EffectiveCD bool
	ECS         string
	Route       string
}

func KeyOf(n names.Name, qtype, class uint16, p policy.ResolveParams, route string) Key {
	k := Key{QName: string(n.Wire()), QType: qtype, Class: class, EffectiveCD: p.EffectiveCD, Route: route}
	if p.ECS.IsValid() {
		k.ECS = p.ECS.Masked().String()
	}
	return k
}

type Config struct {
	SharedBytes int64
	FreeBytes   int64
	MaxTTL      time.Duration

	Gate Gate

	Now func() time.Time
}

type Stats struct {
	Hits, Misses, Puts, Rejected, Evicted uint64
	Entries                               int
	Bytes                                 int64
}

var (
	ErrNotCacheable = errors.New("cache: answer is not cacheable")
	ErrSanityGate   = errors.New("cache: Sanity Gate rejected the answer")
)

type entry struct {
	ans    policy.TrueAnswer
	stored time.Time
	ttl    uint32
}

type shard struct {
	mu sync.Mutex
	l  *lru.Cache[Key, *entry]
}

type segment struct {
	shards  [shards]shard
	fl      sync.Mutex
	flights map[Key]*flight

	gen     atomic.Uint64
	hits    atomic.Uint64
	misses  atomic.Uint64
	puts    atomic.Uint64
	reject  atomic.Uint64
	evicted atomic.Uint64
}

type flight struct {
	gen  uint64
	done chan struct{}
	ans  *policy.TrueAnswer
	err  error
}

type Cache struct {
	seg    [nSegments]*segment
	gate   Gate
	now    func() time.Time
	maxTTL uint32
}

func New(cfg Config) *Cache {
	if cfg.SharedBytes <= 0 {
		cfg.SharedBytes = DefaultSharedBytes
	}
	if cfg.FreeBytes <= 0 {
		cfg.FreeBytes = DefaultFreeBytes
	}
	if cfg.MaxTTL <= 0 {
		cfg.MaxTTL = DefaultMaxTTL
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	c := &Cache{gate: cfg.Gate, now: cfg.Now, maxTTL: uint32(cfg.MaxTTL / time.Second)}
	for i, b := range [nSegments]int64{cfg.SharedBytes, cfg.FreeBytes} {
		s := &segment{flights: map[Key]*flight{}}
		for j := range s.shards {
			s.shards[j].l = lru.New[Key, *entry](b / shards)
		}
		c.seg[i] = s
	}
	return c
}

func (c *Cache) Gate() *Gate { return &c.gate }

func (s *segment) shardOf(k Key) *shard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(k.QName))
	_, _ = h.Write([]byte{byte(k.QType >> 8), byte(k.QType), byte(k.Class >> 8), byte(k.Class)})
	if k.EffectiveCD {
		_, _ = h.Write([]byte{1})
	}
	_, _ = h.Write([]byte(k.ECS))
	_, _ = h.Write([]byte(k.Route))
	return &s.shards[h.Sum32()%shards]
}

func (c *Cache) Get(seg Segment, k Key) (*policy.TrueAnswer, bool) {
	return c.get(seg, k, true)
}

func (c *Cache) Peek(seg Segment, k Key) (*policy.TrueAnswer, bool) {
	return c.get(seg, k, false)
}

func (c *Cache) get(seg Segment, k Key, count bool) (*policy.TrueAnswer, bool) {
	s := c.seg[seg]
	sh := s.shardOf(k)
	now := c.now()
	sh.mu.Lock()
	e, ok := sh.l.Get(k)
	if ok && now.Sub(e.stored) >= time.Duration(e.ttl)*time.Second {
		sh.l.Remove(k)
		ok = false
	}
	sh.mu.Unlock()
	if !ok {
		if count {
			s.misses.Add(1)
		}
		return nil, false
	}
	if count {
		s.hits.Add(1)
	}
	age := uint32(now.Sub(e.stored) / time.Second)
	return aged(&e.ans, age), true
}

func aged(a *policy.TrueAnswer, age uint32) *policy.TrueAnswer {
	out := *a
	out.Chain = append([]names.Name(nil), a.Chain...)
	out.Answer = agedRRs(a.Answer, age)
	out.Authority = agedRRs(a.Authority, age)
	return &out
}

func agedRRs(in []policy.RR, age uint32) []policy.RR {
	if in == nil {
		return nil
	}
	out := make([]policy.RR, len(in))
	copy(out, in)
	for i := range out {
		if out[i].TTL > age {
			out[i].TTL -= age
		} else {
			out[i].TTL = 0
		}
	}
	return out
}

func (c *Cache) Put(seg Segment, k Key, qname names.Name, a *policy.TrueAnswer) error {
	return c.put(seg, k, qname, a, c.seg[seg].gen.Load())
}

func (c *Cache) Generation(seg Segment) uint64 { return c.seg[seg].gen.Load() }

func (c *Cache) PutGen(seg Segment, k Key, qname names.Name, a *policy.TrueAnswer, gen uint64) error {
	return c.put(seg, k, qname, a, gen)
}

var ErrStale = errors.New("cache: fetch began before a purge")

func (c *Cache) put(seg Segment, k Key, qname names.Name, a *policy.TrueAnswer, gen uint64) error {
	s := c.seg[seg]
	if a == nil || a.Failed || (a.RCode != policy.RCodeNoError && a.RCode != policy.RCodeNXDomain) {
		return ErrNotCacheable
	}
	if v := c.gate.Check(qname, a); !v.OK {
		s.reject.Add(1)
		return ErrSanityGate
	}
	ttl := minTTL(a)
	if ttl > c.maxTTL {
		ttl = c.maxTTL
	}
	if ttl == 0 {
		return ErrNotCacheable
	}
	e := &entry{ans: *a, stored: c.now(), ttl: ttl}
	e.ans.Chain = append([]names.Name(nil), a.Chain...)
	e.ans.Answer = append([]policy.RR(nil), a.Answer...)
	e.ans.Authority = append([]policy.RR(nil), a.Authority...)
	sh := s.shardOf(k)
	sh.mu.Lock()

	if s.gen.Load() != gen {
		sh.mu.Unlock()
		return ErrStale
	}
	ev := sh.l.Add(k, e, cost(k, a))
	sh.mu.Unlock()
	s.puts.Add(1)
	if ev > 0 {
		s.evicted.Add(uint64(ev))
	}
	return nil
}

func minTTL(a *policy.TrueAnswer) uint32 {
	min, any := uint32(0xFFFFFFFF), false
	for _, sec := range [][]policy.RR{a.Answer, a.Authority} {
		for i := range sec {
			if sec[i].Type == policy.TypeRRSIG {
				continue
			}
			any = true
			if sec[i].TTL < min {
				min = sec[i].TTL
			}
		}
	}
	if !any {
		return 0
	}
	return min
}

const (
	rrSize        = int64(unsafe.Sizeof(policy.RR{}))
	nameSize      = int64(unsafe.Sizeof(names.Name{}))
	entryOverhead = 512
)

func cost(k Key, a *policy.TrueAnswer) int64 {
	n := int64(len(k.QName)+len(k.ECS)+len(k.Route)) + entryOverhead
	for _, sec := range [][]policy.RR{a.Answer, a.Authority} {
		for i := range sec {

			n += rrSize + (int64(len(sec[i].Data))+15)&^15
		}
	}
	n += int64(len(a.Chain)) * nameSize
	return n
}

func (c *Cache) Do(seg Segment, k Key, cancel <-chan struct{}, fetch func() (*policy.TrueAnswer, error)) (*policy.TrueAnswer, error) {
	s := c.seg[seg]
	s.fl.Lock()
	f, ok := s.flights[k]
	if ok && f.gen != s.gen.Load() {

		ok = false
	}
	if !ok {
		f = &flight{gen: s.gen.Load(), done: make(chan struct{})}
		s.flights[k] = f
		go func() {
			defer func() {

				if recover() != nil {
					f.ans, f.err = nil, errFetch
				}
				s.fl.Lock()
				if s.flights[k] == f {
					delete(s.flights, k)
				}
				s.fl.Unlock()
				close(f.done)
			}()
			f.ans, f.err = fetch()
		}()
	}
	s.fl.Unlock()
	select {
	case <-f.done:
	case <-cancel:
		return nil, errWait
	}
	if f.err != nil {
		return nil, f.err
	}
	return aged(f.ans, 0), nil
}

var (
	errFetch = errors.New("cache: fetch failed")
	errWait  = errors.New("cache: wait cancelled")
)

func (c *Cache) Purge(seg Segment) {

	c.seg[seg].gen.Add(1)
	for i := range c.seg[seg].shards {
		sh := &c.seg[seg].shards[i]
		sh.mu.Lock()
		sh.l.Clear()
		sh.mu.Unlock()
	}
}

func (c *Cache) Stats(seg Segment) Stats {
	s := c.seg[seg]
	st := Stats{Hits: s.hits.Load(), Misses: s.misses.Load(), Puts: s.puts.Load(), Rejected: s.reject.Load(), Evicted: s.evicted.Load()}
	for i := range s.shards {
		sh := &s.shards[i]
		sh.mu.Lock()
		st.Entries += sh.l.Len()
		st.Bytes += sh.l.Used()
		sh.mu.Unlock()
	}
	return st
}
