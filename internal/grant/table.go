package grant

import (
	"context"
	"hash/fnv"
	"net/netip"
	"slices"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// Verdict is what Put answers (4.2).
type Verdict uint8

const (
	// Ok: the holder is in the entry and the answer may be given.
	Ok Verdict = iota
	// Validate: the source is not validated and nothing was written; the handler
	// answers TC=1 with no records.
	Validate
	// Refused: nothing was written for this holder; Reason says why.
	Refused
)

// Reasons of a refusal (4.2). They are counter names and never carry a value.
const (
	ReasonCollision   = "collision"
	ReasonEndpointCap = "endpoint_cap"
	ReasonNodeCap     = "node_cap"
	ReasonUnsafe      = "unsafe" // judged by the caller (R9), counted here
)

// Width is the grant_width of NodeConfig (4.3).
type Width uint8

const (
	WidthExact Width = iota
	WidthPrefix24
	WidthCarrier
)

// PutReq is one Put (4.2). The caller has already judged R9 (step 1) and decided
// the outcome; the table judges steps 2 to 4.
type PutReq struct {
	Name   []byte // canonical wire
	Source netip.Addr
	// ASN of the source (GeoIP), 0 when unknown: an ASN of 0 never matches (4.3).
	ASN    uint32
	Out    Outcome
	Holder Holder // Expires and LastDecide are set by the table
	// Validated is TCP, an encrypted transport, or UDP with a valid server cookie.
	Validated bool
	// EndpointCap is grant_cap of the Endpoint's record, 0 for the default.
	EndpointCap int
	// Privileged says the source is in a claim or an authorized prefix: only such a
	// source may use the last quarter of the Endpoint's room.
	Privileged bool
	// ExpiresAt, for a forwarded Put, is the sender's expiry on the table's own clock
	// (After of what is left of it in hub time); it is cut to 4 h from now. Zero means
	// 4 h.
	ExpiresAt time.Time
	// Short makes the holder live this long and no longer (a forwarded Grant that
	// waits for the image to catch up, 4.5). Zero means the normal lifetime.
	Short time.Duration
	// Joins is the test of SC 10.3 with the live outcome as the offer: it says
	// whether this holder's own decision allows that outcome. It may be slow (it
	// reruns the evaluator), so it is called with no lock held. Nil means no.
	Joins func(live Outcome) bool
	// Dead says a location has no usable exit on this node, so that a Put whose own location has
	// one may take the entry off it (moves). Nil means never, which every forwarded Put is. It is
	// called under the shard's lock and must not block.
	Dead func(location uint16) bool
	// Confirm says an answer for this location would rest on the peer's copy alone (p4b-proxy 6.5
	// item 4), so that an old acceptance is asked for again. Nil means never. It is called under
	// the shard's lock and must not block.
	Confirm func(location uint16) bool
}

// moves says a Put may take the entry off a location that is down here (p4b-proxy 4.2): every
// other holder drew its location from a rule that holds the new one too, so nobody's connections
// are sent anywhere that holder's own rule would not send them. Without this an entry that only
// Auto and Random hold would stay on the dead location while another of their set works, for as
// long as any of them keeps asking.
func (p *PutReq) moves(e *entry) bool {
	if p.Dead == nil || e.out.Kind != KindRedirect || p.Out.Kind != KindRedirect || e.out.Dial != p.Out.Dial ||
		e.out.Location == p.Out.Location || !p.Dead(e.out.Location) {
		return false
	}
	for i := range e.holders {
		h := &e.holders[i]
		if h.Endpoint == p.Holder.Endpoint && h.Client == p.Holder.Client {
			continue // this decision is the newer one of these
		}
		if h.Pick == PickFixed || !slices.Contains(h.Set, p.Out.Location) {
			return false
		}
	}
	return true
}

// PutResult is the answer of Put.
type PutResult struct {
	Verdict Verdict
	Reason  string
	// Alone: the peer holds no copy, so the answer leaves its address out (4.5).
	Alone bool
	// Offer: a deciding query of a holder decided here whose peer copy is missing or
	// past half its life; the caller queues a forward.
	Offer bool
	// Ask marks an Offer made only to confirm a copy the peer already accepted: its failure
	// takes the trust from that copy (Doubt) and does not make the holder alone.
	Ask bool
	// Down marks an Offer made while an answer may rest on the peer's copy alone (PutReq.Confirm):
	// the location is likely down on the peer too, and no refusal of it is kept for long.
	Down bool
	// Holder is the stored holder after the write (Ok only).
	Holder Holder
	// Out is the outcome the entry holds after the write (Ok only). A holder that
	// joined a live outcome gets the live one here, not its own decision, and that
	// is what a forward to the peer must carry (4.2: two outcomes meet on a pair
	// only when two forwards cross).
	Out Outcome
}

const nShards = 64

type widenSet struct {
	ents map[*entry]struct{} // entries with at least one widenable holder
	sum  map[sumKey]int32
}

type sumKey struct {
	ep  [16]byte
	out Outcome
}

type nameSet struct {
	bySrc map[netip.Addr]*entry
	by24  map[[3]byte]*widenSet
	byASN map[uint32]*widenSet
}

type entry struct {
	ns      *nameSet
	name    string
	src     netip.Addr
	asn     uint32
	out     Outcome
	holders []Holder
}

type shard struct {
	mu    sync.Mutex
	names map[string]*nameSet
}

// pool is a counted room under the share rule of 5.4. Shared connections (those of
// an entry that several accounts hold) have their own part, at most half of it, in
// which a source gets one more by the same rule; they count in total too, so the
// pool never fills.
type pool struct {
	cap, total int
	by         map[[16]byte]int
	shTotal    int
	shBy       map[[16]byte]int
}

func newPool(cap int) *pool {
	return &pool{cap: cap, by: map[[16]byte]int{}, shBy: map[[16]byte]int{}}
}

// add is the share rule: an account gets one more only while what it holds is below
// an eighth of the free room of the pool. So one account holds at most a ninth of
// it and the pool never fills for the others.
func (p *pool) add(acct [16]byte) bool {
	free := p.cap - p.total
	if free <= 0 || p.by[acct]*8 >= free {
		return false
	}
	p.by[acct]++
	p.total++
	return true
}

func (p *pool) sub(acct [16]byte) {
	if p.by[acct] > 0 {
		p.by[acct]--
		if p.by[acct] == 0 {
			delete(p.by, acct)
		}
		p.total--
	}
}

func (p *pool) addShared(src [16]byte) bool {
	free := p.cap/2 - p.shTotal
	if free <= 0 || p.total >= p.cap || p.shBy[src]*8 >= free {
		return false
	}
	p.shBy[src]++
	p.shTotal++
	p.total++
	return true
}

func (p *pool) subShared(src [16]byte) {
	if p.shBy[src] > 0 {
		p.shBy[src]--
		if p.shBy[src] == 0 {
			delete(p.shBy, src)
		}
		p.shTotal--
		p.total--
	}
}

// force counts a place that already exists (a rebuilt table, a connection that moved):
// it is never refused, and may take a pool past its cap for as long as it lives.
func (p *pool) force(acct [16]byte) { p.by[acct]++; p.total++ }

func (p *pool) forceShared(src [16]byte) { p.shBy[src]++; p.shTotal++; p.total++ }

type epCount struct {
	total, fwd int
	perSrc     map[netip.Addr]int
}

// Table is the Grant table (4.1). It is safe for concurrent use.
type Table struct {
	lim Limits
	now func() time.Time

	shards [nShards]shard

	smu    sync.Mutex // counters and pools; taken after a shard's lock, never before
	node   *pool
	nodeFw *pool
	eps    map[[16]byte]*epCount
	srcN   map[any]int

	wmu      sync.Mutex
	waits    map[waitKey][]chan struct{}
	waitSrc  map[netip.Addr]int
	waitNode int
	// nwait mirrors waitNode for signal, so a Put with nobody waiting (the usual
	// case) takes no process-wide lock.
	nwait atomic.Int64

	fullAt  atomic.Int64 // Unix second of the last node_cap refusal
	sweepAt atomic.Uint32

	// peer is what the Grants of the pair peer are (peermem.go).
	peer peerMemory

	// Counters are read-mostly maps of atomics, so the hot path of a deciding query
	// bumps one without a process-wide lock. cmu guards only the creation of a new
	// width row.
	counts sync.Map // string -> *atomic.Uint64
	cmu    sync.Mutex
	widths sync.Map // uint32 -> *widthRow
	nWidth int
	// overRow is row 0 once the 600 cap is reached: an ASN that arrives after that
	// finds it with one atomic load, so the overflow path never takes cmu.
	overRow atomic.Pointer[widthRow]
	last    atomic.Pointer[string]
}

type widthRow [6]atomic.Uint64

type waitKey struct {
	name string
	src  netip.Addr
}

// NewTable makes a table. now is a clock of elapsed time, never hub time (clock.go);
// nil means time.Now.
func NewTable(lim Limits, now func() time.Time) *Table {
	t := &Table{lim: lim, now: steady(now), node: newPool(lim.NodeHolders), nodeFw: newPool(lim.NodeForwarded),
		eps: map[[16]byte]*epCount{}, srcN: map[any]int{}, waits: map[waitKey][]chan struct{}{}, waitSrc: map[netip.Addr]int{}}
	for i := range t.shards {
		t.shards[i].names = map[string]*nameSet{}
	}
	return t
}

func (t *Table) shard(name []byte) *shard {
	h := fnv.New32a()
	_, _ = h.Write(name)
	return &t.shards[h.Sum32()%nShards]
}

// Count adds to a named counter (a reason, never a value).
func (t *Table) Count(name string) {
	if v, ok := t.counts.Load(name); ok {
		v.(*atomic.Uint64).Add(1)
		return
	}
	v, _ := t.counts.LoadOrStore(name, new(atomic.Uint64))
	v.(*atomic.Uint64).Add(1)
}

// Full reports whether a node_cap refusal happened in the last 60 s (proxy_state.full).
// A refusal dated after now is not one of them: it would read as full until that time
// came back.
func (t *Table) Full() bool {
	at := t.fullAt.Load()
	if at == 0 {
		return false
	}
	age := t.now().Unix() - at
	return age >= 0 && age < 60
}

// Left is what remains of the life of a holder this table returned. It is how a
// holder's expiry leaves the table: the caller adds it to hub time.
func (t *Table) Left(h *Holder) time.Duration {
	return time.Duration(h.Expires-t.now().Unix()) * time.Second
}

// After is the instant d from now on the table's clock, for PutReq.ExpiresAt. d is
// what remains of an expiry dated in another clock.
func (t *Table) After(d time.Duration) time.Time {
	return time.Unix(t.now().Unix(), 0).Add(d)
}

// Holders is the number of holders in the table.
func (t *Table) Holders() int {
	t.smu.Lock()
	defer t.smu.Unlock()
	return t.node.total
}

// ---- entry bookkeeping (shard lock held)

func (sh *shard) set(name string, create bool) *nameSet {
	ns := sh.names[name]
	if ns == nil && create {
		ns = &nameSet{bySrc: map[netip.Addr]*entry{}, by24: map[[3]byte]*widenSet{}, byASN: map[uint32]*widenSet{}}
		sh.names[name] = ns
	}
	return ns
}

func prefix24(a netip.Addr) ([3]byte, bool) {
	if !a.Is4() {
		return [3]byte{}, false
	}
	b := a.As4()
	return [3]byte{b[0], b[1], b[2]}, true
}

// unindex removes the entry's contribution to the width buckets; index adds it.
// Only widenable holders count (4.3): a wildcard rule never widens.
func (e *entry) unindex() { e.reindex(-1) }
func (e *entry) index()   { e.reindex(1) }

func (e *entry) reindex(d int32) {
	wide := false
	for i := range e.holders {
		if e.holders[i].Widenable {
			wide = true
			break
		}
	}
	if !wide {
		return
	}
	touch := func(b *widenSet) {
		if d > 0 {
			b.ents[e] = struct{}{}
		} else {
			delete(b.ents, e)
		}
		for i := range e.holders {
			if !e.holders[i].Widenable {
				continue
			}
			k := sumKey{e.holders[i].Endpoint, e.out}
			b.sum[k] += d
			if b.sum[k] <= 0 {
				delete(b.sum, k)
			}
		}
	}
	if p, ok := prefix24(e.src); ok {
		b := e.ns.by24[p]
		if b == nil && d > 0 {
			b = &widenSet{ents: map[*entry]struct{}{}, sum: map[sumKey]int32{}}
			e.ns.by24[p] = b
		}
		if b != nil {
			touch(b)
			if len(b.ents) == 0 {
				delete(e.ns.by24, p)
			}
		}
	}
	if e.asn != 0 {
		b := e.ns.byASN[e.asn]
		if b == nil && d > 0 {
			b = &widenSet{ents: map[*entry]struct{}{}, sum: map[sumKey]int32{}}
			e.ns.byASN[e.asn] = b
		}
		if b != nil {
			touch(b)
			if len(b.ents) == 0 {
				delete(e.ns.byASN, e.asn)
			}
		}
	}
}

// release gives back the counters of holder i without touching the slice.
func (t *Table) release(h *Holder, src netip.Addr) {
	t.smu.Lock()
	t.node.sub(h.Account)
	if h.forwarded() {
		t.nodeFw.sub(h.Account)
	}
	if c := t.eps[h.Endpoint]; c != nil {
		c.total--
		if h.forwarded() {
			c.fwd--
		}
		if c.perSrc[src]--; c.perSrc[src] <= 0 {
			delete(c.perSrc, src)
		}
		if c.total <= 0 {
			delete(t.eps, h.Endpoint)
		}
	}
	t.smu.Unlock()
}

// dropAt removes holder i of an entry that is NOT indexed at the moment (the
// caller unindexed it and indexes again after its changes).
func (t *Table) dropAt(e *entry, i int) {
	t.release(&e.holders[i], e.src)
	e.holders = append(e.holders[:i], e.holders[i+1:]...)
}

// retire removes an empty entry.
func (t *Table) retire(sh *shard, e *entry) {
	if len(e.holders) != 0 || e.ns.bySrc[e.src] != e {
		return
	}
	delete(e.ns.bySrc, e.src)
	if len(e.ns.bySrc) == 0 {
		delete(sh.names, e.name)
	}
	t.srcCount(e, -1)
}

// register puts a new entry with its first holder into the table.
func (t *Table) register(e *entry) {
	e.ns.bySrc[e.src] = e
	t.srcCount(e, 1)
}

// srcCount keeps the third index of 4.1: the number of entries of each source, and
// of each /24 and ASN, so the pool of a new connection is found in one lookup.
func (t *Table) srcCount(e *entry, d int) {
	t.smu.Lock()
	defer t.smu.Unlock()
	bump := func(k any) {
		t.srcN[k] += d
		if t.srcN[k] <= 0 {
			delete(t.srcN, k)
		}
	}
	bump(e.src)
	if p, ok := prefix24(e.src); ok {
		bump(p)
	}
	if e.asn != 0 {
		bump(e.asn)
	}
}

// live returns the entry of (name, src) with its expired holders removed.
func (t *Table) live(sh *shard, name string, src netip.Addr, now int64) *entry {
	ns := sh.names[name]
	if ns == nil {
		return nil
	}
	e := ns.bySrc[src]
	if e == nil {
		return nil
	}
	t.expire(sh, e, now)
	if len(e.holders) == 0 {
		return nil
	}
	return e
}

func (t *Table) expire(sh *shard, e *entry, now int64) {
	any := false
	for i := range e.holders {
		if e.holders[i].Expires <= now {
			any = true
			break
		}
	}
	if !any {
		return
	}
	e.unindex()
	for i := len(e.holders) - 1; i >= 0; i-- {
		if e.holders[i].Expires <= now {
			t.dropAt(e, i)
		}
	}
	e.index()
	t.retire(sh, e)
}

func (e *entry) find(id holderID) int {
	for i := range e.holders {
		if e.holders[i].id() == id {
			return i
		}
	}
	return -1
}

// addHolder applies the caps of 4.2 step 4 and appends. The entry is unindexed by
// the caller. It returns "" or a reason.
func (t *Table) addHolder(e *entry, h Holder, p *PutReq) string {
	// 4.1: holders of at most 64 Endpoints, 8 of one Endpoint. The cap counts
	// distinct Endpoints, so many accounts behind one carrier address do not fill an
	// entry with the 8 holders of the first few.
	n := 0
	for i := range e.holders {
		if e.holders[i].Endpoint == h.Endpoint {
			n++
		}
	}
	if n >= MaxPerEndpoint {
		return ReasonCollision
	}
	if n == 0 && len(e.holders) >= MaxEndpoints { // fewer holders than that cannot be 64 Endpoints
		seen := make(map[[16]byte]struct{}, MaxEndpoints)
		for i := range e.holders {
			seen[e.holders[i].Endpoint] = struct{}{}
		}
		if len(seen) >= MaxEndpoints {
			return ReasonCollision
		}
	}
	capE := p.EndpointCap
	if capE <= 0 {
		capE = t.lim.DefaultEndpointCap
	}
	t.smu.Lock()
	defer t.smu.Unlock()
	c := t.eps[h.Endpoint]
	if c == nil {
		c = &epCount{perSrc: map[netip.Addr]int{}}
	}
	switch {
	case c.total >= capE:
		return ReasonEndpointCap
	case c.perSrc[e.src] >= max(capE/4, 1):
		return ReasonEndpointCap
	case !p.Privileged && c.total >= capE-capE/4:
		return ReasonEndpointCap // the last quarter is for claims and authorized prefixes
	case h.forwarded() && c.fwd >= max(capE/t.lim.EndpointForwardDiv, 1):
		return ReasonEndpointCap
	}
	if !t.node.add(h.Account) {
		t.fullAt.Store(t.now().Unix())
		return ReasonNodeCap
	}
	if h.forwarded() && !t.nodeFw.add(h.Account) {
		t.node.sub(h.Account)
		t.fullAt.Store(t.now().Unix())
		return ReasonNodeCap
	}
	c.total++
	c.perSrc[e.src]++
	if h.forwarded() {
		c.fwd++
	}
	t.eps[h.Endpoint] = c
	e.holders = append(e.holders, h)
	return ""
}

func (t *Table) stamp(p *PutReq, now int64) Holder {
	h := p.Holder
	h.LastDecide = now
	life := HolderLife
	if !p.ExpiresAt.IsZero() {
		if d := p.ExpiresAt.Sub(time.Unix(now, 0)); d < life {
			life = d
		}
	}
	if p.Short > 0 && p.Short < life {
		life = p.Short
	}
	if life < time.Second {
		life = time.Second
	}
	h.Expires = now + int64(life/time.Second)
	return h
}

// refresh updates a stored holder from a deciding query of the same identity.
//
// short is set for a forward kept for 60 s because the receiver's image is behind the
// sender's: such a copy must never cut a holder that already lives longer, or a peer
// that has lost its panel link would lose every live copy at the first forward.
func refresh(dst *Holder, src Holder, short bool) {
	keep := *dst
	*dst = src
	if short && keep.Expires > dst.Expires {
		dst.Expires = keep.Expires
	}
	// What the offer machinery learned about the peer survives a refresh.
	dst.Alone, dst.OfferAt, dst.SentAt = keep.Alone, keep.OfferAt, keep.SentAt
	dst.AskAt, dst.Unsure, dst.epoch = keep.AskAt, keep.Unsure, keep.epoch
	if keep.forwarded() {
		dst.Alone = false
	}
}

// Put is 4.2 steps 2 to 4. See PutReq for what the caller has done before.
func (t *Table) Put(p *PutReq) PutResult {
	name := string(p.Name)
	sh := t.shard(p.Name)
	var joinFor Outcome
	var joinOK, joinKnown bool
	for {
		sh.mu.Lock()
		now := t.now().Unix()
		e := t.live(sh, name, p.Source, now)
		id := p.Holder.id()

		if !p.Validated {
			// Step 2: writes nothing, refreshes nothing, replaces nothing.
			res := PutResult{Verdict: Validate}
			if e != nil {
				// A down answer that could only name our own node, although the peer may well serve
				// it, sends the client to TCP: a validated query asks the peer again.
				// The same for a holder the peer never took, whose offer is due again.
				if i := e.find(id); i >= 0 && e.out == p.Out && e.holders[i].Expires-now >= MaxProxyTTL {
					h := e.holders[i] // a copy: nothing is written
					switch {
					case !h.forwarded() && h.epoch != t.peerEpoch():
						// The copy of the peer is gone, and this query queues no forward. An answer
						// that would rest on the peer goes to TCP, any other leaves the peer out.
						if !p.restsOnPeer(e.out) {
							h.relearn(t.peerEpoch())
							h.Alone = true
							res = PutResult{Verdict: Ok, Alone: true, Holder: h, Out: e.out}
						}
					case !(p.asks(e.out, &h, now) && now-h.SentAt > 2*peerFreshS) && !p.reoffers(e.out, &h, now):
						res = PutResult{Verdict: Ok, Alone: h.Alone, Holder: h, Out: e.out}
					}
				}
			}
			sh.mu.Unlock()
			t.Count("put_" + map[Verdict]string{Ok: "ok", Validate: "validate"}[res.Verdict])
			return res
		}

		// A forward older than the one that wrote this holder changes nothing (Holder.Arrived).
		if e != nil {
			if i := e.find(id); i >= 0 && e.holders[i].Arrived > p.Holder.Arrived {
				res := PutResult{Verdict: Ok, Alone: e.holders[i].Alone, Holder: e.holders[i], Out: e.out}
				sh.mu.Unlock()
				return res
			}
		}

		stamped := t.stamp(p, now)
		if e == nil {
			ns := sh.set(name, true)
			e = &entry{ns: ns, name: name, src: p.Source, asn: p.ASN, out: p.Out}
			if r := t.addHolder(e, stamped, p); r != "" {
				if len(ns.bySrc) == 0 {
					delete(sh.names, name)
				}
				sh.mu.Unlock()
				return t.refused(r)
			}
			t.register(e)
			e.index()
			return t.written(sh, e, id, now, p)
		}

		i := e.find(id)
		allMine := true
		for k := range e.holders {
			if e.holders[k].Endpoint != p.Holder.Endpoint || e.holders[k].Client != p.Holder.Client {
				allMine = false
				break
			}
		}
		switch {
		case i >= 0 && e.out == p.Out:
			e.unindex()
			refresh(&e.holders[i], stamped, p.Short > 0)
			e.index()
			return t.written(sh, e, id, now, p)
		case allMine || p.moves(e):
			// Its own newer decision, or a way off a location that is down that every holder's rule
			// allows: the outcome becomes the new one (not an end of 4.6).
			e.unindex()
			old := e.out
			e.out = p.Out
			if i >= 0 {
				refresh(&e.holders[i], stamped, p.Short > 0)
			} else if r := t.addHolder(e, stamped, p); r != "" {
				e.out = old // nobody decided the new outcome, so the others keep theirs
				e.index()
				sh.mu.Unlock()
				return t.refused(r)
			}
			if e.out != old {
				// The peer holds a forward of the old outcome and it is now wrong. Every local
				// holder is offered again at once: keeping OfferAt from the old outcome would
				// leave the old copy answering a failover for up to half a holder life (4.5).
				for k := range e.holders {
					if h := &e.holders[k]; !h.forwarded() {
						h.OfferAt, h.SentAt, h.AskAt, h.Unsure = 0, 0, 0, false
					}
				}
			}
			e.index()
			return t.written(sh, e, id, now, p)
		}

		// Another client or Endpoint holds the entry: join when this holder's own
		// decision allows the live outcome. The test reruns the evaluator, so it runs
		// with the lock released and is judged again against the live outcome.
		//
		// A Branded page is the page of one account (SC 10.3: a device trusts the pages
		// of its own account), and the connection of such an entry is served with the
		// newest holder's Endpoint and key. So a kind 2 entry is joined by holders of
		// its account only: another account's device is refused and stays blocked.
		crossAccount := e.out.Kind == KindBlockPage && !e.sameAccount(p.Holder.Account)
		if !crossAccount && (!joinKnown || joinFor != e.out) {
			live := e.out
			sh.mu.Unlock()
			joinOK = p.Joins != nil && p.Joins(live)
			joinKnown, joinFor = true, live
			continue
		}
		if joinOK && !crossAccount {
			e.unindex()
			if i >= 0 {
				refresh(&e.holders[i], stamped, p.Short > 0)
			} else if r := t.addHolder(e, stamped, p); r != "" {
				e.index()
				sh.mu.Unlock()
				return t.refused(r)
			}
			e.index()
			return t.written(sh, e, id, now, p)
		}

		// No join: the holders of this (Endpoint, client) leave, and for a Put decided
		// here so do those of this account that have been silent for MaxProxyTTL,
		// because no cache holds an answer of them. Leaving closes nothing.
		e.unindex()
		for k := len(e.holders) - 1; k >= 0; k-- {
			h := &e.holders[k]
			mine := h.Endpoint == p.Holder.Endpoint && h.Client == p.Holder.Client
			// Only a holder decided here ages: a forwarded copy has no deciding query of this
			// node, and its LastDecide is the time of the last forward, not of the device's
			// last query at the peer. The bound is the model's (>=).
			stale := !p.Holder.forwarded() && !h.forwarded() && h.Account == p.Holder.Account && now-h.LastDecide >= MaxProxyTTL
			if mine || stale {
				t.dropAt(e, k)
			}
		}
		if len(e.holders) == 0 {
			e.out = p.Out
			if r := t.addHolder(e, stamped, p); r != "" {
				t.retire(sh, e)
				sh.mu.Unlock()
				return t.refused(r)
			}
			e.index()
			return t.written(sh, e, id, now, p)
		}
		e.index()
		sh.mu.Unlock()
		return t.refused(ReasonCollision)
	}
}

// written finishes an Ok under the shard lock and releases it.
func (t *Table) written(sh *shard, e *entry, id holderID, now int64, p *PutReq) PutResult {
	i := e.find(id)
	h := &e.holders[i]
	if !h.forwarded() {
		h.relearn(t.peerEpoch())
	}
	res := PutResult{Verdict: Ok, Alone: h.Alone, Out: e.out}
	switch {
	case !h.forwarded() && now >= h.OfferAt:
		res.Offer = true
		h.OfferAt, h.AskAt = now+int64(UnsentRetry/time.Second), now+peerFreshS
	case p.asks(e.out, h, now):
		res.Offer, res.Ask = true, true
		h.AskAt = now + peerFreshS
	case p.reoffers(e.out, h, now):
		res.Offer = true
		h.AskAt = now + peerFreshS
	}
	res.Down = res.Offer && p.restsOnPeer(e.out)
	res.Holder = *h
	src := e.src
	sh.mu.Unlock()
	t.Count("put_ok")
	t.signal(name2(p.Name), src)
	return res
}

func name2(b []byte) string { return string(b) }

const peerFreshS = int64(PeerFresh / time.Second)

// asks says the peer's copy of this holder is due to be confirmed: it accepted one long enough
// ago, an answer for the entry's location would rest on it alone, and no ask is on the way.
func (p *PutReq) asks(out Outcome, h *Holder, now int64) bool {
	return !h.forwarded() && !h.Alone && h.SentAt != 0 && now-h.SentAt >= peerFreshS && now >= h.AskAt &&
		p.restsOnPeer(out)
}

// restsOnPeer says an answer for this outcome may rest on the peer's copy alone.
func (p *PutReq) restsOnPeer(out Outcome) bool {
	return out.Kind == KindRedirect && p.Confirm != nil && p.Confirm(out.Location)
}

// reoffers says a holder the peer does not hold is offered again ahead of the wait of 4.5,
// because the peer is now the only way to the site: a refusal from before the outage, or one of a
// peer that had the location down too, would otherwise keep our page for ten minutes after the
// peer can serve.
func (p *PutReq) reoffers(out Outcome, h *Holder, now int64) bool {
	return !h.forwarded() && h.Alone && now >= h.AskAt && p.restsOnPeer(out)
}

// PeerHolds says the peer confirmed its copy of the holder recently enough for a down answer to
// name the peer alone (6.5 item 4), and that the copy is in the memory the peer has now.
func (t *Table) PeerHolds(h *Holder) bool {
	return h.epoch == t.peerEpoch() && h.SentAt != 0 && !h.Unsure && t.now().Unix()-h.SentAt <= 2*peerFreshS
}

// Reload reads h again, as the entry of (name, src) holds it now: what a forward's answer changed.
func (t *Table) Reload(name []byte, src netip.Addr, h *Holder) {
	sh := t.shard(name)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if e := t.live(sh, string(name), src, t.now().Unix()); e != nil {
		if i := e.find(h.id()); i >= 0 {
			*h = e.holders[i]
		}
	}
}

func (t *Table) refused(reason string) PutResult {
	t.Count("refused_" + reason)
	t.last.Store(&reason)
	return PutResult{Verdict: Refused, Reason: reason}
}

// ---- waits (4.3 step 3)

func (t *Table) signal(name string, src netip.Addr) {
	if t.nwait.Load() == 0 {
		return // nobody waits: a Put takes no process-wide lock
	}
	t.wmu.Lock()
	k := waitKey{name, src}
	chs := t.waits[k]
	delete(t.waits, k)
	t.wmu.Unlock()
	for _, c := range chs {
		close(c)
	}
}

// Wait waits up to d for a Put of exactly (name, src) and reports whether one came.
// A source has at most WaitPerSource waits and the node WaitNode; over either it
// returns false at once.
//
// ready, when not nil, is called once the wait is registered and ends the wait with
// true when it returns true. The caller's lookup missed before the wait began, so a
// Put that landed between that miss and the registration signalled nobody: the
// caller looks again here, after the registration, and no Put can fall in the gap.
func (t *Table) Wait(ctx context.Context, name []byte, src netip.Addr, d time.Duration, ready func() bool) bool {
	t.wmu.Lock()
	if t.waitSrc[src] >= t.lim.WaitPerSource || t.waitNode >= t.lim.WaitNode {
		t.wmu.Unlock()
		t.Count("wait_refused")
		return false
	}
	c := make(chan struct{})
	k := waitKey{string(name), src}
	t.waits[k] = append(t.waits[k], c)
	t.waitSrc[src]++
	t.waitNode++
	t.nwait.Add(1)
	t.wmu.Unlock()
	defer func() {
		t.wmu.Lock()
		t.nwait.Add(-1)
		if t.waitSrc[src]--; t.waitSrc[src] <= 0 {
			delete(t.waitSrc, src)
		}
		t.waitNode--
		// A timed-out waiter leaves its channel behind until the next Put of the key:
		// drop it now so a flood of keys that never get a Put holds nothing.
		chs := t.waits[k]
		for i := range chs {
			if chs[i] == c {
				chs = append(chs[:i], chs[i+1:]...)
				break
			}
		}
		if len(chs) == 0 {
			delete(t.waits, k)
		} else {
			t.waits[k] = chs
		}
		t.wmu.Unlock()
	}()
	if ready != nil && ready() {
		return true
	}
	tm := time.NewTimer(d)
	defer tm.Stop()
	select {
	case <-c:
		return true
	case <-tm.C:
		return false
	case <-ctx.Done():
		return false
	}
}

// ---- lookup (4.3)

// Hit is what a lookup found. Holders are at most the 8 whose deciding query is
// newest, More says there are others.
type Hit struct {
	Name    string
	Out     Outcome
	Holders []Holder
	More    bool
	// Down is set by the caller that shows our page in place of a Redirect whose location is
	// down, having rewritten Out to a block page (Conn.Down).
	Down     bool
	EntrySrc netip.Addr
	Via      Width // exact, or the width that matched
	// Endpoints is the number of distinct Endpoints among the holders, Accounts of
	// accounts: charging reads them (4.3).
	Endpoints int
	Accounts  int
	// Cleartext is set by the caller of AdmitAt for a connection of port 80 (5.7).
	Cleartext bool
}

func hitOf(e *entry, via Width, widenOnly bool) Hit {
	hs := make([]Holder, 0, len(e.holders))
	for i := range e.holders {
		if widenOnly && !e.holders[i].Widenable {
			continue
		}
		hs = append(hs, e.holders[i])
	}
	sort.SliceStable(hs, func(i, j int) bool { return hs[i].LastDecide > hs[j].LastDecide })
	eps, accts := map[[16]byte]struct{}{}, map[[16]byte]struct{}{}
	for i := range hs {
		eps[hs[i].Endpoint] = struct{}{}
		accts[hs[i].Account] = struct{}{}
	}
	h := Hit{Name: e.name, Out: e.out, EntrySrc: e.src, Via: via, Endpoints: len(eps), Accounts: len(accts)}
	if len(hs) > 8 {
		hs, h.More = hs[:8], true
	}
	h.Holders = hs
	return h
}

// Tally is what a probe says the width counters should show (4.3). A caller that
// waits and probes again records only the last one, so a connection counts once.
type Tally struct {
	n   uint8
	idx [3]uint8
}

func (y *Tally) add(i int) { y.idx[y.n] = uint8(i); y.n++ }

// Record adds a tally to the counters of the client's ASN.
func (t *Table) Record(asn uint32, y Tally) {
	for i := uint8(0); i < y.n; i++ {
		t.widthCount(asn, int(y.idx[i]))
	}
}

// Lookup is 4.3 steps 1 and 2, counted at once.
func (t *Table) Lookup(src netip.Addr, asn uint32, name []byte, width Width) (Hit, bool) {
	h, y, ok := t.Probe(src, asn, name, width)
	t.Record(asn, y)
	return h, ok
}

// Probe is Lookup with its counting left to the caller (Record). The wait of step 3
// is the caller's (Wait, which probes once more after registering), so a lookup that
// waits counts once, as what it finally found.
func (t *Table) Probe(src netip.Addr, asn uint32, name []byte, width Width) (Hit, Tally, bool) {
	var y Tally
	sh := t.shard(name)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	now := t.now().Unix()
	if e := t.live(sh, string(name), src, now); e != nil {
		y.add(5)
		return hitOf(e, WidthExact, false), y, true
	}
	ns := sh.names[string(name)]
	if ns == nil {
		y.add(4)
		return Hit{}, y, false
	}
	var p24, car *widenSet
	if p, ok := prefix24(src); ok {
		p24 = ns.by24[p]
	}
	if asn != 0 {
		car = ns.byASN[asn]
	}
	// What each width would have said, counted per client ASN (4.3).
	counted := false
	for _, w := range []struct {
		b    *widenSet
		base int
	}{{p24, 0}, {car, 2}} {
		if w.b == nil {
			continue
		}
		counted = true
		if len(w.b.sum) == 1 {
			y.add(w.base)
		} else {
			y.add(w.base + 1)
		}
	}
	if !counted {
		y.add(4)
	}
	var b *widenSet
	via := WidthExact
	switch width {
	case WidthPrefix24:
		b, via = p24, WidthPrefix24
	case WidthCarrier:
		b, via = car, WidthCarrier
	}
	if b == nil || len(b.sum) != 1 {
		return Hit{}, y, false // the match holds only when one Endpoint and one outcome share it
	}
	// The live entry with the lowest source wins, as in the shared model. b.ents is a map, so the
	// first one met would charge a different entry of the same /24 on each lookup and spread the
	// per-entry cap over them instead of holding it on one (SH14N-r2-1).
	var best *entry
	for e := range b.ents {
		t.expire(sh, e, now)
		if len(e.holders) == 0 || (best != nil && !e.src.Less(best.src)) {
			continue
		}
		if len(hitOf(e, via, true).Holders) > 0 {
			best = e
		}
	}
	if best != nil {
		return hitOf(best, via, true), y, true
	}
	return Hit{}, y, false
}

// widthCount indexes: 0 prefix24_unique, 1 prefix24_shared, 2 carrier_unique,
// 3 carrier_shared, 4 miss, 5 exact.
func (t *Table) widthCount(asn uint32, i int) {
	if v, ok := t.widths.Load(asn); ok {
		v.(*widthRow)[i].Add(1)
		return
	}
	if r := t.overRow.Load(); r != nil {
		r[i].Add(1)
		return
	}
	t.cmu.Lock()
	v, ok := t.widths.Load(asn)
	if !ok {
		// A node sees a few hundred operators; the cap keeps a spoofed flood of
		// sources from growing the map, and the stats message holds 4096 counters.
		if t.nWidth >= 600 {
			asn = 0
			v, ok = t.widths.Load(asn)
			if !ok {
				v = new(widthRow)
				t.widths.Store(asn, v)
			}
			t.overRow.Store(v.(*widthRow))
		} else {
			v = new(widthRow)
			t.widths.Store(asn, v)
			t.nWidth++
		}
	}
	t.cmu.Unlock()
	v.(*widthRow)[i].Add(1)
}

// Live reports the live outcome of (name, src), for the `more` test of 4.6.
func (t *Table) Live(name []byte, src netip.Addr) (Outcome, bool) {
	sh := t.shard(name)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if e := t.live(sh, string(name), src, t.now().Unix()); e != nil {
		return e.out, true
	}
	return Outcome{}, false
}

// Known reports whether a source has a live entry (exact, or by the width in
// force): it picks the pool of a new connection (5.4). It counts nothing. An entry
// whose holders have all expired but not yet been swept still counts, which only
// gives such a source the main pool for the seconds until the sweep.
func (t *Table) Known(src netip.Addr, asn uint32, width Width) bool {
	t.smu.Lock()
	defer t.smu.Unlock()
	if t.srcN[src] > 0 {
		return true
	}
	switch width {
	case WidthPrefix24:
		if p, ok := prefix24(src); ok {
			return t.srcN[p] > 0
		}
	case WidthCarrier:
		return asn != 0 && t.srcN[asn] > 0
	}
	return false
}

// ---- ends (4.6)

// Judge is asked about every holder: it reports whether the holder has ended. The
// name and outcome are those of its entry.
type Judge func(name []byte, src netip.Addr, out Outcome, h *Holder) bool

// Sweep removes every holder that judge says has ended, and the entries that are
// left with none. It returns how many holders it removed. It closes nothing:
// connections are judged by their own record (JudgeConns).
func (t *Table) Sweep(judge Judge) int {
	n := 0
	for i := range t.shards {
		n += t.sweepShard(&t.shards[i], judge)
	}
	return n
}

func (t *Table) sweepShard(sh *shard, judge Judge) int {
	sh.mu.Lock()
	defer sh.mu.Unlock()
	now := t.now().Unix()
	n := 0
	for _, ns := range sh.names {
		for _, e := range ns.bySrc {
			t.expire(sh, e, now)
			if len(e.holders) == 0 {
				continue
			}
			var drop []int
			nb := []byte(e.name)
			for k := range e.holders {
				if judge(nb, e.src, e.out, &e.holders[k]) {
					drop = append(drop, k)
				}
			}
			if len(drop) == 0 {
				continue
			}
			e.unindex()
			for j := len(drop) - 1; j >= 0; j-- {
				t.dropAt(e, drop[j])
				n++
			}
			e.index()
			t.retire(sh, e)
		}
	}
	return n
}

// SweepStep expires the holders of one shard and moves on, so a full pass takes
// nShards calls: a holder that has expired is gone from every lookup at once (live
// checks it), and this only gives its memory back.
func (t *Table) SweepStep() {
	i := t.sweepAt.Add(1) % nShards
	sh := &t.shards[i]
	sh.mu.Lock()
	defer sh.mu.Unlock()
	now := t.now().Unix()
	for _, ns := range sh.names {
		for _, e := range ns.bySrc {
			t.expire(sh, e, now)
		}
	}
}

// Sent records what became of a forward (4.5): "accepted" clears alone, the other
// two set it and say when the holder may be offered again.
func (t *Table) Sent(name []byte, src netip.Addr, ep, client [16]byte, result string) {
	sh := t.shard(name)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e := t.live(sh, string(name), src, t.now().Unix())
	if e == nil {
		return
	}
	now := t.now().Unix()
	for i := range e.holders {
		h := &e.holders[i]
		if h.Endpoint != ep || h.Client != client || h.forwarded() {
			continue
		}
		h.relearn(t.peerEpoch())
		switch result {
		case "accepted":
			h.Alone, h.SentAt, h.Unsure = false, now, false
			h.OfferAt = now + int64(HolderLife/2/time.Second)
		case "refused":
			h.Alone, h.OfferAt = true, now+int64(RefusedRetry/time.Second)
		default: // unsent
			h.Alone, h.OfferAt = true, now+int64(UnsentRetry/time.Second)
		}
	}
}

// Doubt records that an ask (PutResult.Ask) did not confirm the peer's copy. The holder does not
// become alone: the peer may still hold what it accepted, answers for a location that is up keep
// its address, and so does a node whose own proxy cannot show the page. A down answer prefers our
// own address until a later ask or offer is accepted.
func (t *Table) Doubt(name []byte, src netip.Addr, ep, client [16]byte) {
	sh := t.shard(name)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e := t.live(sh, string(name), src, t.now().Unix())
	if e == nil {
		return
	}
	for i := range e.holders {
		if h := &e.holders[i]; h.Endpoint == ep && h.Client == client && !h.forwarded() {
			h.Unsure = true
		}
	}
}

// Stats is the table's counters as named values: refusals by reason, Put results
// and the width counters of 4.3 (a, <asn>, <width>). Names hold no value of a
// query.
func (t *Table) Stats() (named map[string]uint64, last string) {
	named = map[string]uint64{}
	t.counts.Range(func(k, v any) bool {
		named[k.(string)] = v.(*atomic.Uint64).Load()
		return true
	})
	t.widths.Range(func(k, v any) bool {
		c := v.(*widthRow)
		for i, w := range [...]string{"prefix24_unique", "prefix24_shared", "carrier_unique", "carrier_shared", "miss", "exact"} {
			if n := c[i].Load(); n != 0 {
				named["a"+itoa(k.(uint32))+"_"+w] = n
			}
		}
		return true
	})
	if l := t.last.Load(); l != nil {
		last = *l
	}
	return named, last
}

func itoa(n uint32) string {
	if n == 0 {
		return "0"
	}
	var b [10]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// Drop removes one holder (a forwarded Grant whose second look refused it) unless a
// forward that arrived after the refused one wrote it since: the peer was told of that
// one on its own. It closes nothing.
func (t *Table) Drop(name []byte, src netip.Addr, ep, client, origin [16]byte, arrived uint64) {
	sh := t.shard(name)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	e := t.live(sh, string(name), src, t.now().Unix())
	if e == nil {
		return
	}
	i := e.find(holderID{ep, client, origin})
	if i < 0 || e.holders[i].Arrived > arrived {
		return
	}
	e.unindex()
	t.dropAt(e, i)
	e.index()
	t.retire(sh, e)
}

// sameAccount reports whether every holder of the entry is of the account.
func (e *entry) sameAccount(acct [16]byte) bool {
	for i := range e.holders {
		if e.holders[i].Account != acct {
			return false
		}
	}
	return true
}
