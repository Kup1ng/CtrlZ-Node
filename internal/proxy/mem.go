package proxy

import (
	"context"
	"net"
	"sort"
	"time"
)

// The sweeper: the three things that look at connections from outside (5.4). Every
// second the socket memory of the unit and of both slots; every 10 s the bytes each
// connection has moved, which ends an idle splice (10 min) and one that reached the
// age cap (24 h), and says which connections to close when memory is over.

const (
	sampleEvery = 10 * time.Second
	trimMax     = 500
	// trimFloor is what a client has to have moved in 10 s not to count as standing still,
	// 1 KiB a second: what stands still goes first, and alone.
	trimFloor = 10 << 10
	// trimBackoffMax is the longest the moving connections are left alone after closing
	// some of them left the slots' memory where it was, in passes of a second.
	trimBackoffMax = 60
	// trimClear is what counts as clearly above or below a figure, a 16th of it: more than
	// live traffic moves a busy node's socket memory from one second to the next.
	trimClear = 16
	// calmPasses is how many passes in a row under both values forget the passes before,
	// where the figures are not clearly under.
	calmPasses = 5
	// queuedHolds is what a send queue, toward the client or toward the target, holds from
	// which its connection is one the trim can take, though nothing waits in a receive
	// queue: more than a live connection that moves next to nothing ever has on its way.
	queuedHolds = 32 << 10
	// stuckPasses is how many passes that follow a closing may find what is over not fallen, and
	// not below what the run has seen, before the moving ones are taken also while standing ones
	// are left over: the first of them takes the standing ones only, the second does not wait for
	// them any more.
	stuckPasses = 2
)

// What a pass of the trim closed, which says what the figures of the next one mean.
type trimmed uint8

const (
	trimmedNone    trimmed = iota
	trimmedStalled         // only those that stood still
	trimmedMoving          // some that moved, or that nothing is known of yet
)

// trimState is what the passes of the trim remember of each other. Only the sweeper
// touches it. The slots' figure counts sockets that no connection of this process
// explains, an exit's socket that keeps its data whatever is closed here, and the unit's
// own holds what sits in connections too small to be candidates. A pass every second
// would then reset the downloads of every tenant for nothing.
type trimState struct {
	last          trimmed
	unit, slots   uint64 // the figures at the last pass over a value
	skip, backoff int    // passes in which no moving connection is closed for the slots
	mark          uint64 // the slots' figure when the back-off of now began
	full          bool   // the last closing of moving ones freed something, or more is coming in
	// short says that the last pass over the unit's value found its candidates holding less
	// than the unit is over by: what is over sits somewhere that closing them does not reach.
	short bool
	under int // passes in a row, since the last one over a value, with both under
	// stuck counts the passes that found what is over not fallen since a closing, from the last
	// pass that brought it below lowUnit and lowSlots, the lowest each figure has had since the
	// closings began while it was over its value: 0 while it is not.
	stuck             int
	lowUnit, lowSlots uint64
}

// lowest is the low of a figure after a pass that read it at now. One that is not over its
// value keeps none: taken from under the value, it could never be beaten by a figure that
// went over later, and the count of stuck passes would never start again.
func lowest(low, now uint64, over bool) uint64 {
	switch {
	case !over:
		return 0
	case low == 0:
		return now
	}
	return min(low, now)
}

// movers is how many connections that move the pass that starts now may close at most, whether
// it takes them besides those that stand still, and whether it does so also while standing
// ones are left over. unitMax and slotsMax are the two values. Of that many the pass closes
// only as many as hold what is over (trim).
//
// Those that stand still go alone at first, and a pass that closed only them and saw the
// figures that are over fall is followed by one that closes no moving one. Where they did
// not fall, what stands still is not what holds the memory: one new connection that reads
// nothing in every pass would otherwise keep every slow reader out of reach until the
// unit is at its MemoryMax. So that pass takes the moving ones besides, if it takes every
// standing one.
//
// With more standing ones than a pass takes, the rest go first, but not for good: one who opens
// them faster than a pass closes them would otherwise shield the slow readers that hold the
// memory all the same. So after stuckPasses such passes, or at once where the unit is over 1.25
// times its value or the slots are over twice theirs (what comes next is the kernel's kill), the
// moving ones are no longer left until no standing one is over. Those passes are counted against
// the lowest figure since the closings began and not against the pass before: one who makes the
// figure go up and down, with standing connections opened in uneven waves, would otherwise have
// every other pass called a fall and start the count again.
//
// Over the unit's value it is up to a whole pass, while the candidates hold what is over.
// Over the slots' value alone, or over the unit's with candidates that do not (short), it
// depends on what the figure did after a closing. The first one of moving connections is a
// tenth of a pass. A figure that then fell, or rose because more is coming in, gets whole
// passes. One that stayed where it was, or dipped under the value and came back, is held
// by what no candidate has: the moving ones are left alone for 2 s, then 4, up to a
// minute, but not while it rises clearly over where the pause began, and never over twice
// the slots' value or 1.5 times the unit's.
func (s *trimState) movers(unit, slots uint64, overUnit, overSlots bool, unitMax, slotsMax uint64) (n int, besides, anyway bool) {
	dipped := s.under > 0
	s.under = 0
	if dipped && s.last == trimmedStalled {
		// It got under: what was closed freed what was over.
		s.last = trimmedNone
	}
	// A 256th, so that the noise of a figure that stays is not taken for a fall.
	fellUnit := unit < s.unit-s.unit/256
	fellSlots := slots < s.slots-s.slots/256
	fell := (!overUnit || fellUnit) && (!overSlots || fellSlots)
	// Of the figures that are over now and were over before: whether there is one, and whether
	// each is below the lowest it has had. One that has just gone over says neither.
	judged, below := false, true
	if overUnit && s.lowUnit > 0 {
		judged, below = true, unit < s.lowUnit-s.lowUnit/256
	}
	if overSlots && s.lowSlots > 0 {
		judged, below = true, below && slots < s.lowSlots-s.lowSlots/256
	}
	// A dip under the values or a pass that closed nothing ends a run of closings.
	gained := s.last == trimmedNone || dipped ||
		judged && below
	if gained {
		s.stuck, s.lowUnit, s.lowSlots = 0, 0, 0
	}
	s.lowUnit, s.lowSlots = lowest(s.lowUnit, unit, overUnit), lowest(s.lowSlots, slots, overSlots)
	if s.last == trimmedStalled && fell {
		return 0, false, false
	}
	besides = s.last != trimmedNone && !fell && !dipped
	if besides {
		s.stuck++
	}
	farOver := overUnit && unit > unitMax+unitMax/4 || slots > 2*slotsMax
	anyway = besides && (s.stuck >= stuckPasses || farOver)
	if overUnit && !s.short {
		s.skip, s.backoff, s.full = 0, 0, false
		return trimMax, besides, anyway
	}
	if slots > 2*slotsMax || overUnit && unit > unitMax+unitMax/2 {
		// So far over, a slot or this unit is near its MemoryMax, whose end takes every
		// connection through it: no pause then.
		s.skip, s.backoff, s.full = 0, 0, true
		return trimMax, besides, anyway
	}
	// The figure that closing moving ones has to change.
	figure, before, fellFigure := slots, s.slots, fellSlots
	if overUnit {
		figure, before, fellFigure = unit, s.unit, fellUnit
	}
	if s.last == trimmedMoving {
		rose := !dipped && figure > before+before/256
		if s.full = !dipped && fellFigure || rose; s.full {
			s.backoff = 0
		} else {
			s.backoff = min(max(2*s.backoff, 2), trimBackoffMax)
			s.skip, s.mark = s.backoff, figure
		}
	}
	// An overload that grows in the pause is met when it is seen, not up to a minute later.
	if s.backoff > 0 && figure > s.mark+s.mark/trimClear {
		s.skip, s.backoff, s.full = 0, 0, true
	}
	if s.skip > 0 {
		s.skip--
		return 0, besides, anyway
	}
	if s.full {
		return trimMax, besides, anyway
	}
	return trimMax / 10, besides, anyway
}

// calm is a pass with both figures under their values. A figure that hangs about its value
// crosses it with every bit of live traffic, and were each crossing a first pass, the wait
// of the back-off would never build up: so the passes before are remembered until the
// figures are clearly under, or have stayed under for calmPasses.
func (s *trimState) calm(clearly bool) {
	s.under++
	if clearly || s.under >= calmPasses {
		*s = trimState{}
		return
	}
	if s.skip > 0 {
		s.skip--
	}
}

func (p *Proxy) sweepLoop(ctx context.Context) {
	tick := time.NewTicker(p.o.Sweep)
	defer tick.Stop()
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-tick.C:
			p.memCheck()
			if now.Sub(last) >= sampleEvery {
				last = now
				p.samplePass(now)
			}
		}
	}
}

// snapshot is the connections that have a verdict, which are the ones that splice.
func (p *Proxy) snapshot() []*conn {
	p.mu.Lock()
	all := make([]*conn, 0, len(p.conns))
	for _, c := range p.conns {
		all = append(all, c)
	}
	p.mu.Unlock()
	out := all[:0]
	for _, c := range all {
		if c.held() {
			out = append(out, c)
		}
	}
	return out
}

// far is the socket on the other side of the client: the SOCKS leg or the block
// process's.
func (cn *conn) far() net.Conn {
	cn.mu.Lock()
	defer cn.mu.Unlock()
	if cn.target != nil {
		return cn.target
	}
	return cn.serve
}

// samplePass reads the byte counters once for every connection.
func (p *Proxy) samplePass(now time.Time) {
	sw := p.sweepConfig()
	if sw == nil || p.o.Sys == nil {
		return
	}
	idle, maxAge := sw.idle, sw.maxAge
	for _, cn := range p.snapshot() {
		if now.Sub(cn.opened) >= maxAge {
			p.count(rAge)
			cn.kill()
			continue
		}
		far := cn.far()
		if far == nil {
			continue
		}
		cl, ok1 := p.o.Sys.Moved(cn.c)
		fr, ok2 := p.o.Sys.Moved(far)
		queued, ok3 := p.o.Sys.Queued(cn.c)
		onLeg, ok4 := p.o.Sys.Queued(far)
		if !ok1 {
			continue
		}
		if !ok2 {
			// The block process is on a unix socket and has no TCP_INFO: the client
			// socket alone says whether the connection moves, or a silent kind 2
			// connection would live to the age cap.
			fr = 0
		}
		cn.sampMu.Lock()
		cn.delta = cl - cn.prevClient
		cn.prevClient = cl
		cn.windowed, cn.sampled = cn.sampled, true
		cn.heldQueue = ok3 && queued >= queuedHolds
		cn.heldLeg = ok4 && onLeg >= queuedHolds
		if total := cl + fr; total != cn.lastTotal {
			cn.lastTotal, cn.lastMove = total, now
		}
		stale := now.Sub(cn.lastMove) >= idle
		cn.sampMu.Unlock()
		if stale {
			p.count(rIdle)
			cn.kill()
		}
	}
}

// memCheck closes stalled connections while socket memory is over its value of 12:
// of those that hold bytes on either socket, the ones whose client socket moved
// the fewest bytes in the last 10 s, up to 500 a pass. A peer that stops reading
// fills the buffers, so stalled readers go first and no reader gets a unit killed.
// Those that move are closed when none stands still or closing those alone did not bring
// the figure down, then also with standing ones left over once that has lasted or the figure
// is far over (movers), only for what the standing ones do not hold (trim), and for the slots'
// value not while closing them changes nothing (trimState).
// The values are where this starts and no ceiling: a unit goes past its value by what
// fills before the passes have caught up with it.
func (p *Proxy) memCheck() {
	sw := p.sweepConfig()
	if sw == nil || p.o.Sys == nil {
		return
	}
	// Under the limit too: the first pass over it must already know which of the
	// connections that are new stand still.
	p.look(time.Now())
	var unit, slots uint64
	if p.o.MemUnit != "" {
		if v, err := p.o.Sys.SockMem(p.o.MemUnit); err == nil {
			unit = v
		}
	}
	for _, f := range p.o.MemSlots {
		if v, err := p.o.Sys.SockMem(f); err == nil {
			slots += v
		}
	}
	overUnit, overSlots := unit > sw.memUnit, slots > sw.memSlots
	if !overUnit && !overSlots {
		p.shed.calm(unit <= sw.memUnit-sw.memUnit/trimClear && slots <= sw.memSlots-sw.memSlots/trimClear)
		return
	}
	movers, besides, anyway := p.shed.movers(unit, slots, overUnit, overSlots, sw.memUnit, sw.memSlots)
	// What has to go to bring each figure that is over clearly under its value again.
	var unitExcess, slotsExcess uint64
	if overUnit {
		unitExcess = unit - (sw.memUnit - sw.memUnit/trimClear)
	}
	if overSlots {
		slotsExcess = slots - (sw.memSlots - sw.memSlots/trimClear)
	}
	p.shed.last, p.shed.unit, p.shed.slots = p.trim(trimMax, movers, besides, anyway, unitExcess, slotsExcess), unit, slots
}

// look reads, for each connection with no windowed delta yet, what its client socket has
// moved since the pass of the sweeper before this one, a second ago, and keeps it brought
// to 10 s.
func (p *Proxy) look(now time.Time) {
	for _, cn := range p.snapshot() {
		cn.sampMu.Lock()
		if !cn.windowed {
			if total, ok := p.o.Sys.Moved(cn.c); ok {
				if !cn.lookAt.IsZero() {
					// The floor is for two passes within one tick of a coarse clock.
					since := max(now.Sub(cn.lookAt), time.Millisecond)
					cn.recent, cn.hasRecent = float64(total-cn.look)*float64(sampleEvery)/float64(since), true
				}
				cn.look, cn.lookAt = total, now
			}
		}
		cn.sampMu.Unlock()
	}
}

// trim closes connections that hold bytes (5.4). Those under trimFloor in 10 s stand
// still: they go first, up to n of them, those that hold the most first. Ordered by what they
// move, any number of standing ones that hold next to nothing would be closed before the ones
// that hold the memory, and the figure would not fall. Of the others, fewest bytes moved
// first, up to movers and no more than n are closed when none stands still, and as well as
// those when besides is set and this pass takes every one that stands still, or when anyway
// is set, which does not wait for those left over. It says which kind it closed.
// unitExcess and slotsExcess are what the unit and the slots are over by, 0 for a figure
// that is not over, and excess below is the larger of the two.
//
// A connection is a candidate when bytes wait in a receive queue of it, or stand in a send
// queue: toward the client, or on the leg toward the target. The last is an upload whose
// target has stopped reading, which holds 128 KiB and more here with nothing anywhere else.
//
// Those that move are closed only until what they hold covers excess: a few slow readers of
// one tenant that hold the memory would otherwise take a whole pass of healthy downloads of
// every tenant with them. What a connection holds is the kernel's memory of its two sockets,
// received and queued (Sys.Held), and where that cannot be read the bytes of their queues,
// which are all in this unit. What closing it frees in a slot is not seen from here, so the
// sum is no more than what goes, and never too few are closed.
//
// With more standing ones than a pass takes, they are in the figure like every other
// connection: anyway takes them beyond the n until they hold excess, and what the standing
// ones of the pass hold comes off what the moving ones have to cover. Without that the moving
// ones of every tenant would go for memory that sits in the standing ones left over. It comes
// off the unit's excess only, since what they hold here says nothing of a slot's (slotsExcess
// is the part of excess that the slots are over by). Where a pass takes every standing one
// within its n after a closing that did not bring the figure down, closing them has just not
// helped, and nothing comes off.
//
// Those that move shield each other the same way: ones that hold next to nothing, move a little
// less than the ones that hold the memory and come faster than a pass closes them take every
// pass for themselves. So where the unit is over, the pass before took moving ones and did not
// bring the figure down, and the run has not come down for stuckPasses, the pass goes on past
// its n, still only until what it takes holds what the unit is over by, also where the slots
// are further over: what a connection holds here says nothing of a slot. These are the ones
// the next passes would reach if nothing new came. It does not go past its n where all the
// moving ones together do not hold that: what is over is then not in them, and the pass would
// reset every download on the node.
//
// Each is reset: a FIN would leave the data queued for its client in the kernel, which
// is the memory that was to be freed, and a part of a body with no length would read as
// whole after it.
//
// A connection with no whole sample window yet has no delta to compare, and none is not
// zero: a download that has just begun would be reset with the stalled readers. It is
// judged by what look saw of it. One that look has seen only once has nothing to be judged
// by and is left for the next pass, unless none of the others can be judged either. That
// keeps an attacker who opens connections all the time within reach: each of theirs that
// stands still ranks with the stalled readers a second or two after it opened, and when
// all there is to free is theirs it goes at once.
func (p *Proxy) trim(n, movers int, besides, anyway bool, unitExcess, slotsExcess uint64) trimmed {
	type cand struct {
		c      *conn
		judged bool
		moved  float64 // bytes in 10 s; of one that is not judged, bytes since its accept
		holds  uint64  // the memory of its two sockets
	}
	stands := func(k cand) bool { return k.judged && k.moved < trimFloor }
	excess := max(unitExcess, slotsExcess)
	var cs []cand
	var total uint64 // what all candidates hold
	judged, measured := 0, true
	for _, cn := range p.snapshot() {
		far := cn.far()
		if far == nil {
			continue
		}
		a, ok1 := p.o.Sys.Waiting(cn.c)
		b, ok2 := p.o.Sys.Waiting(far)
		q, ok3 := p.o.Sys.Queued(cn.c)
		u, ok4 := p.o.Sys.Queued(far)
		waits := ok1 && a > 0 || ok2 && b > 0
		if !waits {
			// What is on its way is held all the same, with nothing in either receive queue: a
			// site that sends 2 MiB and then says nothing, to a client that takes a segment now
			// and then, a connection that only waits for its client to take the last of it, and
			// an upload to a target that has stopped reading.
			cn.sampMu.Lock()
			held, heldLeg := cn.heldQueue, cn.heldLeg
			cn.sampMu.Unlock()
			waits = ok3 && (held && q >= queuedHolds || q > 0 && cn.isClosing()) ||
				ok4 && heldLeg && u >= queuedHolds
		}
		if !waits {
			continue
		}
		k := cand{c: cn, judged: true}
		// The kernel charges more than the bytes of a queue, many times more for small
		// segments, and the figure that is over is what it charges.
		if m, ok := p.o.Sys.Held(cn.c); ok {
			k.holds = uint64(max(m, 0))
		} else {
			measured = false
			if ok1 {
				k.holds = uint64(max(a, 0))
			}
			if ok3 {
				k.holds += uint64(max(q, 0))
			}
		}
		if m, ok := p.o.Sys.Held(far); ok {
			k.holds += uint64(max(m, 0))
		} else {
			// The block process is on a unix socket, whose buffers are not in this figure.
			if ok2 {
				k.holds += uint64(max(b, 0))
			}
			if ok4 {
				k.holds += uint64(max(u, 0))
			}
		}
		total += k.holds
		now, read := p.o.Sys.Moved(cn.c)
		cn.sampMu.Lock()
		switch {
		case cn.windowed:
			k.moved = float64(cn.delta)
			// One that said nothing through the window and has begun to take something since is
			// not standing still.
			if read && now > cn.prevClient {
				k.moved = max(k.moved, float64(now-cn.prevClient))
			}
		case cn.hasRecent:
			k.moved = cn.recent
		default:
			k.judged, k.moved = false, float64(cn.look)
		}
		cn.sampMu.Unlock()
		if k.judged {
			judged++
		}
		cs = append(cs, k)
	}
	// Only from the kernel's own figures: the bytes of the queues are too little to say that
	// the memory is elsewhere.
	p.shed.short = measured && len(cs) > 0 && total < unitExcess
	sort.Slice(cs, func(i, j int) bool {
		a, b := cs[i], cs[j]
		if a.judged != b.judged {
			return a.judged
		}
		// Those that stand still are all before those that move, so this does not mix them.
		if stands(a) && stands(b) && a.holds != b.holds {
			return a.holds > b.holds
		}
		return a.moved < b.moved
	})
	if judged > 0 {
		cs = cs[:judged]
	}
	still := 0
	for still < len(cs) && stands(cs[still]) {
		still++
	}
	take := min(still, n)
	var standing uint64
	for _, k := range cs[:take] {
		standing += k.holds
	}
	for anyway && take < still && standing < excess {
		standing += cs[take].holds
		take++
	}
	victims, kind := cs[:take], trimmedStalled
	// While more stand still than one pass takes, the rest of them go before any that moves,
	// until movers says that waiting for them no longer helps.
	if still == 0 || besides && (still <= n || anyway) {
		rest, unitRest := excess, unitExcess
		if still > n {
			rest = max(excess-min(excess, standing), slotsExcess)
			unitRest = unitExcess - min(unitExcess, standing)
		}
		limit := min(n, movers)
		moving := cs[still:]
		var all uint64
		for _, k := range moving {
			all += k.holds
		}
		past := besides && p.shed.last == trimmedMoving && p.shed.stuck >= stuckPasses && movers == n &&
			unitRest > 0 && all >= unitRest
		var held uint64
		count := 0
		for ; count < len(moving); count++ {
			if count < limit && held >= rest || count >= limit && (!past || held >= unitRest) {
				break
			}
			held += moving[count].holds
		}
		if count > 0 {
			victims, kind = append(victims[:len(victims):len(victims)], moving[:count]...), trimmedMoving
		}
	}
	for _, c := range victims {
		p.count(rMem)
		resetOnClose(c.c.c)
		c.c.kill()
	}
	if len(victims) == 0 {
		return trimmedNone
	}
	return kind
}
