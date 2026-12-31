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
	// queuedHolds is what a client's send queue holds from which its connection is one the
	// trim can take, though nothing waits in a receive queue: more than a live connection
	// that moves next to nothing ever has on its way.
	queuedHolds = 32 << 10
)

// What a pass of the trim closed, which says what the figures of the next one mean.
type trimmed uint8

const (
	trimmedNone    trimmed = iota
	trimmedStalled         // only those that stood still
	trimmedMoving          // some that moved, or that nothing is known of yet
)

// trimState is what the passes of the trim remember of each other. Only the sweeper
// touches it. What the unit's sockets hold is what its connections hold, but the slots'
// figure also counts sockets that no connection of this process explains, an exit's
// socket that keeps its data whatever is closed here. A pass every second would then
// reset the downloads of every tenant for nothing.
type trimState struct {
	last          trimmed
	unit, slots   uint64 // the figures at the last pass over a value
	skip, backoff int    // passes in which no moving connection is closed for the slots
	mark          uint64 // the slots' figure when the back-off of now began
	full          bool   // the last closing of moving ones freed something, or more is coming in
	under         int    // passes in a row, since the last one over a value, with both under
}

// movers is how many connections that move the pass that starts now may close at most, and
// whether it takes them besides those that stand still. slotsMax is the slots' value. Of
// that many the pass closes only as many as hold what is over (trim).
//
// Those that stand still go alone at first, and a pass that closed only them and saw the
// figures that are over fall is followed by one that closes no moving one. Where they did
// not fall, what stands still is not what holds the memory: one new connection that reads
// nothing in every pass would otherwise keep every slow reader out of reach until the
// unit is at its MemoryMax. So that pass takes the moving ones besides.
//
// Over the unit's value it is up to a whole pass. Over the slots' value alone it depends on
// what the figure did after a closing. The first one of moving connections is a tenth
// of a pass. A figure that then fell, or rose because more is coming in, gets whole
// passes. One that stayed where it was, or dipped under the value and came back, is held
// by what no connection here has: the moving ones are left alone for 2 s, then 4, up to a
// minute, but not while it rises clearly over where the pause began, and never over twice
// the value.
func (s *trimState) movers(unit, slots uint64, overUnit, overSlots bool, slotsMax uint64) (n int, besides bool) {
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
	if s.last == trimmedStalled && fell {
		return 0, false
	}
	besides = s.last != trimmedNone && !fell && !dipped
	if overUnit {
		s.skip, s.backoff, s.full = 0, 0, false
		return trimMax, besides
	}
	if slots > 2*slotsMax {
		// So far over, a slot is near its MemoryMax, whose end takes every connection through
		// it: no pause then.
		s.skip, s.backoff, s.full = 0, 0, true
		return trimMax, besides
	}
	if s.last == trimmedMoving {
		rose := !dipped && slots > s.slots+s.slots/256
		fellSlots = !dipped && fellSlots
		if s.full = fellSlots || rose; s.full {
			s.backoff = 0
		} else {
			s.backoff = min(max(2*s.backoff, 2), trimBackoffMax)
			s.skip, s.mark = s.backoff, slots
		}
	}
	// An overload that grows in the pause is met when it is seen, not up to a minute later.
	if s.backoff > 0 && slots > s.mark+s.mark/trimClear {
		s.skip, s.backoff, s.full = 0, 0, true
	}
	if s.skip > 0 {
		s.skip--
		return 0, besides
	}
	if s.full {
		return trimMax, besides
	}
	return trimMax / 10, besides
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
// of those with bytes waiting on either socket, the ones whose client socket moved
// the fewest bytes in the last 10 s, up to 500 a pass. A peer that stops reading
// fills the buffers, so stalled readers go first and no reader gets a unit killed.
// Those that move are closed when none stands still or closing those alone did not bring
// the figure down, only as many as hold what is over (trim), and for the slots' value not
// while closing them changes nothing (trimState).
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
	movers, besides := p.shed.movers(unit, slots, overUnit, overSlots, sw.memSlots)
	// What has to go to bring each figure that is over clearly under its value again.
	var excess uint64
	if overUnit {
		excess = unit - (sw.memUnit - sw.memUnit/trimClear)
	}
	if overSlots {
		excess = max(excess, slots-(sw.memSlots-sw.memSlots/trimClear))
	}
	p.shed.last, p.shed.unit, p.shed.slots = p.trim(trimMax, movers, besides, excess), unit, slots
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

// trim closes connections with bytes waiting, those whose client socket moves the fewest
// bytes in 10 s first (5.4). Those under trimFloor stand still, and up to n of them go. Of
// the others up to movers, and no more than n, are closed when none stands still, and as
// well as those when besides is set and this pass takes every one that stands still. It
// says which kind it closed.
//
// Those that move are closed only until what they hold covers excess: a few slow readers of
// one tenant that hold the memory would otherwise take a whole pass of healthy downloads of
// every tenant with them. What a connection holds is the bytes waiting on either socket and
// on their way to its client, which are all in this unit. What closing it frees in a slot is
// not seen from here, so the sum is no more than what goes, and never too few are closed.
// Those that stand still do not count toward it: where they are taken beside the moving
// ones, closing them alone has just not brought the figure down.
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
func (p *Proxy) trim(n, movers int, besides bool, excess uint64) trimmed {
	type cand struct {
		c      *conn
		judged bool
		moved  float64 // bytes in 10 s; of one that is not judged, bytes since its accept
		holds  uint64  // bytes waiting on either socket and on their way to the client
	}
	var cs []cand
	judged := 0
	for _, cn := range p.snapshot() {
		far := cn.far()
		if far == nil {
			continue
		}
		a, ok1 := p.o.Sys.Waiting(cn.c)
		b, ok2 := p.o.Sys.Waiting(far)
		q, ok3 := p.o.Sys.Queued(cn.c)
		waits := ok1 && a > 0 || ok2 && b > 0
		if !waits {
			// What is on its way to the client is held all the same, with nothing in either
			// receive queue: a site that sends 2 MiB and then says nothing, to a client that
			// takes a segment now and then, and a connection that only waits for its client to
			// take the last of it.
			cn.sampMu.Lock()
			held := cn.heldQueue
			cn.sampMu.Unlock()
			waits = ok3 && (held && q >= queuedHolds || q > 0 && cn.isClosing())
		}
		if !waits {
			continue
		}
		k := cand{c: cn, judged: true}
		if ok1 {
			k.holds += uint64(max(a, 0))
		}
		if ok2 {
			k.holds += uint64(max(b, 0))
		}
		if ok3 {
			k.holds += uint64(max(q, 0))
		}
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
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].judged != cs[j].judged {
			return cs[i].judged
		}
		return cs[i].moved < cs[j].moved
	})
	if judged > 0 {
		cs = cs[:judged]
	}
	still := 0
	for still < len(cs) && cs[still].judged && cs[still].moved < trimFloor {
		still++
	}
	victims, kind := cs[:min(still, n)], trimmedStalled
	// While more stand still than one pass takes, the rest of them go before any that moves.
	if still == 0 || besides && still <= n {
		moving := cs[still : still+min(len(cs)-still, n, movers)]
		var held uint64
		for i := range moving {
			if held >= excess {
				moving = moving[:i]
				break
			}
			held += moving[i].holds
		}
		if len(moving) > 0 {
			victims, kind = append(victims[:len(victims):len(victims)], moving...), trimmedMoving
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
