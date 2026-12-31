package proxy

import (
	"cmp"
	"context"
	"net"
	"slices"
	"time"
)

// The sweeper: the three things that look at connections from outside (5.4). Every
// second the socket memory of the unit and of both slots; every 10 s the bytes each
// connection has moved, which ends an idle splice (10 min) and one that reached the
// age cap (24 h), and says which connections to close when memory is over.

const (
	sampleEvery = 10 * time.Second
	trimMax     = 500
	// trimFloor is 1 KiB a second over the 10 s of a window. The order of the trim adds it to
	// what a connection moved, so one that moves nothing ranks by what it holds and is not
	// without end ahead of one that moves a byte. It is also what a client has to take of what
	// is queued for it once its copies are over (flush, conn.go).
	trimFloor = 10 << 10
	// trimBackoffMax is the longest the connections are left alone after closing some of
	// them left the slots' memory where it was, in passes of a second.
	trimBackoffMax = 60
	// trimClear is what counts as clearly above or below a figure, a 16th of it: more than
	// live traffic moves a busy node's socket memory from one second to the next.
	trimClear = 16
	// calmPasses is how many passes in a row under both values forget the passes before,
	// where the figures are not clearly under.
	calmPasses = 5
	// trimHolds is the socket memory from which a connection is one the trim can take. Under
	// it there is little to free, and the 30,000 and 2,048 connections that dns admits at most
	// (12) hold less than the unit's 1 GiB together if each of them stays under it.
	trimHolds = 32 << 10
)

// trimState is what the passes of the trim remember of each other, for the slots' value alone.
// Only the sweeper touches it. The slots' figure counts sockets that no connection of this
// process explains, an exit's socket that keeps its data whatever is closed here, and a pass
// every second would then reset the downloads of every tenant for nothing.
type trimState struct {
	closed        bool   // the last pass over a value closed something
	slots         uint64 // the slots' figure at the last pass over a value
	skip, backoff int    // passes in which nothing is closed for the slots
	mark          uint64 // the slots' figure when the back-off of now began
	full          bool   // the last closing freed something, or more is coming in
	under         int    // passes in a row, since the last one over a value, with both under
}

// movers is how many connections the pass that starts now may close. Over the unit's value
// it is a whole pass: that figure is what the connections here hold (trim goes further).
//
// Over the slots' value alone it depends on what the figure did after a closing. The first
// one is a tenth of a pass. A figure that then fell, or rose because more is coming in, gets
// whole passes. One that stayed where it was, or dipped under the value and came back, is
// held by what no connection here has: they are left alone for 2 s, then 4, up to a minute,
// but not while it rises clearly over where the pause began, and never over twice the value.
func (s *trimState) movers(slots uint64, overUnit bool, slotsMax uint64) int {
	dipped := s.under > 0
	s.under = 0
	if overUnit {
		s.skip, s.backoff, s.full = 0, 0, false
		return trimMax
	}
	if slots > 2*slotsMax {
		// So far over, a slot is near its MemoryMax, whose end takes every connection
		// through it: no pause then.
		s.skip, s.backoff, s.full = 0, 0, true
		return trimMax
	}
	if s.closed {
		// A 256th, so that the noise of a figure that stays is not taken for a fall.
		fell := slots < s.slots-s.slots/256
		rose := !dipped && slots > s.slots+s.slots/256
		if s.full = !dipped && fell || rose; s.full {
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
		return 0
	}
	if s.full {
		return trimMax
	}
	return trimMax / 10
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

// snapshot is the connections that are open, with a verdict or without.
func (p *Proxy) snapshot() []*conn {
	p.mu.Lock()
	all := make([]*conn, 0, len(p.conns))
	for _, c := range p.conns {
		all = append(all, c)
	}
	p.mu.Unlock()
	return slices.DeleteFunc(all, (*conn).isDead)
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

// hasLeg says that cn has a SOCKS leg, behind which a slot holds sockets for it.
func (cn *conn) hasLeg() bool {
	cn.mu.Lock()
	defer cn.mu.Unlock()
	return cn.target != nil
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

// memCheck closes connections while socket memory is over its value of 12, those that hold
// the most for what they move first (trim).
// The values are where this starts and no ceiling: a unit goes past its value by what
// fills before the passes have caught up with it.
func (p *Proxy) memCheck() {
	sw := p.sweepConfig()
	if sw == nil || p.o.Sys == nil {
		return
	}
	// Under the limit too: the first pass over it must already know what the
	// connections that are new move.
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
	limit := p.shed.movers(slots, overUnit, sw.memSlots)
	// What has to go to bring each figure that is over clearly under its value again.
	var unitExcess, slotsExcess uint64
	if overUnit {
		unitExcess = unit - (sw.memUnit - sw.memUnit/trimClear)
	}
	if overSlots {
		slotsExcess = slots - (sw.memSlots - sw.memSlots/trimClear)
	}
	p.shed.closed, p.shed.slots = p.trim(limit, unitExcess, slotsExcess), slots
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

// trim closes connections for the memory they hold (5.4). One is a candidate when the kernel
// counts trimHolds or more for its sockets (Sys.Held): what is received and not read, and
// what is queued to be sent, toward the client or toward the target. The kernel's figure and
// no byte count: segments behind a hole hold up to 2 MiB that no queue shows (SIOCINQ is 0),
// and small segments are charged many times their bytes. A connection with no verdict yet
// can hold that too, so it is a candidate like any other. Over the slots' value alone
// (unitExcess 0) only one with a SOCKS leg is: closing one without frees nothing in a slot,
// and new ones that hold memory here and move nothing, which rank first, would use up every
// pass while the slow readers keep their exit sockets.
//
// All candidates are in one order: the memory held for each byte the client moved in 10 s
// (trimFloor added), the most first. Of two that move the same, the one that holds more goes
// first, and of two that hold the same, the slower. So a light one is before a heavy one only
// where the heavy one moves more for each byte it holds, and opening light ones by the
// thousand does not by itself keep the readers that hold the memory out of reach. A download
// ranks low because it moves much for what it holds.
//
// They are closed in that order until what they hold covers excess, the larger of unitExcess
// and slotsExcess: what the unit and the slots are over by, 0 for a figure that is not over.
// What closing one frees in a slot is not seen from here, so the sum is no more than what
// goes, and never too few are closed. No more than limit (movers) are closed, except over the
// unit's value where the candidates together hold what it is over by: then as many as cover
// that, however many, since what comes next is the unit's MemoryMax and the end of every
// connection with it. Where they hold less, the rest is not in them, and going past the limit
// would reset every download on the node.
//
// Each is reset: a FIN would leave the data queued for its client in the kernel, which
// is the memory that was to be freed, and a part of a body with no length would read as
// whole after it.
//
// A connection with no whole sample window yet has no delta to compare, and none is not
// zero: a download that has just begun would be reset with the stalled readers. It is
// judged by what look saw of it. One that look has seen only once has nothing to be judged
// by and is left for the next pass, unless none of the others can be judged either. That
// keeps an attacker who opens connections all the time within reach: each of theirs is
// judged a second or two after it opened, and when all there is to free is theirs it goes
// at once. What those left to the next pass hold comes off unitExcess: the others do not have
// to cover it, or one burst of new connections that fill at once would reset every download
// for memory that the next pass finds in the burst. The price is that second: under a steady
// flow of such connections the unit stands over its value by about what one second brings
// just after a pass, and two seconds' worth just before the next, when those left over are
// joined by the next second's.
//
// It says whether it closed any.
func (p *Proxy) trim(limit int, unitExcess, slotsExcess uint64) bool {
	type cand struct {
		c      *conn
		judged bool
		holds  uint64  // the memory of its sockets
		rank   float64 // that memory for each byte moved
	}
	var cs []cand
	judged := 0
	for _, cn := range p.snapshot() {
		if unitExcess == 0 && !cn.hasLeg() {
			continue
		}
		var holds uint64
		if m, ok := p.o.Sys.Held(cn.c); ok {
			holds = uint64(max(m, 0))
		}
		// The block process is on a unix socket, whose buffers are not in the unit's figure.
		if far := cn.far(); far != nil {
			if m, ok := p.o.Sys.Held(far); ok {
				holds += uint64(max(m, 0))
			}
		}
		if holds < trimHolds {
			continue
		}
		k := cand{c: cn, judged: true, holds: holds}
		var moved float64 // bytes in 10 s; of one that is not judged, bytes since its accept
		now, read := p.o.Sys.Moved(cn.c)
		cn.sampMu.Lock()
		switch {
		case cn.windowed:
			moved = float64(cn.delta)
			// One that said nothing through the window and has begun to take something since is
			// not standing still.
			if read && now > cn.prevClient {
				moved = max(moved, float64(now-cn.prevClient))
			}
		case cn.hasRecent:
			moved = cn.recent
		default:
			k.judged, moved = false, float64(cn.look)
		}
		cn.sampMu.Unlock()
		k.rank = float64(holds) / (moved + trimFloor)
		if k.judged {
			judged++
		}
		cs = append(cs, k)
	}
	if judged > 0 {
		var later uint64
		cs = slices.DeleteFunc(cs, func(k cand) bool {
			if !k.judged {
				later += k.holds
			}
			return !k.judged
		})
		unitExcess -= min(unitExcess, later)
	}
	slices.SortFunc(cs, func(a, b cand) int { return cmp.Compare(b.rank, a.rank) })
	var all, held uint64
	for _, k := range cs {
		all += k.holds
	}
	excess := max(unitExcess, slotsExcess)
	n := 0
	for ; n < len(cs); n++ {
		if n < limit && held >= excess || n >= limit && (held >= unitExcess || all < unitExcess) {
			break
		}
		held += cs[n].holds
	}
	for _, k := range cs[:n] {
		p.count(rMem)
		resetOnClose(k.c.c)
		k.c.kill()
	}
	return n > 0
}
