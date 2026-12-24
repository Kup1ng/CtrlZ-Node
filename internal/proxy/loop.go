package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"maps"
	"slices"
	"sync"
	"time"
)

// The loop rule (p4b-proxy 5.6, NODE-PROXY-1).
//
// A kind 1 target is a name that the exit resolves, so whoever runs the name
// server of a redirected name can send the exit to PROXY_IP, and one connection
// then comes back as client, node, exit, node, exit and so on. The caps of 12
// count connections and not bytes, so that multiplies a tenant's traffic.
//
// While such a loop grows, no hop in it has had a byte from its target, because a
// byte could only come back through a newer hop, and every hop carries the same
// first bytes. So a new connection is compared with those that have the same first
// bytes and still wait for their first byte. When there are already `limit` of
// them it dials nothing until fewer than `limit` of those are without one. A loop
// never gets that byte. A client that really repeats itself only waits for the
// answer of the ones before it.
//
// A request on port 80 is counted twice: among those of its source and among those
// of the account it is charged to, and either count holds it. By source alone a
// tenant with exits at many addresses would get the limit once for each.
//
// Two cases can make a loop walk on by one hop each time, so what they leave is
// kept for dial_hold, as long as dns counts the dial they leave behind:
//
//   - a first target that led back was silent, the hop moved on and a later one
//     answered. Whoever comes with the same first bytes, held or not, dials the
//     target that answered and no other (port 443 alone moves on after silence);
//   - a hop ended with no byte after it left a silent dial, or after it waited the
//     first-byte time on port 80 and its target had not ended the leg. It is counted
//     as if it still waited, because its dial does: Xray goes on with it (5.5).
//
// What is kept is about the past, and an exit that is silent for a moment is
// ordinary. So it counts only for the account that left it, and it never stands
// against a target that works again: where only ended requests hold one back, one
// per loopTry dials all the same, the first byte of an equal request forgets
// them, and a kept target that no longer serves is forgotten too.

const (
	// A ClientHello carries 32 random bytes, so a second one that waits is a copy.
	loopTLS = 1
	// An HTTP request is not unique: equal requests at once are normal.
	loopHTTP = 4
	// loopRest is how many bytes behind the head of a request are compared.
	loopRest = 256
	// loopKeep is dial_hold of 12, which the link's config does not carry.
	loopKeep = 90 * time.Second
	// loopTry is how often an account's request that only ended ones hold back
	// dials all the same. It is a quarter of loopKeep on purpose: hops further
	// apart than that never keep loopHTTP records, so a walk that slow is not
	// stopped with or without the trial.
	loopTry = loopKeep / 4
)

// The layout of the start of a verdict's tag (2.1), as internal/grant writes it:
// a version, three bytes, the Endpoint and the account the connection is charged
// to. A test builds a real tag, so a change of the layout fails the build.
const (
	tagLayout     = 1
	tagAccountAt  = 4 + 16
	tagAccountEnd = tagAccountAt + 16
)

// chargedAccount is the account of a kind 1 verdict, or nil for a tag of another
// layout. The count by source then stands alone: nothing may be counted across
// accounts that cannot be told apart.
func chargedAccount(tag []byte) []byte {
	if len(tag) < tagAccountEnd || tag[0] != tagLayout {
		return nil
	}
	return tag[tagAccountAt:tagAccountEnd]
}

type loopKey [sha256.Size]byte

// firstBytes is what the rule compares of one connection: hashes and a short copy,
// never the recorded buffer, so an entry does not keep the 16 KiB of the sniffer
// alive.
type firstBytes struct {
	// keys[:n] are the sets the connection is counted in: a hello in one, a request
	// in one by its source and in one by its account.
	keys  [2]loopKey
	n     int
	rest  []byte
	limit int
	// account is the one a request is charged to, nil for a hello: what an ended
	// connection leaves counts for that account alone.
	account []byte
}

// hashOf is the key of one set. who is empty for a hello, which is unique by
// itself.
func hashOf(kind byte, who, b []byte) (k loopKey) {
	h := sha256.New()
	h.Write([]byte{kind, byte(len(who))})
	h.Write(who)
	h.Write(b)
	h.Sum(k[:0])
	return k
}

// helloBytes is a connection of port 443. It takes the ClientHello message and not
// the recorded bytes: what came in behind it, and how the client cut it into
// records and segments, differs from hop to hop.
func helloBytes(hello []byte) firstBytes {
	return firstBytes{keys: [2]loopKey{hashOf('h', nil, hello)}, n: 1, limit: loopTLS}
}

// requestBytes is a connection of port 80: the request line and headers, and what
// had come in behind them. The source or the account is part of each hash because a
// request can be guessed: without them, anyone who keeps four copies of a well
// known one unanswered would hold that request for every client of the node.
func requestBytes(src, account, head, after []byte) firstBytes {
	m := firstBytes{keys: [2]loopKey{hashOf('s', src, head)}, n: 1, limit: loopHTTP,
		rest: bytes.Clone(after[:min(len(after), loopRest)]), account: bytes.Clone(account)}
	if len(account) > 0 {
		m.keys[1], m.n = hashOf('a', account, head), 2
	}
	return m
}

// agrees reports whether two connections of one set may be one stream that came
// back: the bytes behind the head agree as far as both have them. How many each has
// depends on how TCP cut the stream, so the lengths are not compared.
func (m firstBytes) agrees(o firstBytes) bool {
	return sameStart(m.rest, o.rest)
}

func sameStart(a, b []byte) bool {
	n := min(len(a), len(b))
	return bytes.Equal(a[:n], b[:n])
}

// kin reports whether what one of the two left behind says anything about the
// other: they agree and are charged to one account. Another account's request
// goes to other targets, and its failures are not this one's.
func (m firstBytes) kin(o firstBytes) bool {
	return m.agrees(o) && bytes.Equal(m.account, o.account)
}

// loops holds the kind 1 connections that have had no byte from a target, and what
// those that left a silent dial leave for loopKeep. dns caps the first (12) and the
// dials it still counts for the second, each is in two sets at most and holds
// counts and no list, so the memory is linear in them: the first byte or the end of
// a connection takes its entry out, and what is kept ends by itself. A set also
// notes one time for each account that had a trial there, and goes with them.
type loops struct {
	mu   sync.Mutex
	now  func() time.Time
	seq  uint64
	sets map[loopKey]*loopSet
	// kept is in the order it was made, which is the order in which it ends.
	kept []*loopKept
}

// loopSet is what one key has.
type loopSet struct {
	waiting map[*loopEntry]struct{} // may dial, no byte from a target yet
	held    map[*loopEntry]struct{} // has dialled nothing
	kept    map[*loopKept]struct{}
	// tried is when an account's last trial went in. By account, so that in a set by
	// source one tenant's trial does not put off another's.
	tried map[string]time.Time
}

type loopEntry struct {
	mark firstBytes
	// seq orders the arrival of a held one against the moment each waiting one
	// began to wait: a held one counts only those that waited when it came.
	seq  uint64
	need [2]int        // held: how many of those it counted in each set must still get a byte
	free chan struct{} // held: closed when it may dial; nil for one that went straight in
	// only, when set, is the one target it may dial: one before it had moved on and
	// that target answered it.
	only string
	// silent says it left a dial with no byte after 5 s, which goes on without it.
	silent bool
	// waited says it has been with one target for that long with no byte (port 80). Its
	// dial may go on when it ends, so it is counted then like a silent one, but no target
	// is kept for it: it never moved away from one.
	waited bool
}

// loopKept is what a connection that left a silent dial leaves behind.
type loopKept struct {
	mark firstBytes
	// only is the target that answered it later. Empty when it ended with no byte,
	// and then it counts like one that still waits.
	only string
	// seq is that of the connection: a held one that came after it counted it.
	seq   uint64
	until time.Time
}

func newLoops() *loops { return &loops{now: time.Now, sets: map[loopKey]*loopSet{}} }

func (l *loops) setLocked(k loopKey) *loopSet {
	s := l.sets[k]
	if s == nil {
		s = &loopSet{waiting: map[*loopEntry]struct{}{}, held: map[*loopEntry]struct{}{}, kept: map[*loopKept]struct{}{}}
		l.sets[k] = s
	}
	return s
}

// restSeqs is, of one set, the dropped records that had one rest.
type restSeqs struct {
	rest []byte
	seqs []uint64
}

// enter is the counts and the entry in one step, so two arrivals cannot both see
// room for one. An entry with a nil free went straight in; any other is held until
// free is closed.
func (l *loops) enter(m firstBytes) *loopEntry {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.forgetLocked()
	l.seq++
	e := &loopEntry{mark: m, seq: l.seq}
	var pinned time.Time
	var trial []*loopSet // full only with the ended ones counted, and due for a trial
	hold, wait := false, false
	for i := range m.n {
		s := l.setLocked(m.keys[i])
		live, ended := 0, 0
		for w := range s.waiting {
			if w.mark.agrees(m) {
				live++
			}
		}
		for k := range s.kept {
			switch {
			case !k.mark.kin(m):
			case k.only == "":
				ended++
			case k.until.After(pinned):
				e.only, pinned = k.only, k.until
			}
		}
		if live+ended < m.limit {
			continue
		}
		e.need[i], hold = live+ended-m.limit+1, true
		// A hello gets no trial: no TLS stack sends one twice, so one that comes
		// again is never a client that could now be served.
		if live >= m.limit || m.limit == loopTLS || now.Sub(s.tried[string(m.account)]) < loopTry {
			wait = true
		} else {
			trial = append(trial, s)
		}
	}
	if hold && !wait {
		// Only ended ones stand in the way, and none of them will ever get a byte:
		// without a trial an exit that works again would not be found until they are
		// forgotten, and equal requests would be refused all that time.
		hold, e.need = false, [2]int{}
		for _, s := range trial {
			if s.tried == nil {
				s.tried = map[string]time.Time{}
			}
			s.tried[string(m.account)] = now
		}
	}
	if hold {
		e.free = make(chan struct{})
	}
	for i := range m.n {
		if s := l.sets[m.keys[i]]; hold {
			s.held[e] = struct{}{}
		} else {
			s.waiting[e] = struct{}{}
		}
	}
	return e
}

// silent records that e left a dial that goes on without it.
func (l *loops) silent(e *loopEntry) {
	l.mu.Lock()
	e.silent = true
	l.mu.Unlock()
}

// setWaited records, or takes back, that e has waited past the first-byte time with no
// byte. It is taken back when the target itself ends the leg: that dial is over.
func (l *loops) setWaited(e *loopEntry, waited bool) {
	l.mu.Lock()
	e.waited = waited
	l.mu.Unlock()
}

// waitingLocked reports whether e may dial and has had no byte.
func (l *loops) waitingLocked(e *loopEntry) bool {
	s := l.sets[e.mark.keys[0]]
	if s == nil {
		return false
	}
	_, ok := s.waiting[e]
	return ok
}

// answered is the first byte of a target: e leaves, and every held one that
// counted it wants one fewer in that set. One whose counts are all met goes in, as
// the newest of the waiting ones, so those that are let go together do not wait for
// each other. moved is the target that answered when e had moved on to it, else
// empty. The byte also shows that the target works, so the ended ones of the
// account with these first bytes are forgotten.
func (l *loops) answered(e *loopEntry, moved string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !l.waitingLocked(e) {
		return
	}
	l.removeLocked(e)
	for i := range e.mark.n {
		s := l.sets[e.mark.keys[i]]
		for h := range s.held {
			if !h.mark.agrees(e.mark) {
				continue
			}
			// h counted e when e was waiting as h came: e began to wait before that
			// and has waited until now.
			counted := h.seq > e.seq
			// One of the same account that came before e may be held by the ended
			// ones alone and be let go below; it takes the same way.
			if moved != "" && (counted || h.mark.kin(e.mark)) {
				h.only = moved
			}
			if counted {
				l.countDownLocked(h, i, 1)
			}
		}
	}
	l.dropLocked(e.mark, "")
	if moved != "" && e.silent {
		l.keepLocked(e, moved)
	}
	l.pruneLocked(e.mark)
}

// dropLocked forgets what m's account has kept with these first bytes and this
// value of only: the ended ones for "", a pinned target otherwise. A held one that
// counted an ended one wants one fewer, so one answer can let a whole crowd go.
//
// The records are all taken out first and the held ones of a set are then passed
// once: this runs under the one lock of every tenant's connections, and a pass for
// each record would cost their product, which one account can make large.
func (l *loops) dropLocked(m firstBytes, only string) {
	var dropped []*loopKept
	for i := range m.n {
		s := l.sets[m.keys[i]]
		if s == nil {
			continue
		}
		for k := range s.kept {
			if k.only != only || !k.mark.kin(m) {
				continue
			}
			// Out of both of its sets; it stays in the list until its time is over.
			for j := range k.mark.n {
				if t := l.sets[k.mark.keys[j]]; t != nil {
					delete(t.kept, k)
				}
			}
			dropped = append(dropped, k)
		}
	}
	if only == "" {
		l.uncountLocked(m.account, dropped)
	}
	for _, k := range dropped {
		l.pruneLocked(k.mark)
	}
}

// uncountLocked takes the dropped records, all of one account, off the counts of
// its held ones. One counted those that agree with it and came before it. They are
// grouped by their rest, because two that both agree with the one that was
// answered need not agree with each other.
func (l *loops) uncountLocked(account []byte, dropped []*loopKept) {
	type set struct {
		key loopKey
		at  int // the index of this set in need
	}
	by := map[set]map[string][]uint64{}
	for _, k := range dropped {
		for j := range k.mark.n {
			at := set{k.mark.keys[j], j}
			if by[at] == nil {
				by[at] = map[string][]uint64{}
			}
			by[at][string(k.mark.rest)] = append(by[at][string(k.mark.rest)], k.seq)
		}
	}
	for at, rests := range by {
		s := l.sets[at.key]
		if s == nil || len(s.held) == 0 {
			continue
		}
		groups := make([]restSeqs, 0, len(rests))
		for rest, seqs := range rests {
			slices.Sort(seqs)
			groups = append(groups, restSeqs{[]byte(rest), seqs})
		}
		for h := range s.held {
			if !bytes.Equal(h.mark.account, account) {
				continue
			}
			n := 0
			for _, g := range groups {
				if sameStart(h.mark.rest, g.rest) {
					before, _ := slices.BinarySearch(g.seqs, h.seq)
					n += before
				}
			}
			if n > 0 {
				l.countDownLocked(h, at.at, n)
			}
		}
	}
}

// countDownLocked is n fewer for h to wait for in its set i.
func (l *loops) countDownLocked(h *loopEntry, i, n int) {
	if h.need[i] -= n; h.need[0] <= 0 && h.need[1] <= 0 {
		l.letGoLocked(h)
	}
}

func (l *loops) letGoLocked(h *loopEntry) {
	l.seq++
	h.seq = l.seq
	for i := range h.mark.n {
		s := l.sets[h.mark.keys[i]]
		delete(s.held, h)
		s.waiting[h] = struct{}{}
	}
	close(h.free)
}

// leave is the end of a connection, held or waiting. The held ones that counted it
// go on counting it: an end with no byte proves nothing about a loop, and were it
// taken as an answer a dying loop would start itself again. One that left a silent
// dial is also counted by those that come after it.
//
// One that was sent by a kept target and ends here was not served, and the target
// is forgotten. That holds too when its verdict did not list the target and it
// dialled its first one: an exit that is gone from the verdicts would otherwise
// leave equal requests that one target alone until dial_hold has passed. A loop
// gains no free hop by it, since a silent dial of this one is counted below.
func (l *loops) leave(e *loopEntry) {
	l.mu.Lock()
	defer l.mu.Unlock()
	// A held one has dialled nothing: it has tried no target and left no dial.
	tried := l.waitingLocked(e)
	l.removeLocked(e)
	if tried && e.only != "" {
		l.dropLocked(e.mark, e.only)
	}
	if tried && (e.silent || e.waited) {
		l.keepLocked(e, "")
	}
	l.pruneLocked(e.mark)
}

// expire takes a held one out when its time is over. False means it was let go
// meanwhile and is in.
func (l *loops) expire(e *loopEntry) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	s := l.sets[e.mark.keys[0]]
	if s == nil {
		return false
	}
	if _, ok := s.held[e]; !ok {
		return false
	}
	l.removeLocked(e)
	l.pruneLocked(e.mark)
	return true
}

func (l *loops) removeLocked(e *loopEntry) {
	for i := range e.mark.n {
		if s := l.sets[e.mark.keys[i]]; s != nil {
			delete(s.waiting, e)
			delete(s.held, e)
		}
	}
}

func (l *loops) keepLocked(e *loopEntry, only string) {
	m := e.mark
	k := &loopKept{mark: m, only: only, seq: e.seq, until: l.now().Add(loopKeep)}
	for i := range m.n {
		l.setLocked(m.keys[i]).kept[k] = struct{}{}
	}
	l.kept = append(l.kept, k)
}

// forgetLocked drops what has been kept for its time and returns the time. An
// arrival is the only reader of it, so this is done at an arrival and needs no
// timer.
func (l *loops) forgetLocked() time.Time {
	now := l.now()
	for len(l.kept) > 0 && !l.kept[0].until.After(now) {
		k := l.kept[0]
		l.kept[0], l.kept = nil, l.kept[1:]
		for i := range k.mark.n {
			if s := l.sets[k.mark.keys[i]]; s != nil {
				delete(s.kept, k)
			}
		}
		l.pruneLocked(k.mark)
	}
	return now
}

func (l *loops) pruneLocked(m firstBytes) {
	for i := range m.n {
		if s := l.sets[m.keys[i]]; s != nil && len(s.waiting) == 0 && len(s.held) == 0 && len(s.kept) == 0 {
			delete(l.sets, m.keys[i])
		}
	}
}

// size is the number of connections in the detector, held ones included.
func (l *loops) size() (waiting, held int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, h := map[*loopEntry]struct{}{}, map[*loopEntry]struct{}{}
	for _, s := range l.sets {
		maps.Copy(w, s.waiting)
		maps.Copy(h, s.held)
	}
	return len(w), len(h)
}

// passLoop applies the loop rule before the first dial. It returns false when the
// connection must not go on: it was ended while it was held, or those before it
// got no byte within hold. A held connection has its verdict, so it has a place in
// dns and can be ended like any other; it has dialled nothing, so its close leaves
// no dial behind. only, when set, is the one target it may dial.
func (cn *conn) passLoop(ctx context.Context, m firstBytes, hold time.Duration) (only string, ok bool) {
	p := cn.p
	e := p.loops.enter(m)
	cn.mu.Lock()
	if cn.dead {
		cn.mu.Unlock()
		p.loops.leave(e)
		return "", false
	}
	cn.loop = e // from here on kill takes it out
	cn.mu.Unlock()
	if e.free == nil {
		return e.only, true
	}
	t := time.NewTimer(hold)
	defer t.Stop()
	select {
	case <-e.free:
	case <-ctx.Done():
		return "", false
	case <-t.C:
		if p.loops.expire(e) {
			p.count(rLoop)
			return "", false
		}
	}
	// Written under the detector's lock before e was let go, and never after.
	return e.only, true
}

// silentDial records that the dial just given up after 5 s goes on (5.5), so what
// this connection leaves in the detector is kept (5.6).
func (cn *conn) silentDial() {
	cn.mu.Lock()
	e := cn.loop
	cn.mu.Unlock()
	if e != nil {
		cn.p.loops.silent(e)
	}
}

// waited tells the detector that the connection has had no byte for the first-byte time
// and stays with its target; waitOver that the target ended the leg after all (5.6 rule 6).
func (cn *conn) waited()   { cn.setWaited(true) }
func (cn *conn) waitOver() { cn.setWaited(false) }

func (cn *conn) setWaited(waited bool) {
	cn.mu.Lock()
	e := cn.loop
	cn.mu.Unlock()
	if e != nil {
		cn.p.loops.setWaited(e, waited)
	}
}

// answered records the first byte of a target: a close after it leaves no pending
// dial (5.5), and the loop rule lets go of the connection (5.6). moved is the
// target that answered when the connection had moved on to it, else empty.
func (cn *conn) answered(moved string) {
	cn.gotByte.Store(true)
	cn.mu.Lock()
	e := cn.loop
	cn.mu.Unlock()
	if e != nil {
		cn.p.loops.answered(e, moved)
	}
}
