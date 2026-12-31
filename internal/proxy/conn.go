package proxy

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// conn is one client connection from accept to close (5.2).
type conn struct {
	p  *Proxy
	id uint64
	// ctx ends when the connection does: kill cancels it, so a dial or a wait for
	// a first byte stops at once and nothing more is sent to an exit (5.2).
	ctx    context.Context
	cancel context.CancelFunc
	c      net.Conn
	src    []byte
	key    srcKey
	port   uint16
	opened time.Time

	mu      sync.Mutex
	target  net.Conn
	serve   net.Conn
	socks   string // the current SOCKS target of a kind 1 connection from its verdict on, "" for kind 2
	dialed  bool   // a dial to socks has been started, so a close leaves one behind (5.5)
	tag     []byte
	kind    uint8 // 0 until a kind 1 or 2 verdict: dns holds a place only after it
	verdAt  time.Time
	dialMS  uint32 // start of the current dial, ms after the verdict
	dead    bool
	closing bool // a block connection that waits for its client to take what was sent
	entry   *poolEntry
	entryIn *pool
	loop    *loopEntry // the loop rule's entry of a kind 1 connection (5.6)

	gotByte atomic.Bool

	// Samples of the sweeper (mem.go): the bytes both sockets carried, when that
	// total last changed, and what the client socket moved in the last pass.
	sampMu     sync.Mutex
	lastTotal  uint64
	lastMove   time.Time
	prevClient uint64
	delta      uint64
	// sampled is set by the first pass that reads the connection, and windowed by the next
	// one: only from then on is delta what moved in a whole window. The first delta counts
	// from the accept, which for a connection opened just before the pass is almost nothing
	// however fast it goes.
	sampled, windowed bool
	// heldQueue says that the client's send queue held queuedHolds or more at the last
	// sample, and heldLeg that the send queue toward the target did: what was written just
	// before a look is no sign of a peer that takes nothing.
	heldQueue, heldLeg bool
	// What look saw of a connection with no windowed delta yet (mem.go): the client socket's
	// bytes at the last pass and when, and what they grew by since the pass before it,
	// brought to 10 s.
	look      uint64
	lookAt    time.Time
	recent    float64
	hasRecent bool
}

// remoteSource returns the client's address as 4 or 16 raw bytes.
func remoteSource(c net.Conn) ([]byte, bool) {
	ap, err := netip.ParseAddrPort(c.RemoteAddr().String())
	if err != nil {
		return nil, false
	}
	a := ap.Addr().Unmap()
	if a.Is4() {
		b := a.As4()
		return b[:], true
	}
	b := a.As16()
	return b[:], true
}

func (cn *conn) held() bool {
	cn.mu.Lock()
	defer cn.mu.Unlock()
	return cn.kind != 0 && !cn.dead
}

func (cn *conn) isDead() bool {
	cn.mu.Lock()
	defer cn.mu.Unlock()
	return cn.dead
}

func (cn *conn) isClosing() bool {
	cn.mu.Lock()
	defer cn.mu.Unlock()
	return cn.closing
}

func (cn *conn) socksAddr() string {
	cn.mu.Lock()
	defer cn.mu.Unlock()
	return cn.socks
}

// openItem is the connection's line of the `open` list; only a connection with a
// verdict is in it.
func (cn *conn) openItem() (sock.OpenItem, bool) {
	cn.mu.Lock()
	defer cn.mu.Unlock()
	if cn.kind == 0 || cn.dead {
		return sock.OpenItem{}, false
	}
	return sock.OpenItem{ID: cn.id, Source: cn.src, Socks: cn.socks, Tag: cn.tag}, true
}

// kill closes the connection and everything it holds. It is safe to call twice and
// from any goroutine; the first call reports the close to dns.
func (cn *conn) kill() {
	cn.mu.Lock()
	if cn.dead {
		cn.mu.Unlock()
		return
	}
	cn.dead = true
	kind, startMS, dialed := cn.kind, cn.dialMS, cn.dialed
	target, serve, entry, inPool, looped := cn.target, cn.serve, cn.entry, cn.entryIn, cn.loop
	cn.mu.Unlock()

	// Before the sockets are closed: a dial in flight holds a SOCKS leg that is
	// not in cn.target yet, and the cancel is what closes it.
	if cn.cancel != nil {
		cn.cancel()
	}
	// A socket closed with data queued stays in the kernel with that data for as long as its
	// client takes a segment now and then, under no cap and out of the reach of the trim.
	// What the client is to get, flush has waited for before this; what is still queued at
	// any other end is given up with a reset.
	if sys := cn.p.o.Sys; sys != nil {
		// First, so that no copy adds to the queue between the look and the close.
		_ = cn.c.SetWriteDeadline(time.Now())
		if n, ok := sys.Queued(cn.c); ok && n > 0 {
			resetOnClose(cn.c)
		}
	}
	_ = cn.c.Close()
	if target != nil {
		resetLeg(target)
	}
	if serve != nil {
		_ = serve.Close()
	}
	if entry != nil {
		inPool.release(entry)
	}
	p := cn.p
	if looped != nil && !cn.gotByte.Load() {
		// One that has had its byte is taken out by answered, which alone knows how
		// it got it.
		p.loops.leave(looped)
	}
	p.mu.Lock()
	delete(p.conns, cn.id)
	if kind != 0 {
		// A kind 1 connection that had no byte from its current target leaves a dial
		// behind that dns keeps counted for dial_hold (5.5). One that never dialled
		// left nothing behind and frees its place at once.
		if kind == sock.VerdictProxy && dialed && !cn.gotByte.Load() {
			p.closedPending = append(p.closedPending, sock.Pending{ID: cn.id, StartMS: startMS})
		} else {
			p.closedIDs = append(p.closedIDs, cn.id)
		}
	}
	p.mu.Unlock()
}

// handle is the whole life of an accepted connection.
func (p *Proxy) handle(c net.Conn, port uint16) {
	src, ok := remoteSource(c)
	if !ok {
		_ = c.Close()
		return
	}
	tuneClient(c)
	cn := &conn{p: p, id: p.nextID.Add(1), c: c, src: src, key: keyOf(src), port: port, opened: time.Now(), lastMove: time.Now()}
	if !p.rate.allow(cn.key, cn.opened) {
		p.count(rRate)
		_ = c.Close()
		return
	}
	cn.ctx, cn.cancel = context.WithCancel(p.ctx)
	p.mu.Lock()
	lk, cfg := p.lk, p.cfg
	if lk == nil || cfg == nil {
		p.mu.Unlock()
		p.count(rLink)
		cn.cancel()
		_ = c.Close()
		return
	}
	p.conns[cn.id] = cn
	p.mu.Unlock()
	defer cn.kill()

	ctx := cn.ctx

	// Which pool: asked before anything is read, so a source with no Grant never
	// holds a place of the main pool (5.4).
	askCtx, askCancel := context.WithTimeout(ctx, time.Duration(cfg.MainSniffMS)*time.Millisecond)
	known, err := lk.askSource(askCtx, cn.id, src)
	askCancel()
	if err != nil {
		p.count(rSource)
		return
	}
	pl, within := p.other, time.Duration(cfg.OtherFirstMS)*time.Millisecond
	if known {
		pl, within = p.main, time.Duration(cfg.MainSniffMS)*time.Millisecond
	}
	entry := pl.admit(cn.key, func() { p.count(rEvict); cn.kill() })
	cn.mu.Lock()
	cn.entry, cn.entryIn = entry, pl
	dead := cn.dead
	cn.mu.Unlock()
	if dead {
		return
	}

	var (
		name     string
		recorded []byte
		movable  = true
		mark     firstBytes // what the loop rule compares (5.6)
		head     int        // of a request: where its headers end in recorded
	)
	deadline := time.Now().Add(within)
	if port == 443 {
		var hello []byte
		name, recorded, hello, err = sniffTLS(c, deadline)
		if err == nil {
			mark = helloBytes(hello)
		}
	} else {
		var h *httpFirst
		h, err = sniffHTTP(c, deadline)
		if err == nil {
			name, recorded, movable, head = h.Host, h.Recorded, h.Movable, h.Head
		}
	}
	if err != nil {
		p.count(rSniff)
		return
	}
	wire, text, err := normalize(name)
	if err != nil {
		p.count(rName)
		return
	}

	if !p.looks.take(cn.key) {
		p.count(rLookup)
		return
	}
	// The lookup is bound to the process and the link, never to the connection
	// (5.2 step 4). dns charges the place before it sends the verdict, so a
	// `closed` that left earlier would name an id dns does not know yet, be ignored,
	// and the place would stay charged until a restart. A connection that ends
	// meanwhile is closed at once and keeps its lookup slot, since dns is still at
	// work on it, and setVerdict reports it when the verdict comes. dns answers
	// every lookup or the link ends, and the next open list then settles the places.
	// The time limit ends the client's connection and not the wait.
	limit := time.AfterFunc(within+5*time.Second, func() {
		if !cn.isDead() {
			p.count(rLink)
			cn.kill()
		}
	})
	v, err := lk.lookup(p.ctx, cn.id, src, wire, port)
	limit.Stop()
	p.looks.put(cn.key)
	if err != nil {
		if !cn.isDead() {
			p.count(rLink)
		}
		return
	}

	// The verdict ends the pre-grant state: the connection leaves the pool (5.4).
	cn.mu.Lock()
	cn.entry = nil
	cn.mu.Unlock()
	pl.release(entry)

	switch v.Kind {
	case sock.VerdictProxy:
		if !cn.setVerdict(lk, v) {
			return
		}
		// The built-in check of D42 repeats the backend's: it runs after the verdict
		// because a block page for such a name is allowed.
		if iranian(text) {
			p.count(rIran)
			return
		}
		if port == 80 {
			// Only now: the verdict says which account the request is counted for.
			mark = requestBytes(src, chargedAccount(v.Tag), recorded[:head], recorded[head:])
		}
		cn.runProxy(ctx, cfg, v, recorded, movable, mark)
	case sock.VerdictBlock:
		if !cn.setVerdict(lk, v) {
			return
		}
		cn.runBlock(ctx, cfg, v, text, recorded)
	default:
		p.count(rNone)
	}
}

// setVerdict records what dns decided. A connection that was closed while it waited
// (evicted, ended, over its time) has a place charged in dns by now, so its close is
// reported here, where kill could not know it.
//
// lk is the link the lookup went out on. The comparison with the proxy's link and
// the write of kind are one step under p.mu, as is the snapshot of a new session's
// open list: a verdict is either in that list (kind set before it) or refused here.
// A verdict from an older link is refused because the new dns holds no place for the
// connection and would never end it.
//
// socks is set here for a kind 1 connection, before the built-in check and the first
// dial: with "" in it the open list reads the connection as kind 2 (5.4), and an
// `end` for its exit would not find it.
func (cn *conn) setVerdict(lk *link, v *sock.LinkVerdict) bool {
	p := cn.p
	p.mu.Lock()
	if p.lk != lk {
		p.mu.Unlock()
		return false
	}
	cn.mu.Lock()
	if cn.dead {
		cn.mu.Unlock()
		p.mu.Unlock()
		p.noteClosedID(cn.id)
		return false
	}
	cn.kind = v.Kind
	cn.tag = v.Tag
	cn.verdAt = time.Now()
	if v.Kind == sock.VerdictProxy && len(v.Targets) > 0 {
		cn.socks = v.Targets[0].Socks
	}
	cn.mu.Unlock()
	p.mu.Unlock()
	return true
}

// runBlock hands the connection to ctrlz-block (5.2 step 5): the serve frame, the
// bytes already read, then both ways.
func (cn *conn) runBlock(ctx context.Context, cfg *sock.ProxyConfig, v *sock.LinkVerdict, name string, recorded []byte) {
	p := cn.p
	dctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	sc, err := p.o.DialServe(dctx)
	if err != nil {
		p.count(rServe)
		return
	}
	tuneServe(sc)
	cn.mu.Lock()
	if cn.dead {
		cn.mu.Unlock()
		_ = sc.Close()
		return
	}
	cn.serve = sc
	cn.mu.Unlock()
	_ = sc.SetWriteDeadline(time.Now().Add(2 * time.Second))
	f := &sock.ServeFrame{Name: name, Port: cn.port, Endpoint: v.Endpoint, Account: v.Account, Source: cn.src, PageHash: v.PageHash, Down: v.Down}
	if err := sock.ServeCodec.Write(sc, f); err != nil {
		p.count(rServe)
		return
	}
	if _, err := sc.Write(recorded); err != nil {
		p.count(rServe)
		return
	}
	_ = sc.SetWriteDeadline(time.Time{})
	// ctrlz-block ends the connection after 30 s (10.2), but its end is read only behind what
	// it sent: a client that takes the page a byte a second would hold the copy, and with it
	// the place, for hours. So the two sides that copy to the client have an end of their own.
	end := time.Now().Add(p.o.BlockLife)
	_ = sc.SetReadDeadline(end)
	_ = cn.c.SetWriteDeadline(end)
	cn.pipe(sc, nil)
	cn.flush(end, 0)
}

// flushEvery is how often flush looks at the client's send queue.
const flushEvery = 100 * time.Millisecond

// flush keeps the place of a connection until its client has taken what was sent. The copy
// from a target ends once the last bytes are in the client socket's buffer, and a socket
// closed with data queued lives on in the kernel, charged to this unit and counted by no
// cap: a client that takes a segment now and then, or none, would leave one with every
// request (p4b-proxy 5.5). So the connection stays where the caps and the trim see it, also
// when the client has ended its own side. A block connection has until end, the life of the
// connection; a kind 1 connection, with window above 0, has to take trimFloor for each
// 10 s of every window. Past either the place ends, and kill resets what is still queued.
func (cn *conn) flush(end time.Time, window time.Duration) {
	sys := cn.p.o.Sys
	if sys == nil {
		return
	}
	cn.mu.Lock()
	cn.closing = true
	cn.mu.Unlock()
	tick := time.NewTicker(flushEvery)
	defer tick.Stop()
	floor := max(1, int(float64(trimFloor)*float64(window)/float64(sampleEvery)))
	// What was queued at the start of the window, and when that was.
	var had int
	var since time.Time
	for !cn.isDead() {
		n, ok := sys.Queued(cn.c)
		if !ok || n == 0 || sys.Gone(cn.c) {
			return
		}
		now, slow := time.Now(), false
		if window > 0 && (since.IsZero() || now.Sub(since) >= window) {
			// Nothing is written any more, so the queue falls by what the client takes.
			slow = !since.IsZero() && had-n < floor
			had, since = n, now
		}
		if slow || !end.IsZero() && !now.Before(end) {
			return
		}
		select {
		case <-cn.ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// runProxy dials the targets in order (5.2 step 6). A target that fails before its
// first byte hands the connection to the next one, with the recorded bytes sent
// again; after a first byte there is no failover.
func (cn *conn) runProxy(ctx context.Context, cfg *sock.ProxyConfig, v *sock.LinkVerdict, recorded []byte, movable bool, mark firstBytes) {
	p := cn.p
	firstByte := time.Duration(cfg.DialFirstByteMS) * time.Millisecond
	// Twice the silence after which a target is given up: long enough for the ones
	// before this one to be answered after one move (5.6).
	only, ok := cn.passLoop(ctx, mark, 2*firstByte)
	if !ok {
		return
	}
	targets := v.Targets
	if !movable {
		// A request that is not a bodiless GET or HEAD may have had an effect at
		// the first target, so it stays there.
		targets = targets[:1]
	}
	if only != "" {
		// One with the same first bytes had moved on to a later target that answered. A
		// loop can walk that way, each hop answered by a later target after its first one
		// led back, so this one dials the target that answered and moves nowhere; one
		// whose verdict does not list it dials its first target and no other (5.6).
		t := targetAt(targets, only)
		if t.Socks != targets[0].Socks && !p.sendMoved(cn, &sock.LinkMoved{ID: cn.id, Socks: t.Socks}) {
			return
		}
		targets = []sock.Target{t}
	}
	for i, t := range targets {
		// A connection that dns ended, or the sweeper, goes to no further exit and
		// moves nowhere: dns has been told it is closed.
		if cn.isDead() || ctx.Err() != nil {
			return
		}
		start := time.Now()
		startMS := uint32(start.Sub(cn.verdAt) / time.Millisecond)
		// The check and the mark are one step: a connection that kill has reported as
		// closed with no dial must not start one.
		cn.mu.Lock()
		if cn.dead {
			cn.mu.Unlock()
			return
		}
		cn.socks, cn.dialMS, cn.dialed = t.Socks, startMS, true
		cn.mu.Unlock()
		cn.gotByte.Store(false)

		sc, first, left, err := cn.dialTarget(ctx, t, recorded, start.Add(firstByte), movable)
		if err == nil {
			cn.mu.Lock()
			if cn.dead {
				cn.mu.Unlock()
				resetLeg(sc)
				return
			}
			cn.target = sc
			cn.mu.Unlock()
			moved := ""
			if i > 0 {
				moved = t.Socks
			}
			if len(first) > 0 {
				cn.answered(moved)
				if _, err := cn.c.Write(first); err != nil {
					return
				}
			}
			var read *firstRead
			switch {
			case len(first) > 0:
			case !movable:
				read = &firstRead{}
			default:
				// Port 80, and the target has said nothing for the whole first-byte time: a slow
				// page, which this request stays with. Its dial may go on all the same, so the
				// loop rule is told (5.6 rule 6).
				cn.waited()
				read = &firstRead{late: true, moved: moved}
			}
			cn.pipe(sc, read)
			// The target is done with: its leg goes now, as at the end of the connection, and the
			// place stays while the client takes what it got.
			resetLeg(sc)
			cn.flush(time.Time{}, p.o.TailWindow)
			return
		}
		if left {
			cn.silentDial()
		}
		if cn.isDead() || ctx.Err() != nil {
			return
		}
		if i+1 >= len(targets) {
			p.count(rDial)
			return
		}
		mv := &sock.LinkMoved{ID: cn.id, Socks: targets[i+1].Socks}
		if left {
			mv.Left = &sock.Left{Socks: t.Socks, StartMS: startMS}
		}
		if !p.sendMoved(cn, mv) {
			return
		}
	}
}

// targetAt is the target behind socks, or the first one when the list of this
// verdict has none there.
func targetAt(targets []sock.Target, socks string) sock.Target {
	for _, t := range targets {
		if t.Socks == socks {
			return t
		}
	}
	return targets[0]
}

// firstRead marks a connection whose first byte from the target is read inside the
// splice: a request that cannot move on has no first-byte wait, and one on port 80 that
// may move on stays with a target that is silent past it (5.2 step 6).
type firstRead struct {
	late  bool   // the first-byte time is over
	moved string // the target the request had moved on to, else empty
}

var errNoByte = errors.New("proxy: no byte from the target")

// dialTarget opens the SOCKS leg and sends the recorded bytes. For a request that
// may move on it also waits for the first byte; left reports that the failure was
// 5 s of silence, after which the exit's own dial goes on (5.5), and not an error or
// an end that finished it. On port 80 silence is no failure: a page that takes longer
// than the first-byte time is a slow page and not a dead exit, and a second exit would
// only ask the slow site again (T-404-proxy-grant-2). The leg is then returned with no
// first bytes.
func (cn *conn) dialTarget(ctx context.Context, t sock.Target, recorded []byte, deadline time.Time, movable bool) (sc net.Conn, first []byte, left bool, err error) {
	p := cn.p
	dctx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()
	sc, err = p.o.DialTarget(dctx, t.Socks)
	if err != nil {
		return nil, nil, false, err
	}
	// The leg is not in cn.target until the wait is over, so the end of the
	// connection closes it through the context: that is what interrupts the
	// first-byte read. It closes this leg and never the result sc, which a failure
	// sets to nil while the function may still be about to run.
	leg := sc
	stop := context.AfterFunc(ctx, func() { resetLeg(leg) })
	defer func() {
		if err != nil {
			stop()
		} else if !stop() {
			// The end came as the first byte did: the connection is over.
			resetLeg(sc)
			sc, first, left, err = nil, nil, false, context.Canceled
		}
	}()
	fail := func(e error, silent bool) (net.Conn, []byte, bool, error) {
		_ = sc.Close()
		return nil, nil, silent, e
	}
	if err = socksConnect(sc, t.Host, t.Port, deadline); err != nil {
		return fail(err, false)
	}
	_ = sc.SetWriteDeadline(deadline.Add(5 * time.Second))
	if _, err = sc.Write(recorded); err != nil {
		return fail(err, false)
	}
	_ = sc.SetWriteDeadline(time.Time{})
	if !movable {
		return sc, nil, false, nil
	}
	buf := make([]byte, 4096)
	_ = sc.SetReadDeadline(deadline)
	n, rerr := sc.Read(buf)
	_ = sc.SetReadDeadline(time.Time{})
	if n > 0 {
		return sc, buf[:n], false, nil
	}
	var ne net.Error
	if errors.As(rerr, &ne) && ne.Timeout() {
		if cn.port == 80 {
			return sc, nil, false, nil
		}
		return fail(errNoByte, true)
	}
	return fail(errNoByte, false)
}

// pipe copies both ways between the client and t until both are done, the target is over, or one
// fails. With first non-nil the first bytes of t are read here, so the connection knows
// when the target has answered (the place of the connection is freed at once, and
// a close after it leaves no pending dial, 5.5).
//
// A target that ends first may have answered: a block process after 16 KiB of a head, a
// site that refuses an upload. The client may still be sending then, and a close of a socket
// with unread bytes is a reset that takes the answer with it. So once the target is over (a
// write to it fails, its read side fails, or ctrlz-block ends its side) the answer is passed
// on, the client's side is half closed, and what the client still sends is thrown away for
// DrainWait (5.5, "The target ends first").
func (cn *conn) pipe(t net.Conn, first *firstRead) {
	var wg sync.WaitGroup
	wg.Add(2)
	var clientDone atomic.Bool
	// fromTarget is closed when the copy from t is over, however it ended.
	fromTarget := make(chan struct{})
	// drain starts the time of DrainWait, once: a client that never stops sending is ended
	// at a fixed time, whichever side saw the end of the target.
	drain := sync.OnceFunc(func() { _ = cn.c.SetReadDeadline(time.Now().Add(cn.p.o.DrainWait)) })
	go func() {
		defer wg.Done()
		_, err := io.Copy(t, cn.c)
		switch {
		case cn.isDead():
		case err == nil:
			// Before anything that could end the leg from here: a target that ends because the
			// client did has not ended by itself.
			clientDone.Store(true)
			if cn.boundsSilence(t) {
				cn.endWhenSilent(t, fromTarget)
				return
			}
			closeWrite(t)
		case cn.clientGone():
			clientDone.Store(true)
			cn.kill()
		default:
			// The target is over and the client is not: a write to the target failed, or the
			// other side stopped this copy.
			cn.lastAnswer(t, fromTarget, drain)
		}
	}()
	go func() {
		defer wg.Done()
		defer close(fromTarget)
		var sent int64
		var err error
		if first != nil {
			buf := make([]byte, 4096)
			n, rerr := t.Read(buf)
			if n > 0 {
				cn.answered(first.moved)
				sent = int64(n)
				_, err = cn.c.Write(buf[:n])
			}
			if rerr != nil && first.late && n == 0 {
				// No byte will come, and nothing moves on this late: with a move here the site
				// would be asked twice, and a loop would branch at every hop (5.6). When the
				// target ended the leg itself its dial is over, so nothing is left to count.
				if !clientDone.Load() && !errors.Is(rerr, net.ErrClosed) && !errors.Is(rerr, io.ErrClosedPipe) {
					cn.waitOver()
				}
				cn.kill()
				return
			}
			if err == nil && !errors.Is(rerr, io.EOF) {
				err = rerr
			}
		}
		if err == nil {
			var n int64
			n, err = io.Copy(cn.c, t)
			sent += n
		}
		cn.targetCopied(t, err, sent > 0 || cn.gotByte.Load(), drain)
	}()
	wg.Wait()
}

// targetCopied ends the side from the target: err is what the copy ended with, nil for the
// target's own end, and answered says that the target has sent the client something.
func (cn *conn) targetCopied(t net.Conn, err error, answered bool, drain func()) {
	cn.mu.Lock()
	block := cn.kind == sock.VerdictBlock
	cn.mu.Unlock()
	switch {
	case cn.isDead():
		return
	case err == nil:
		closeWrite(cn.c)
		// A target of kind 1 that half closes may still take an upload. ctrlz-block does
		// not: it serves one request and closes, so its end is the end of the connection,
		// also for a client that would never close its own side.
		if !block {
			return
		}
	case cn.clientGone():
		cn.kill()
		return
	case errors.Is(err, os.ErrDeadlineExceeded):
		// What the target sent did not all reach the client in its time. A reset: a part of
		// a body with no length reads as whole after a FIN.
		resetOnClose(cn.c)
		cn.kill()
		return
	case !answered:
		// Nothing to protect, so nothing to wait for.
		cn.kill()
		return
	default:
		closeWrite(cn.c)
	}
	// A write to a target that takes nothing more would keep the other side from the
	// client, whose bytes it is now to throw away.
	_ = t.SetWriteDeadline(time.Now())
	drain()
}

// lastAnswer runs on the side from the client once the target takes no more. It gives what the
// target had sent AnswerWait to reach the client, and then reads and throws away what the
// client still sends until the client ends or drain's time is over.
func (cn *conn) lastAnswer(t net.Conn, ended <-chan struct{}, drain func()) {
	end := time.Now().Add(cn.p.o.AnswerWait)
	_ = t.SetReadDeadline(end)
	_ = cn.c.SetWriteDeadline(end)
	<-ended
	if cn.isDead() {
		return
	}
	drain()
	// No kill here: the connection ends when pipe's caller returns, which for a block
	// connection is after its client has taken the answer (flush).
	_, _ = io.Copy(io.Discard, cn.c)
}

// clientGone says whether the failure of a copy was the client's: the kernel has closed its
// socket. A write that failed because the target is over leaves it open. Where the state
// cannot be read the answer is no, and the connection then ends within AnswerWait and DrainWait.
func (cn *conn) clientGone() bool {
	return cn.p.o.Sys != nil && cn.p.o.Sys.Gone(cn.c)
}

func closeWrite(c net.Conn) {
	if cw, ok := c.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
}

// boundsSilence says whether the client's end starts the bound of 5.5, "The client ends
// first", in place of a FIN toward t. It is for the SOCKS leg of a kind 1 connection:
// ctrlz-block ends its leg itself (10.2), and a leg whose bytes cannot be read (off
// Linux) has nothing to bound its silence by.
func (cn *conn) boundsSilence(t net.Conn) bool {
	cn.mu.Lock()
	kind := cn.kind
	cn.mu.Unlock()
	if kind != sock.VerdictProxy || cn.p.o.Sys == nil {
		return false
	}
	_, ok := cn.p.o.Sys.Moved(t)
	return ok
}

// endWhenSilent ends a connection whose client has ended its side once neither socket
// has carried a byte for ClientGone. A client that has gone and one that half closes on
// purpose send the same FIN, so the place is kept while bytes move: a half closed
// download in no cap would let one client hold any number of them. No FIN goes to Xray
// meanwhile, because on one it stops reading the leg and keeps the exit's own connection
// for 10 s more, after the place is free. ended is closed when the copy from t is over,
// which leaves nothing to wait for: the end of a download that is done is such an end,
// and it comes only after the waits that Options.ClientGone has to outlast.
func (cn *conn) endWhenSilent(t net.Conn, ended <-chan struct{}) {
	bound := cn.p.o.ClientGone
	tick := time.NewTicker(bound / 10) // 250 ms
	defer tick.Stop()
	last, since := cn.carried(t), time.Now()
	for {
		select {
		case <-ended:
			return
		case <-cn.ctx.Done():
			return
		case now := <-tick.C:
			if n := cn.carried(t); n != last {
				last, since = n, now
			} else if now.Sub(since) >= bound {
				select {
				case <-ended:
					return
				default:
				}
				// The target has not ended this, so what the client has got may be a part of it: a
				// reset, because after a FIN a body with no length reads as whole. A client that
				// has gone is not touched by either.
				resetOnClose(cn.c)
				cn.kill()
				return
			}
		}
	}
}

// carried is what the client's socket and t have carried together. Both count: a client
// that reads what is already buffered for it moves only its own, and a leg that is still
// taking an upload only t.
func (cn *conn) carried(t net.Conn) uint64 {
	a, _ := cn.p.o.Sys.Moved(cn.c)
	b, _ := cn.p.o.Sys.Moved(t)
	return a + b
}

// resetLeg ends a SOCKS leg of a connection that is over with a reset and not a FIN. On a
// FIN Xray starts the 10 s of its downlinkOnly and reads the socket no more, so its
// connection to the exit would outlive the place; on a reset its read fails and it closes
// that connection at once (p4b-proxy 5.5). That holds while Xray is reading the leg. One
// that waits in a write to an exit that takes nothing sees neither, and the agent's
// count of stalled sockets is what bounds it (internal/xray/stalled.go).
func resetLeg(c net.Conn) {
	resetOnClose(c)
	_ = c.Close()
}

// resetOnClose makes the close of a TCP socket a reset.
func resetOnClose(c net.Conn) {
	if l, ok := c.(interface{ SetLinger(int) error }); ok {
		_ = l.SetLinger(0)
	}
}

// serveBuf is the buffer of the proxy's end of serve.sock (10.2): the block
// process sets the same on its end, so a stalled reader of block pages holds 32 KiB
// per connection and not the kernel default, which is what the memory limits of
// both units were sized around.
const serveBuf = 32 << 10

// tuneServe sets the buffers on a connection that has the setters (a unix or TCP
// socket); any other conn is left as it is.
func tuneServe(c net.Conn) {
	b, ok := c.(interface {
		SetReadBuffer(int) error
		SetWriteBuffer(int) error
	})
	if !ok {
		return
	}
	_ = b.SetReadBuffer(serveBuf)
	_ = b.SetWriteBuffer(serveBuf)
}
