package grant

import (
	"encoding/binary"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// This file is the connection table of 4.1 and the charging of 4.3 and 5.4. A
// connection is charged at its verdict, keeps its charge, and gives it back at its
// close; a kind 1 connection that closes (or moves on) with no byte from its target
// leaves its place counted until `dial_hold` after the dial began, because Xray
// goes on with the dial (5.5).

// DirectExit is the key of the `direct` inbound's pool.
const DirectExit = "direct"

type entryKey struct {
	name string
	src  netip.Addr
}

type epSrc struct {
	ep  [16]byte
	src netip.Addr
}

// place is what one connection holds in the pools.
type place struct {
	kind     uint8
	ep, acct [16]byte
	shared   bool
	src      netip.Addr
	entry    entryKey
	entryCap int
	exit     string // kind 1
}

// Conn is one open connection as dns knows it.
type Conn struct {
	ID       uint64
	Source   netip.Addr
	Name     string // canonical wire
	EntrySrc netip.Addr
	Out      Outcome
	// Holders are those of the entry at admission whose deciding query is newest, at
	// most 8; More says there were others (4.1).
	Holders []Holder
	More    bool
	// Down says the connection is our own page for a location that was down: Out is a block page
	// while the entry it came from stays a Redirect (Hit.Down).
	Down   bool
	Socks  string // current SOCKS target, empty for a block page
	Opened time.Time
	// Cleartext is a connection of port 80, which a browser does not reuse for another host (5.7).
	Cleartext bool

	pl      place
	charged bool
	asn     uint32     // of EntrySrc, for the carrier width of 5.7
	keys    []shareKey // where 5.7 indexed it
	endAt   time.Time  // its end time (5.7 rule 3), zero for none
}

type openedAt struct {
	at     int64
	acct   [16]byte // the account, or for a shared connection the source
	shared bool
}

// Conns is the connection table. It is safe for concurrent use.
type Conns struct {
	lim Limits
	now func() time.Time
	cnt func(string)

	mu   sync.Mutex
	byID map[uint64]*Conn
	node *pool
	// exits, by exit key; exitOf maps a SOCKS address to its exit key.
	exits  map[string]*pool
	exitOf map[string]string

	opened  *pool
	openedQ []openedAt

	blockNode *pool
	epOpen    map[[16]byte]int
	epSrcN    map[epSrc]int
	srcOpen   map[netip.Addr]int
	entryOpen map[entryKey]int
	blockEp   map[[16]byte]int

	// The places kept after a dial (holds.go): a heap by their end, the latest reading of the
	// clock they were taken or looked at with, and how many of them have ever been looked at,
	// which is what an admission costs and what the test of that cost counts.
	holds       holdQueue
	holdClock   time.Time
	holdsLooked int

	// moving is set while a move takes its new place: that is not a new connection, so the
	// opened-lately window of 5.4 does not count it. Guarded by mu.
	moving bool

	// gen counts the rebuilds of the table. A verdict carries the generation it
	// began under: one that began under the previous proxy session must charge
	// nothing into the table the next session's open list built (AdmitAt).
	gen uint64

	// Connection reuse (share.go). The notes outlive a rebuild of the connections: a link that
	// comes back has the same DNS caches behind it.
	shares map[shareKey]*share
	noteQ  noteQueue
	marks  marks              // the families whose page and redirected name have met (marks.go)
	ending map[*Conn]struct{} // connections with an end time
	width  Width
	asnOf  func(netip.Addr) uint32
	// widthKey is width and asnOf as SetWidth last took them, readable without mu.
	widthKey atomic.Uint32
}

// NewConns makes the table. now is a clock of elapsed time, never hub time
// (clock.go). count receives refusal reasons (names, never values).
func NewConns(lim Limits, now func() time.Time, count func(string)) *Conns {
	if count == nil {
		count = func(string) {}
	}
	return &Conns{lim: lim, now: steady(now), cnt: count, byID: map[uint64]*Conn{},
		node: newPool(lim.NodeOpen), exits: map[string]*pool{}, exitOf: map[string]string{},
		opened: newPool(lim.OpenedLast30s), blockNode: newPool(lim.BlockNode),
		epOpen: map[[16]byte]int{}, epSrcN: map[epSrc]int{}, srcOpen: map[netip.Addr]int{},
		entryOpen: map[entryKey]int{}, blockEp: map[[16]byte]int{},
		shares: map[shareKey]*share{}, marks: newMarks(lim), ending: map[*Conn]struct{}{}}
}

// SetExits tells the table which exit each SOCKS address leaves through (the
// `locations` list). An address it does not know is its own exit.
//
// A connection rebuilt before the first list came is charged to the key of its own
// address ("x:"+socks); when the list arrives it moves to its real exit's pool, so a
// restart of dns does not leave those connections outside the 20,000 of their exit.
func (c *Conns) SetExits(exitOf map[string]string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.exitOf = exitOf
	for _, cn := range c.byID {
		if !cn.charged || cn.pl.kind != KindRedirect || !strings.HasPrefix(cn.pl.exit, "x:") {
			continue
		}
		if k, ok := exitOf[cn.Socks]; ok && k != cn.pl.exit {
			c.moveExit(cn, k)
		}
	}
}

// moveExit changes the exit pool a charged kind 1 connection counts in. The
// connection keeps its place everywhere else.
func (c *Conns) moveExit(cn *Conn, to string) {
	old, nw := c.exitPool(cn.pl.exit), c.exitPool(to)
	if cn.pl.shared {
		old.subShared(src16(cn.pl.src))
		nw.forceShared(src16(cn.pl.src))
	} else {
		old.sub(cn.pl.acct)
		nw.force(cn.pl.acct)
	}
	if old.total == 0 && len(old.by) == 0 {
		delete(c.exits, cn.pl.exit)
	}
	cn.pl.exit = to
}

func (c *Conns) exitKey(socks string) string {
	if k, ok := c.exitOf[socks]; ok {
		return k
	}
	return "x:" + socks
}

func (c *Conns) exitPool(k string) *pool {
	p := c.exits[k]
	if p == nil {
		p = newPool(c.lim.ExitOpen)
		c.exits[k] = p
	}
	return p
}

func src16(a netip.Addr) [16]byte { return a.As16() }

// hasRoom is the share rule's test without the add.
func (p *pool) hasRoom(acct [16]byte, shared bool, src [16]byte) bool {
	if shared {
		free := p.cap/2 - p.shTotal
		return free > 0 && p.total < p.cap && p.shBy[src]*8 < free
	}
	free := p.cap - p.total
	return free > 0 && p.by[acct]*8 < free
}

// tickLocked gives back what has aged out. An entry or a hold dated after now was
// written under a clock that has since gone back, and ages out too: the window is
// read from its front, so one such entry would keep everything behind it until the
// old time came back. It costs what has aged out and not what is counted: an
// admission calls it under the node-wide lock (T404-SEC-1).
func (c *Conns) tickLocked(now time.Time) {
	sec := now.Unix()
	cut := sec - 30
	i := 0
	for i < len(c.openedQ) && (c.openedQ[i].at <= cut || c.openedQ[i].at > sec) {
		if q := c.openedQ[i]; q.shared {
			c.opened.subShared(q.acct)
		} else {
			c.opened.sub(q.acct)
		}
		i++
	}
	c.openedQ = c.openedQ[i:]
	c.dropHoldsLocked(now)
}

// Tick gives back what has aged out: the window of connections opened lately and
// the places held after a dial (5.5). The owner calls it every second, and ends the
// connections it returns, whose end time has come (5.7 rule 3).
func (c *Conns) Tick() []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	c.tickLocked(now)
	return c.dueLocked(now)
}

// capRefusal is the first part of acquire's order: the entry, endpoint and source caps,
// judged before any exit or node pool. AdmitAt runs it too when no exit has room, so the
// counter names the same cause as acquire does whichever of these three caps is also reached
// (SH14N-r1-1, SH14N-r1-2). The node pool is judged by the caller (SH14N-r2-2, r2-4). Callers hold c.mu.
func (c *Conns) capRefusal(pl *place) string {
	switch {
	case pl.entryCap > 0 && c.entryOpen[pl.entry] >= pl.entryCap:
		return "entry_open"
	case !pl.shared && c.epOpen[pl.ep] >= c.lim.EndpointOpen:
		return "endpoint_open"
	case !pl.shared && c.epSrcN[epSrc{pl.ep, pl.src}] >= c.lim.EndpointSource:
		return "source_open"
	case pl.shared && c.srcOpen[pl.src] >= c.lim.EndpointSource:
		return "source_open"
	}
	return ""
}

// acquire charges a place. With force it never refuses (a connection that already
// exists). The reason is a counter name.
func (c *Conns) acquire(pl *place, force bool, now time.Time) string {
	s16 := src16(pl.src)
	if pl.kind == KindBlockPage {
		if !force && !pl.shared && c.blockEp[pl.ep] >= c.lim.BlockEndpoint {
			return "block_endpoint"
		}
		switch {
		case force && pl.shared:
			c.blockNode.forceShared(s16)
		case force:
			c.blockNode.force(pl.acct)
		case pl.shared && !c.blockNode.addShared(s16), !pl.shared && !c.blockNode.add(pl.acct):
			return "block_node"
		}
		if !pl.shared {
			c.blockEp[pl.ep]++
		}
		c.srcOpen[pl.src]++
		return ""
	}
	if !force {
		if r := c.capRefusal(pl); r != "" {
			return r
		}
	}
	ex := c.exitPool(pl.exit)
	if force {
		if pl.shared {
			c.node.forceShared(s16)
			ex.forceShared(s16)
		} else {
			c.node.force(pl.acct)
			ex.force(pl.acct)
		}
	} else if pl.shared {
		if !c.node.addShared(s16) {
			return "node_open"
		}
		if !ex.addShared(s16) {
			c.node.subShared(s16)
			return "exit_open"
		}
		// 5.4: the connections of kind 1 opened lately have a shared part too.
		if !c.moving {
			if !c.opened.addShared(s16) {
				c.node.subShared(s16)
				ex.subShared(s16)
				return "opened_rate"
			}
			c.openedQ = append(c.openedQ, openedAt{now.Unix(), s16, true})
		}
	} else {
		if !c.node.add(pl.acct) {
			return "node_open"
		}
		if !ex.add(pl.acct) {
			c.node.sub(pl.acct)
			return "exit_open"
		}
		if !force && !c.moving && !c.opened.add(pl.acct) {
			c.node.sub(pl.acct)
			ex.sub(pl.acct)
			return "opened_rate"
		}
		if !force && !c.moving {
			c.openedQ = append(c.openedQ, openedAt{now.Unix(), pl.acct, false})
		}
	}
	c.entryOpen[pl.entry]++
	if pl.shared {
		c.srcOpen[pl.src]++
	} else {
		c.epOpen[pl.ep]++
		c.epSrcN[epSrc{pl.ep, pl.src}]++
	}
	return ""
}

// release gives a place back. The opened-lately window is not given back: it ages.
func (c *Conns) release(pl *place, _ bool) {
	s16 := src16(pl.src)
	if pl.kind == KindBlockPage {
		if pl.shared {
			c.blockNode.subShared(s16)
		} else {
			c.blockNode.sub(pl.acct)
			dec(c.blockEp, pl.ep)
		}
		decAddr(c.srcOpen, pl.src)
		return
	}
	ex := c.exitPool(pl.exit)
	if pl.shared {
		c.node.subShared(s16)
		ex.subShared(s16)
		decAddr(c.srcOpen, pl.src)
	} else {
		c.node.sub(pl.acct)
		ex.sub(pl.acct)
		dec(c.epOpen, pl.ep)
		k := epSrc{pl.ep, pl.src}
		if c.epSrcN[k]--; c.epSrcN[k] <= 0 {
			delete(c.epSrcN, k)
		}
	}
	if c.entryOpen[pl.entry]--; c.entryOpen[pl.entry] <= 0 {
		delete(c.entryOpen, pl.entry)
	}
	if ex.total == 0 && len(ex.by) == 0 {
		delete(c.exits, pl.exit)
	}
}

func dec(m map[[16]byte]int, k [16]byte) {
	if m[k]--; m[k] <= 0 {
		delete(m, k)
	}
}

func decAddr(m map[netip.Addr]int, k netip.Addr) {
	if m[k]--; m[k] <= 0 {
		delete(m, k)
	}
}

func placeOf(src netip.Addr, h Hit) place {
	pl := place{src: src, entry: entryKey{h.Name, h.EntrySrc}, kind: h.Out.Kind, shared: h.Accounts > 1}
	if len(h.Holders) > 0 {
		pl.ep, pl.acct = h.Holders[0].Endpoint, h.Holders[0].Account
	}
	return pl
}

func (c *Conns) entryCap(h Hit) int { return c.lim.EntryPerEndpoint * min(max(h.Endpoints, 1), 8) }

// Admit charges a new connection that a hit gave a verdict for (kind 1 takes the
// ordered exits of its targets; the first with room is charged and every one with
// room is returned by index, so the verdict lists only those). It returns the
// counter name of the refusal, or "" and the connection.
func (c *Conns) Admit(id uint64, src netip.Addr, h Hit, exits []string, socks string) (*Conn, []int, string) {
	return c.AdmitAt(c.Gen(), id, src, h, exits, socks)
}

// Gen is the generation of the table: it changes at every Rebuild. A verdict reads
// it before it does anything else and admits with AdmitAt, so a lookup that the old
// proxy session began cannot charge, or replace the record of, a connection of the
// new session (ids restart with each proxy run).
func (c *Conns) Gen() uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gen
}

// StaleGen is the reason AdmitAt gives for a lookup of a superseded session.
const StaleGen = "stale_session"

// AdmitAt is Admit for a verdict that began under generation gen; it charges nothing
// when the table was rebuilt since.
func (c *Conns) AdmitAt(gen, id uint64, src netip.Addr, h Hit, exits []string, socks string) (*Conn, []int, string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen {
		c.cnt(StaleGen)
		return nil, nil, StaleGen
	}
	now := c.now()
	// The refusal of 5.7 reads no count, so it comes before any upkeep.
	if c.pageHeld(&h, now) {
		c.cnt("page_held")
		return nil, nil, "page_held"
	}
	// The caps come after what is due: a place that is already free must not refuse a
	// connection.
	c.tickLocked(now)
	pl := placeOf(src, h)
	pl.entryCap = c.entryCap(h)
	var rooms []int
	if h.Out.Kind == KindRedirect {
		for i, e := range exits {
			if p := c.exits[e]; p == nil || p.hasRoom(pl.acct, pl.shared, src16(src)) {
				rooms = append(rooms, i)
			}
		}
		if len(rooms) == 0 {
			// acquire judges the entry, endpoint and source caps before the exit. Do the same here, so
			// the counter names the same cause whether or not an exit also has no room (vector g-027).
			// The node pool comes next in acquire, before the exit pool, so a node share that is used up
			// is node_open even when every exit is also full (SH14N-r2-2, r2-4).
			r := c.capRefusal(&pl)
			if r == "" {
				if c.node.hasRoom(pl.acct, pl.shared, src16(src)) {
					r = "exit_open"
				} else {
					r = "node_open"
				}
			}
			c.cnt(r)
			return nil, nil, r
		}
		pl.exit = exits[rooms[0]]
	}
	if r := c.acquire(&pl, false, now); r != "" {
		c.cnt(r)
		return nil, nil, r
	}
	cn := &Conn{ID: id, Source: src, Name: h.Name, EntrySrc: h.EntrySrc, Out: h.Out, Holders: h.Holders, More: h.More, Down: h.Down,
		Socks: socks, Opened: now, Cleartext: h.Cleartext, pl: pl, charged: true}
	if old := c.byID[id]; old != nil {
		c.dropLocked(old)
	}
	c.byID[id] = cn
	c.indexLocked(cn, now)
	return cn, rooms, ""
}

func (c *Conns) dropLocked(cn *Conn) {
	c.unindexLocked(cn)
	if cn.charged {
		c.release(&cn.pl, false)
		cn.charged = false
	}
	delete(c.byID, cn.ID)
}

// Drop removes a connection that AdmitAt admitted under gen and that gets no verdict. It does
// nothing when the table was rebuilt since, as PlacedAt does.
func (c *Conns) Drop(gen, id uint64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cn := c.byID[id]; cn != nil && gen == c.gen {
		c.dropLocked(cn)
	}
}

// On lists the connections whose current SOCKS target is one of socks.
func (c *Conns) On(socks []string) []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ids []uint64
	for id, cn := range c.byID {
		if slices.Contains(socks, cn.Socks) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// Get returns a copy of a connection.
func (c *Conns) Get(id uint64) (Conn, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	cn := c.byID[id]
	if cn == nil {
		return Conn{}, false
	}
	return *cn, true
}

// Moved says connection id went on to target socks. When left is set the dial it
// left (made at startMS after the open) goes on, so its place stays counted until
// DialHold after its start and the connection takes a new place in the pool of the
// new exit; otherwise that dial has ended and the place only changes exit.
//
// The new place is judged by the caps of 12 like any other (5.5: the pending dials are inside
// the open caps, and a tenant who moves on purpose only fills its own share). When it has no
// room the connection is dropped here and Moved returns true: the caller ends it at the proxy.
// A forced place, which is what a rebuilt table needs, would let a tenant that owns an exit
// which never answers add two places for each admitted connection, past the share rule and the
// exit and node caps.
func (c *Conns) Moved(id uint64, socks string, left bool, startMS uint32) (ended bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.movedLocked(id, socks, left, startMS) != ""
}

// PlacedAt is the first placement of a connection that AdmitAt admitted under gen: it
// does nothing when the table was rebuilt since, because ids restart with each proxy
// run and byID[id] would then be a connection of the new session.
//
// ended is true when the place by the new exit key had no room and the connection was dropped
// here (the exit key moved between AdmitAt and this call): the caller must then give no verdict,
// or the proxy would dial a connection that no cap counts.
func (c *Conns) PlacedAt(gen, id uint64, socks string) (ended bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if gen != c.gen {
		c.cnt(StaleGen)
		return false
	}
	return c.movedLocked(id, socks, false, 0) != ""
}

// movedLocked returns the reason the new place was refused ("" when it was taken), after it has
// dropped the connection.
func (c *Conns) movedLocked(id uint64, socks string, left bool, startMS uint32) string {
	cn := c.byID[id]
	if cn == nil || cn.pl.kind != KindRedirect {
		return ""
	}
	newExit := c.exitKey(socks)
	cn.Socks = socks
	if newExit == cn.pl.exit && !left {
		return ""
	}
	// The move is judged by the caps, so a hold that has ended is given back first, as at
	// an admission.
	now := c.now()
	c.dropHoldsLocked(now)
	if left {
		held := cn.pl
		next := cn.pl
		next.exit = newExit
		c.moving = true
		r := c.acquire(&next, false, now) // the connection's own new place
		c.moving = false
		// The dial that was left goes on whatever happens next, so its place is held either way.
		c.holdLocked(held, now, cn.Opened.Add(time.Duration(startMS)*time.Millisecond).Add(c.lim.DialHold))
		if r != "" {
			cn.charged = false // the hold owns the old place now; the new one was never taken
			c.dropLocked(cn)
			c.cnt("moved_" + r)
			return r
		}
		cn.pl = next
		return ""
	}
	// Same node and account shares, another exit's pool.
	if ex := c.exitPool(newExit); !ex.hasRoom(cn.pl.acct, cn.pl.shared, src16(cn.pl.src)) {
		c.dropLocked(cn)
		c.cnt("moved_exit_open")
		return "exit_open"
	}
	c.moveExit(cn, newExit)
	return ""
}

// Pending is a connection that closed with no byte from its current target.
type Pending struct {
	ID      uint64
	StartMS uint32
}

// Closed gives back the places of closed connections. A pending one keeps its place
// as a hold until DialHold after its dial began.
func (c *Conns) Closed(ids []uint64, pending []Pending) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for _, id := range ids {
		if cn := c.byID[id]; cn != nil {
			c.dropLocked(cn)
		}
	}
	for _, p := range pending {
		cn := c.byID[p.ID]
		if cn == nil {
			continue
		}
		until := cn.Opened.Add(time.Duration(p.StartMS) * time.Millisecond).Add(c.lim.DialHold)
		if cn.charged && cn.pl.kind == KindRedirect && until.After(now) {
			c.holdLocked(cn.pl, now, until)
			cn.charged = false // the hold owns the place now
		}
		c.dropLocked(cn)
	}
}

// OpenItem is one connection of the proxy's `open` list.
type OpenItem struct {
	ID     uint64
	Source netip.Addr
	Socks  string
	Tag    []byte
}

// Rebuild replaces the table with the proxy's list (4.1): each connection is charged
// by its tag, never refused. Holds are forgotten; they end by themselves within
// dial_hold.
func (c *Conns) Rebuild(items []OpenItem) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, cn := range c.byID {
		c.unindexLocked(cn)
		if cn.charged {
			c.release(&cn.pl, false)
		}
	}
	for _, h := range c.holds {
		c.release(&h.pl, false)
	}
	c.holds = nil
	c.gen++
	c.byID = make(map[uint64]*Conn, len(items))
	now := c.now()
	for _, it := range items {
		cn := decodeTag(it.Tag)
		if cn == nil {
			// A tag that does not read holds no holder, so the first judgement ends it.
			cn = &Conn{}
		}
		cn.ID, cn.Source, cn.Socks, cn.Opened = it.ID, it.Source, it.Socks, now
		if cn.Out.Kind != 0 {
			cn.pl.src = it.Source
			cn.pl.entry = entryKey{cn.Name, cn.EntrySrc}
			if cn.Out.Kind == KindRedirect {
				cn.pl.exit = c.exitKey(it.Socks)
			}
			c.acquire(&cn.pl, true, now)
			cn.charged = true
		}
		c.byID[it.ID] = cn
		c.indexLocked(cn, now)
	}
}

// JudgeConns returns the ids of the connections to end (4.6): every holder recorded
// with it has ended, and, with `more`, its (name, source) has no live holder of its
// outcome either. live is Table.Live.
func (c *Conns) JudgeConns(judge Judge, live func(name []byte, src netip.Addr) (Outcome, bool)) []uint64 {
	c.mu.Lock()
	cs := make([]*Conn, 0, len(c.byID))
	for _, cn := range c.byID {
		cs = append(cs, cn)
	}
	c.mu.Unlock()
	var end []uint64
	for _, cn := range cs {
		all := true
		nb := []byte(cn.Name)
		// The holders of a down page connection are those of a Redirect: they are judged, and
		// looked for in the table, as that.
		want := cn.Out
		if cn.Down {
			want.Kind = KindRedirect
		}
		for i := range cn.Holders {
			if !judge(nb, cn.EntrySrc, want, &cn.Holders[i]) {
				all = false
				break
			}
		}
		if all && cn.More {
			if out, ok := live(nb, cn.EntrySrc); ok && out == want {
				all = false
			}
		}
		if all {
			end = append(end, cn.ID)
		}
	}
	sort.Slice(end, func(i, j int) bool { return end[i] < end[j] })
	return end
}

// SocksUsed lists the SOCKS addresses that open connections use.
func (c *Conns) SocksUsed() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	seen := map[string]struct{}{}
	for _, cn := range c.byID {
		if cn.Socks != "" {
			seen[cn.Socks] = struct{}{}
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

// Open counts the open connections of each kind.
func (c *Conns) Open() (kind1, kind2 int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, cn := range c.byID {
		if cn.Out.Kind == KindBlockPage {
			kind2++
		} else {
			kind1++
		}
	}
	return
}

// Held is the number of places kept after a dial (tests and stats).
func (c *Conns) Held() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.holds)
}

// ExitOpen is how many places an exit's pool counts, held dials included.
func (c *Conns) ExitOpen(exit string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	if p := c.exits[exit]; p != nil {
		return p.total
	}
	return 0
}

// NodeOpen is the node pool's count.
func (c *Conns) NodeOpen() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.node.total
}

// ---- the tag (2.1): what a restart of dns needs to rebuild a connection's record

const tagVersion = 1

// Tag encodes the connection for the verdict. It fits MaxTag bytes: holders that
// do not fit are left out and `more` is set, which only makes the end of the
// connection wait for a live holder of its outcome (4.6).
func (c *Conn) Tag(max int) []byte {
	b := []byte{tagVersion, c.Out.Kind, 0, 0}
	var flags byte
	if c.pl.shared {
		flags |= 1
	}
	if c.Out.Dial != "" {
		flags |= 2
	}
	if c.Down {
		flags |= 8
	}
	// A tag without the bit is read as port 443, which only withholds and ends more (5.7).
	if c.Cleartext {
		flags |= 16
	}
	b = append(b, c.pl.ep[:]...)
	b = append(b, c.pl.acct[:]...)
	b = binary.BigEndian.AppendUint16(b, c.Out.Location)
	if c.Out.Kind == KindBlockPage {
		b = append(b, c.Out.Page[:]...)
	}
	b = append(b, byte(len(c.Name)))
	b = append(b, c.Name...)
	es := c.EntrySrc.AsSlice()
	b = append(b, byte(len(es)))
	b = append(b, es...)
	if c.Out.Dial != "" {
		b = append(b, byte(len(c.Out.Dial)))
		b = append(b, c.Out.Dial...)
	}
	n := 0
	more := c.More
	for i := range c.Holders {
		hb := encodeHolder(&c.Holders[i])
		if len(b)+len(hb) > max {
			more = true
			break
		}
		b = append(b, hb...)
		n++
	}
	if more {
		flags |= 4
	}
	b[2], b[3] = flags, byte(n)
	return b
}

func encodeHolder(h *Holder) []byte {
	var f byte
	if h.Open {
		f |= 1
	}
	if h.Client != ([16]byte{}) {
		f |= 2
	}
	if h.Origin != ([16]byte{}) {
		f |= 4
	}
	if h.Claim != ([16]byte{}) {
		f |= 8
	}
	b := []byte{f}
	b = append(b, h.Endpoint[:]...)
	b = append(b, h.Ident[:]...)
	b = append(b, h.Account[:]...)
	if f&2 != 0 {
		b = append(b, h.Client[:]...)
	}
	if f&4 != 0 {
		b = append(b, h.Origin[:]...)
	}
	if f&8 != 0 {
		b = append(b, h.Claim[:]...)
	}
	return b
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) take(n int) []byte {
	if r.bad || n < 0 || len(r.b) < n {
		r.bad = true
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func decodeTag(b []byte) *Conn {
	r := &reader{b: b}
	hd := r.take(4)
	if r.bad || hd[0] != tagVersion || (hd[1] != KindRedirect && hd[1] != KindBlockPage) {
		return nil
	}
	cn := &Conn{}
	cn.Out.Kind = hd[1]
	flags, n := hd[2], int(hd[3])
	cn.pl.kind = cn.Out.Kind
	cn.pl.shared = flags&1 != 0
	copy(cn.pl.ep[:], r.take(16))
	copy(cn.pl.acct[:], r.take(16))
	if l := r.take(2); !r.bad {
		cn.Out.Location = binary.BigEndian.Uint16(l)
	}
	if cn.Out.Kind == KindBlockPage {
		copy(cn.Out.Page[:], r.take(32))
	}
	if l := r.take(1); !r.bad {
		cn.Name = string(r.take(int(l[0])))
	}
	if l := r.take(1); !r.bad {
		if a, ok := netip.AddrFromSlice(r.take(int(l[0]))); ok {
			cn.EntrySrc = a
		} else {
			r.bad = true
		}
	}
	if flags&2 != 0 {
		if l := r.take(1); !r.bad {
			cn.Out.Dial = string(r.take(int(l[0])))
		}
	}
	cn.More = flags&4 != 0
	cn.Down = flags&8 != 0
	cn.Cleartext = flags&16 != 0
	for i := 0; i < n && !r.bad; i++ {
		f := r.take(1)
		if r.bad {
			break
		}
		var h Holder
		copy(h.Endpoint[:], r.take(16))
		copy(h.Ident[:], r.take(16))
		copy(h.Account[:], r.take(16))
		h.Open = f[0]&1 != 0
		if f[0]&2 != 0 {
			copy(h.Client[:], r.take(16))
		}
		if f[0]&4 != 0 {
			copy(h.Origin[:], r.take(16))
		}
		if f[0]&8 != 0 {
			copy(h.Claim[:], r.take(16))
		}
		cn.Holders = append(cn.Holders, h)
	}
	if r.bad {
		return nil
	}
	return cn
}

// Misplaced lists the kind 1 connections that sit on a SOCKS address that now serves another
// location than the one their Grant names (4.6): the admin moved the config, so the connection
// would leave through an exit that is no longer that location's. locOf answers false for an
// address that is no config's (`direct`, a draining address), and those are left alone.
func (c *Conns) Misplaced(locOf func(socks string) (uint32, bool)) []uint64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	var ids []uint64
	for id, cn := range c.byID {
		if cn.Out.Kind != KindRedirect || cn.Socks == "" {
			continue
		}
		if loc, ok := locOf(cn.Socks); ok && loc != uint32(cn.Out.Location) {
			ids = append(ids, id)
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids
}
