package grant

import (
	"net/netip"
	"slices"
	"testing"
	"time"
)

func hit(name []byte, src netip.Addr, out Outcome, hs ...Holder) Hit {
	eps, accts := map[[16]byte]bool{}, map[[16]byte]bool{}
	for _, h := range hs {
		eps[h.Endpoint], accts[h.Account] = true, true
	}
	return Hit{Name: string(name), Out: out, Holders: hs, EntrySrc: src, Endpoints: len(eps), Accounts: len(accts)}
}

func holder(e byte, decided int64) Holder {
	return Holder{Endpoint: ep(e), Account: ep(e), Ident: ep(e), LastDecide: decided}
}

func newConns(c *clock, mod func(*Limits)) (*Conns, map[string]int) {
	lim := DefaultLimits()
	if mod != nil {
		mod(&lim)
	}
	counts := map[string]int{}
	return NewConns(lim, c.now, func(s string) { counts[s]++ }), counts
}

// An entry whose holders are all of one account charges the Endpoint of the newest
// deciding query; an entry of several accounts is shared and charges neither (4.3).
func TestChargeSingleAndShared(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, func(l *Limits) { l.EndpointOpen = 2 })
	single := hit(nameX, srcA, outL1, holder(1, 10), holder(1, 5))
	for i := uint64(1); i <= 2; i++ {
		if _, _, why := cs.Admit(i, srcA, single, []string{"e1"}, "127.0.0.20:20001"); why != "" {
			t.Fatalf("%d: %s", i, why)
		}
	}
	if _, _, why := cs.Admit(3, srcA, single, []string{"e1"}, "127.0.0.20:20001"); why != "endpoint_open" {
		t.Fatalf("the third connection of an Endpoint at its cap: %q", why)
	}
	// A shared entry of A and B is charged to neither Endpoint, so A at its cap does
	// not stop B's device and B's does not use A's room.
	shared := hit(nameX, srcA, outL1, holder(1, 10), holder(2, 9))
	if shared.Accounts != 2 {
		t.Fatal("test setup")
	}
	for i := uint64(10); i < 14; i++ {
		if _, _, why := cs.Admit(i, srcA, shared, []string{"e1"}, "127.0.0.20:20001"); why != "" {
			t.Fatalf("shared %d: %s", i, why)
		}
	}
	if cs.epOpen[ep(1)] != 2 || cs.epOpen[ep(2)] != 0 {
		t.Fatalf("a shared connection was charged to an Endpoint: %v", cs.epOpen)
	}
	// Closing releases.
	cs.Closed([]uint64{1, 2}, nil)
	if _, _, why := cs.Admit(20, srcA, single, []string{"e1"}, "127.0.0.20:20001"); why != "" {
		t.Fatal(why)
	}
}

func TestEntryCapAndExitRoom(t *testing.T) {
	c := newClock()
	cs, counts := newConns(c, func(l *Limits) { l.EntryPerEndpoint = 2; l.ExitOpen = 30 })
	h := hit(nameX, srcA, outL1, holder(1, 1))
	cs.Admit(1, srcA, h, []string{"e1"}, "s")
	cs.Admit(2, srcA, h, []string{"e1"}, "s")
	if _, _, why := cs.Admit(3, srcA, h, []string{"e1"}, "s"); why != "entry_open" {
		t.Fatalf("%q", why)
	}
	// Another name is another entry; the exit's share rule (a ninth of 30) now bites.
	n := 0
	for i := 0; i < 20; i++ {
		nm := []byte{1, byte('a' + i), 0}
		if _, _, why := cs.Admit(uint64(100+i), srcA, hit(nm, srcA, outL1, holder(1, 1)), []string{"e1"}, "s"); why == "" {
			n++
		}
	}
	if n > 3 {
		t.Fatalf("one account took %d places of an exit of 30", n)
	}
	if counts["exit_open"] == 0 {
		t.Fatalf("the refusals are counted by reason: %v", counts)
	}
	// The exit has no room for this account now, and the first entry is still full: the refusal
	// names the entry, as acquire does and as the grants vector g-027 expects.
	if _, _, why := cs.Admit(4, srcA, h, []string{"e1"}, "s"); why != "entry_open" {
		t.Fatalf("a full entry beside a full exit is refused for %q, want entry_open", why)
	}
	// An exit with no room is skipped in the target list, the next one is charged.
	cn, rooms, why := cs.Admit(900, srcA, hit([]byte{1, 'z', 0}, srcA, outL1, holder(1, 1)), []string{"e1", "e2"}, "s")
	if why != "" || len(rooms) != 1 || rooms[0] != 1 || cn.pl.exit != "e2" {
		t.Fatalf("%v %v %q", rooms, cn, why)
	}
}

// When the endpoint's cap is reached and the exit has no room for the account either, the
// refusal names the endpoint, the first cap acquire judges, not the exit (SH14N-r1-1, r1-2).
func TestEndpointCapBesideFullExitIsCountedAsEndpoint(t *testing.T) {
	c := newClock()
	// A ninth of 30 gives one account four places of the exit; the endpoint's cap is the same four.
	cs, _ := newConns(c, func(l *Limits) { l.EndpointOpen = 4; l.ExitOpen = 30 })
	for i := 0; i < 4; i++ {
		nm := []byte{1, byte('a' + i), 0}
		if _, _, why := cs.Admit(uint64(1+i), srcA, hit(nm, srcA, outL1, holder(1, 1)), []string{"e1"}, "s"); why != "" {
			t.Fatalf("place %d: %q", i, why)
		}
	}
	if _, _, why := cs.Admit(10, srcA, hit([]byte{1, 'z', 0}, srcA, outL1, holder(1, 1)), []string{"e1"}, "s"); why != "endpoint_open" {
		t.Fatalf("a full endpoint beside a full exit is refused for %q, want endpoint_open", why)
	}
}

// A close with no byte from the target keeps the place counted until dial_hold after
// the dial began; a move on silence keeps the left dial's place and charges the new
// exit (5.5).
func TestDialHold(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	cs.SetExits(map[string]string{"s1": "e1", "s2": "e2"})
	h := hit(nameX, srcA, outL1, holder(1, 1))
	cs.Admit(1, srcA, h, []string{"e1", "e2"}, "s1")
	cs.Moved(1, "s2", true, 0) // after 5 s of silence; the dial of s1 started at 0
	if cs.Held() != 1 {
		t.Fatalf("the left dial must be held: %d", cs.Held())
	}
	if cs.ExitOpen("e1") != 1 || cs.ExitOpen("e2") != 1 {
		t.Fatalf("the old exit keeps the place of the dial that goes on, the new one is charged: %d %d", cs.ExitOpen("e1"), cs.ExitOpen("e2"))
	}
	// The connection closes with no byte from s2, whose dial began 5 s after the open.
	cs.Closed(nil, []Pending{{ID: 1, StartMS: 5000}})
	c.advance(DefaultLimits().DialHold - time.Second)
	cs.Tick()
	if cs.ExitOpen("e1") != 1 || cs.Held() != 2 {
		t.Fatalf("both dials are held until their own 90 s: e1=%d held=%d", cs.ExitOpen("e1"), cs.Held())
	}
	c.advance(time.Second)
	cs.Tick()
	if cs.ExitOpen("e2") != 1 || cs.ExitOpen("e1") != 0 {
		t.Fatalf("the first dial (start 0) is released at 90 s, the second (start 5 s) at 95 s: e1=%d e2=%d", cs.ExitOpen("e1"), cs.ExitOpen("e2"))
	}
	c.advance(5 * time.Second)
	cs.Tick()
	if cs.ExitOpen("e1") != 0 || cs.ExitOpen("e2") != 0 || cs.Held() != 0 || cs.NodeOpen() != 0 {
		t.Fatalf("holds must end: e1=%d e2=%d held=%d node=%d", cs.ExitOpen("e1"), cs.ExitOpen("e2"), cs.Held(), cs.NodeOpen())
	}
	// A close after a byte frees at once.
	if _, _, why := cs.Admit(2, srcA, hit(nameX, srcA, outL1, holder(3, 1)), []string{"e1"}, "s1"); why != "" {
		t.Fatal(why)
	}
	cs.Closed([]uint64{2}, nil)
	if cs.NodeOpen() != 0 || cs.Held() != 0 {
		t.Fatal("a closed connection kept a place")
	}
	// A move after a reset holds nothing: only the exit's pool changes.
	cs.Admit(3, srcA, h, []string{"e1", "e2"}, "s1")
	cs.Moved(3, "s2", false, 0)
	if cs.Held() != 0 || cs.ExitOpen("e1") != 0 || cs.ExitOpen("e2") != 1 {
		t.Fatalf("held=%d e1=%d e2=%d", cs.Held(), cs.ExitOpen("e1"), cs.ExitOpen("e2"))
	}
}

// 4.6: a connection ends when every holder recorded with it has ended, and with
// `more` only when its (name, source) has no live holder of its outcome either; one
// restored from a tag judges the same.
func TestJudgeConnsAndTag(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	tb := tbl(c)
	put(tb, 1, outL1, false)
	hs := []Holder{holder(1, 3), holder(2, 2)}
	h := hit(nameX, srcA, outL1, hs...)
	h.More = true
	cs.Admit(1, srcA, h, []string{"e1"}, "s1")
	endAll := func(_ []byte, _ netip.Addr, _ Outcome, _ *Holder) bool { return true }
	if got := cs.JudgeConns(endAll, tb.Live); len(got) != 0 {
		t.Fatalf("with `more` a live holder of its outcome keeps it: %v", got)
	}
	tb.Sweep(endAll)
	if got := cs.JudgeConns(endAll, tb.Live); len(got) != 1 || got[0] != 1 {
		t.Fatalf("%v", got)
	}
	only1 := func(_ []byte, _ netip.Addr, _ Outcome, h *Holder) bool { return h.Endpoint == ep(1) }
	if got := cs.JudgeConns(only1, tb.Live); len(got) != 0 {
		t.Fatal("one holder is still alive: nine Endpoints, eight end, B stays")
	}

	// A restart of dns: the table is rebuilt from the proxy's list and the tags.
	cn, _ := cs.Get(1)
	tag := cn.Tag(1024)
	if len(tag) > 1024 {
		t.Fatalf("tag %d bytes", len(tag))
	}
	cs2, _ := newConns(c, nil)
	cs2.Rebuild([]OpenItem{{ID: 7, Source: srcA, Socks: "s1", Tag: tag}, {ID: 8, Source: srcA, Socks: "s1", Tag: []byte("junk")}})
	none := func([]byte, netip.Addr) (Outcome, bool) { return Outcome{}, false }
	if got := cs2.JudgeConns(endAll, none); len(got) != 2 {
		t.Fatalf("a rebuilt connection and one with an unreadable tag both end with their holders: %v", got)
	}
	if got := cs2.JudgeConns(only1, none); len(got) != 1 || got[0] != 8 {
		t.Fatalf("holder 2 is alive in the rebuilt record: %v", got)
	}
	if cs2.NodeOpen() != 1 {
		t.Fatalf("the rebuilt connection keeps its charge: %d", cs2.NodeOpen())
	}
}

func TestTagFitsAndTrims(t *testing.T) {
	var hs []Holder
	for i := 0; i < 8; i++ {
		h := holder(byte(i+1), int64(i))
		h.Client, h.Origin, h.Claim = ep(0xc1), ep(0xc2), ep(0xc3)
		hs = append(hs, h)
	}
	long := make([]byte, 0, 255)
	for len(long) < 200 {
		long = append(long, 60)
		for i := 0; i < 60; i++ {
			long = append(long, 'a')
		}
	}
	long = append(long, 0)
	cn := &Conn{Name: string(long), EntrySrc: srcA, Out: Outcome{Kind: KindRedirect, Dial: string(long)}, Holders: hs}
	tag := cn.Tag(1024)
	if len(tag) > 1024 {
		t.Fatalf("%d", len(tag))
	}
	back := decodeTag(tag)
	if back == nil || len(back.Holders) == 0 {
		t.Fatalf("%+v", back)
	}
	if len(back.Holders) < 8 && !back.More {
		t.Fatal("holders left out must set more")
	}
}

func TestFwdQueueServesAccountsInTurn(t *testing.T) {
	q := NewFwdQueue(DefaultLimits())
	now := time.Now()
	mk := func(a byte, i byte, isNew bool) *FwdItem {
		return &FwdItem{ID: [16]byte{a, i}, Account: ep(a), New: isNew}
	}
	for i := byte(0); i < 5; i++ {
		q.Offer(mk(1, i, false)) // a flood from account 1
	}
	q.Offer(mk(2, 0, true))
	q.Offer(mk(1, 9, true))
	var order []byte
	for len(order) < 4 {
		it, ok := q.Next(now)
		if !ok {
			break
		}
		order = append(order, it.Account[0])
	}
	has2 := false
	for _, a := range order[:2] {
		has2 = has2 || a == 2
	}
	if !has2 {
		t.Fatalf("account 2's first Grant must not wait behind account 1's flood: %v", order)
	}
	if it, _ := q.Answer([16]byte{2, 0}); it == nil {
		t.Fatal("answer")
	}
	// The unanswered limit stops the sender.
	lim := DefaultLimits()
	lim.ForwardUnanswered = 2
	q2 := NewFwdQueue(lim)
	for i := byte(0); i < 4; i++ {
		q2.Offer(mk(3, i, false))
	}
	q2.Next(now)
	q2.Next(now)
	if _, ok := q2.Next(now); ok {
		t.Fatal("over the unanswered limit")
	}
	if got := q2.Expire(now.Add(time.Minute), 15*time.Second); len(got) != 2 {
		t.Fatalf("%d expired", len(got))
	}
}

// A shared kind 1 connection counts in the shared part of the opened-lately window
// (5.4) and ages out of it with the others.
func TestSharedConnectionsCountInOpenedWindow(t *testing.T) {
	c := newClock()
	cs, counts := newConns(c, func(l *Limits) { l.OpenedLast30s = 16 })
	shared := hit(nameX, srcA, outL1, holder(1, 10), holder(2, 9))
	n := 0
	for i := uint64(1); i <= 40; i++ {
		if _, _, why := cs.Admit(i, srcA, shared, []string{"e1"}, "127.0.0.20:20001"); why == "" {
			n++
		}
	}
	if n == 40 || counts["opened_rate"] == 0 {
		t.Fatalf("the window never limited shared connections: %d admitted, %v", n, counts)
	}
	c.advance(31 * time.Second)
	cs.Tick()
	if _, _, why := cs.Admit(100, srcA, shared, []string{"e1"}, "127.0.0.20:20001"); why != "" {
		t.Fatalf("the window must age: %s", why)
	}
}

// A connection rebuilt before the agent's list reached dns moves to its real exit
// when the list comes.
func TestSetExitsRekeysRebuiltConnections(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	cn := &Conn{Name: string(nameX), EntrySrc: srcA, Out: outL1, Holders: []Holder{holder(1, 1)}}
	cn.Holders = append([]Holder(nil), cn.Holders...)
	tag := (&Conn{Name: string(nameX), EntrySrc: srcA, Out: outL1, Holders: cn.Holders, pl: place{ep: ep(1), acct: ep(1), kind: KindRedirect}}).Tag(1024)
	cs.Rebuild([]OpenItem{{ID: 1, Source: srcA, Socks: "127.0.0.20:20001", Tag: tag}})
	if cs.ExitOpen("x:127.0.0.20:20001") != 1 {
		t.Fatal("setup: the rebuilt connection must be charged to its own address key")
	}
	cs.SetExits(map[string]string{"127.0.0.20:20001": "e1"})
	if cs.ExitOpen("e1") != 1 || cs.ExitOpen("x:127.0.0.20:20001") != 0 {
		t.Fatalf("the connection must count in the real exit: e1=%d x=%d", cs.ExitOpen("e1"), cs.ExitOpen("x:127.0.0.20:20001"))
	}
	cs.Closed([]uint64{1}, nil)
	if cs.ExitOpen("e1") != 0 || cs.NodeOpen() != 0 {
		t.Fatal("close must give the place back from the new exit")
	}
}

// A verdict that began before a rebuild charges nothing and replaces nothing.
func TestAdmitAtRefusesAStaleGeneration(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	gen := cs.Gen()
	live := hit(nameX, srcA, outL1, holder(1, 10))
	if _, _, why := cs.AdmitAt(gen, 7, srcA, live, []string{"e1"}, "127.0.0.20:20001"); why != "" {
		t.Fatal(why)
	}
	tag := (&Conn{Name: string(nameX), EntrySrc: srcA, Out: outL1, Holders: live.Holders, pl: place{ep: ep(1), acct: ep(1), kind: KindRedirect}}).Tag(1024)
	cs.Rebuild([]OpenItem{{ID: 7, Source: srcA, Socks: "127.0.0.20:20001", Tag: tag}})
	before := cs.NodeOpen()
	if _, _, why := cs.AdmitAt(gen, 7, srcA, live, []string{"e1"}, "127.0.0.20:20001"); why != StaleGen {
		t.Fatalf("a lookup of the old session must be refused: %q", why)
	}
	if cs.NodeOpen() != before {
		t.Fatal("a stale verdict charged the rebuilt table")
	}
	if _, _, why := cs.AdmitAt(cs.Gen(), 8, srcA, live, []string{"e1"}, "127.0.0.20:20001"); why != "" {
		t.Fatalf("a lookup of the new session must admit: %s", why)
	}
}

// G-NG2-12: a move to the next target takes its new place under the caps of 12, so a tenant whose
// exits never answer cannot hold more than its share of the node or of an exit by moving. A move
// that finds no room ends the connection, and a move is not a new open for the window of 5.4.
func TestMoveTakesItsPlaceUnderTheCaps(t *testing.T) {
	c := newClock()
	cs, counts := newConns(c, func(l *Limits) { l.NodeOpen = 30; l.ExitOpen = 30 })
	cs.SetExits(map[string]string{"s1": "e1", "s2": "e2"})
	var ids []uint64
	for i := 0; i < 20; i++ {
		nm := []byte{1, byte('a' + i), 0}
		id := uint64(i + 1)
		if _, _, why := cs.Admit(id, srcA, hit(nm, srcA, outL1, holder(1, 1)), []string{"e1", "e2"}, "s1"); why == "" {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 || len(ids) > 4 {
		t.Fatalf("setup: %d admitted", len(ids))
	}
	openedBefore := cs.opened.total
	var ended int
	for _, id := range ids {
		if cs.Moved(id, "s2", true, 0) {
			ended++
		}
	}
	// The share rule bounds the account at the node: its places, held ones included, stay a
	// small part of 30, where forcing them would have doubled the count.
	if got := cs.NodeOpen(); got > 9 || got >= 2*len(ids) && ended == 0 {
		t.Fatalf("a move forced its place: node=%d admitted=%d ended=%d", got, len(ids), ended)
	}
	if cs.opened.total != openedBefore {
		t.Fatalf("a move counted as a new open: %d -> %d", openedBefore, cs.opened.total)
	}
	// Enough moves of one account must refuse somewhere, and a refusal drops the connection.
	if ended > 0 {
		if _, ok := cs.Get(ids[len(ids)-1]); ok && counts["moved_node_open"]+counts["moved_exit_open"] == 0 {
			t.Fatalf("an ended connection stayed in the table")
		}
	}
}

// The held place of a dial that was left stays even when the new place is refused, and a move
// without `left` into an exit with no room drops the connection.
func TestMoveRefusedKeepsTheHoldAndDrops(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, func(l *Limits) { l.NodeOpen = 100; l.ExitOpen = 6 })
	cs.SetExits(map[string]string{"s1": "e1", "s2": "e2"})
	// Fill e2 with one place each of other accounts, so the exit is at its cap.
	for a := byte(2); a < 14; a++ {
		nm := []byte{2, a, 0}
		cs.Admit(uint64(500+int(a)), srcA, hit(nm, srcA, outL1, holder(a, 1)), []string{"e2"}, "s2")
	}
	h := hit(nameX, srcA, outL1, holder(1, 1))
	if _, _, why := cs.Admit(1, srcA, h, []string{"e1"}, "s1"); why != "" {
		t.Fatal(why)
	}
	if _, _, why := cs.Admit(2, srcA, hit(nameX, srcA, outL1, holder(3, 1)), []string{"e1"}, "s1"); why != "" {
		t.Fatal(why)
	}
	nodeBefore := cs.NodeOpen()
	if !cs.Moved(1, "s2", true, 0) {
		t.Fatal("e2 still had room for account 1")
	}
	if cs.Held() != 1 || cs.NodeOpen() != nodeBefore {
		t.Fatalf("the left dial's place must be held and nothing new taken: held=%d node=%d was %d", cs.Held(), cs.NodeOpen(), nodeBefore)
	}
	if _, ok := cs.Get(1); ok {
		t.Fatal("the refused connection stayed")
	}
	if !cs.Moved(2, "s2", false, 0) {
		t.Fatal("e2 still had room for a move without left")
	}
	if _, ok := cs.Get(2); ok {
		t.Fatal("the refused connection stayed")
	}
}

// G-NG3-16: a kind 1 connection on an address that now serves another location is misplaced; an
// address that is no config's (`direct`) and a connection of the right location are left alone.
func TestMisplacedFindsConnectionsOfAMovedConfig(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	cs.SetExits(map[string]string{"s1": "e1", "d": "direct"})
	cs.Admit(1, srcA, hit(nameX, srcA, outL1, holder(1, 1)), []string{"e1"}, "s1")
	cs.Admit(2, srcA, hit([]byte{1, 'q', 0}, srcA, outL1, holder(2, 1)), []string{"direct"}, "d")
	loc := map[string]uint32{"s1": uint32(outL1.Location)}
	if ids := cs.Misplaced(func(s string) (uint32, bool) { l, ok := loc[s]; return l, ok }); len(ids) != 0 {
		t.Fatalf("nothing moved: %v", ids)
	}
	loc["s1"] = 9
	ids := cs.Misplaced(func(s string) (uint32, bool) { l, ok := loc[s]; return l, ok })
	if len(ids) != 1 || ids[0] != 1 {
		t.Fatalf("the connection of the moved config: %v", ids)
	}
}

// G-NG1-6: a first placement that finds no room in the pool of a moved exit key drops the
// connection and says so, so the caller gives no verdict for a connection no cap counts.
func TestPlacedAtReportsADroppedConnection(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, func(l *Limits) { l.NodeOpen = 100; l.ExitOpen = 6 })
	cs.SetExits(map[string]string{"s1": "e1", "s2": "e2"})
	for a := byte(2); a < 14; a++ { // e2 is at its cap
		nm := []byte{2, a, 0}
		cs.Admit(uint64(500+int(a)), srcA, hit(nm, srcA, outL1, holder(a, 1)), []string{"e2"}, "s2")
	}
	gen := cs.Gen()
	if _, _, why := cs.AdmitAt(gen, 1, srcA, hit(nameX, srcA, outL1, holder(1, 1)), []string{"e1"}, "s1"); why != "" {
		t.Fatal(why)
	}
	// The exit key of the address moved while the lookup waited.
	cs.SetExits(map[string]string{"s1": "e2", "s2": "e2"})
	before := cs.NodeOpen()
	if !cs.PlacedAt(gen, 1, "s1") {
		t.Fatal("the full pool of the new exit did not end the connection")
	}
	if _, ok := cs.Get(1); ok || cs.NodeOpen() != before-1 {
		t.Fatalf("the dropped connection kept a place: node=%d was %d", cs.NodeOpen(), before)
	}
	// A placement that takes its place, and a stale one, end nothing.
	if _, _, why := cs.AdmitAt(gen, 2, srcA, hit(nameX, srcA, outL1, holder(3, 1)), []string{"e1"}, "s1"); why != "" {
		t.Fatal(why)
	}
	if cs.PlacedAt(gen+1, 2, "s1") {
		t.Fatal("a stale generation ended a connection")
	}
}

// The shared part of a pool is at most half of it, and in it a source gets one more
// only while it holds less than an eighth of what is free (5.4), the same rule as for
// an account. Two accounts' entry from one carrier address therefore cannot take the
// shared half from the entries of other sources. The reference model of
// shared/vectors counts the shared part bare, so the vector g-027 pins this
// difference (vectors_test.go); this test holds the node to the spec.
func TestSharedConnectionOfOneSourceFollowsTheShareRule(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, func(l *Limits) { l.NodeOpen, l.ExitOpen = 80, 80 })
	shared := hit(nameX, srcA, outL1, holder(1, 10), holder(2, 9))
	if shared.Accounts != 2 {
		t.Fatal("test setup")
	}
	// Half of 80 is 40, and a source with n places gets one more while n*8 < 40-n: the
	// places n=0 to 4 are given (4*8=32 < 36) and the sixth is not (5*8=40 >= 35).
	var admitted int
	for i := uint64(1); i <= 10; i++ {
		_, _, why := cs.Admit(i, srcA, shared, []string{"e1"}, "127.0.0.20:20001")
		if why != "" {
			// The node pool and the exit pool have the same room here; acquire asks the node
			// pool first and names it (SH14N-r2-2), so a used-up share reads node_open.
			if why != "node_open" {
				t.Fatalf("refused for %q, want node_open", why)
			}
			break
		}
		admitted++
	}
	if admitted != 5 {
		t.Fatalf("one source got %d shared places, want 5", admitted)
	}
	// Another source's entry still finds room in the same shared half.
	srcB := netip.MustParseAddr("192.0.2.11")
	other := hit(nameX, srcB, outL1, holder(1, 10), holder(2, 9))
	if _, _, why := cs.Admit(100, srcB, other, []string{"e1"}, "127.0.0.20:20001"); why != "" {
		t.Fatalf("a second source in the shared half: %s", why)
	}
}

// When the node's share of an account is used up and the exit's share is too, acquire names the node
// pool first, so the counter must say node_open and not exit_open (SH14N-r2-2, r2-4).
func TestNodeShareBesideFullExitIsCountedAsNode(t *testing.T) {
	c := newClock()
	cs, counts := newConns(c, func(l *Limits) { l.NodeOpen = 30; l.ExitOpen = 30 })
	for i := 0; i < 4; i++ {
		nm := []byte{1, byte('a' + i), 0}
		if _, _, why := cs.Admit(uint64(1+i), srcA, hit(nm, srcA, outL1, holder(1, 1)), []string{"e1"}, "s"); why != "" {
			t.Fatalf("place %d: %q", i, why)
		}
	}
	if _, _, why := cs.Admit(10, srcA, hit([]byte{1, 'z', 0}, srcA, outL1, holder(1, 1)), []string{"e1"}, "s"); why != "node_open" {
		t.Fatalf("a used-up node share beside a full exit is refused for %q, want node_open", why)
	}
	if counts["node_open"] != 1 || counts["exit_open"] != 0 {
		t.Fatalf("counters: %v", counts)
	}
}

// A location that is down makes every account that uses it offer once a minute. Those offers
// (Later) must not take the places or the sending rate of another tenant's Grant for a location
// that works. It fails when a Later item finds a place in a queue that is half full, and when one
// is sent while an ordinary forward waits.
func TestLaterForwardsGiveWayToOtherAccounts(t *testing.T) {
	lim := DefaultLimits()
	lim.ForwardQueue = 64
	q := NewFwdQueue(lim)
	accepted := 0
	for i := byte(1); i <= 200; i++ {
		if q.Offer(&FwdItem{ID: [16]byte{1, i}, Account: ep(i), Ask: true, Later: true}) {
			accepted++
		}
	}
	if accepted != 32 {
		t.Fatalf("%d asks of many accounts found a place in a queue of 64", accepted)
	}
	renewal := &FwdItem{ID: [16]byte{2, 1}, Account: ep(250)}
	first := &FwdItem{ID: [16]byte{2, 2}, Account: ep(251), New: true}
	if !q.Offer(renewal) || !q.Offer(first) {
		t.Fatal("asks left no place for another account's Grant")
	}
	now := time.Now()
	var order []byte
	for range 4 {
		it, ok := q.Next(now)
		if !ok {
			t.Fatal("the queue stopped")
		}
		order = append(order, it.Account[0])
	}
	if want := []byte{250, 251, 1, 2}; !slices.Equal(order, want) {
		t.Fatalf("order %v, want %v", order, want)
	}
	if queued, pending := q.Len(); queued != 30 || pending != 4 {
		t.Fatalf("%d queued, %d pending", queued, pending)
	}
}

// A connection that got our page for a down location (6.5) is a block page to the caps and the
// proxy, but its holders and its entry are those of a Redirect. It fails when JudgeConns looks for
// the block page among the live entries (with `more` the connection then ends although an older
// holder of the Redirect lives), when the holders are judged as a page's, and when the tag forgets
// which kind of page it is.
func TestADownPageIsKeptByALiveHolderOfItsRedirect(t *testing.T) {
	c := newClock()
	cs, _ := newConns(c, nil)
	tb := tbl(c)
	put(tb, 1, outL1, false)
	put(tb, 9, outL1, true) // another tenant, not recorded with the connection
	h := hit(nameX, srcA, outL1, holder(2, 2))
	h.More = true
	h.Out.Kind, h.Down = KindBlockPage, true // what downVerdict admits
	cn, _, why := cs.Admit(1, srcA, h, nil, "")
	if why != "" {
		t.Fatal(why)
	}
	recorded := func(_ []byte, _ netip.Addr, out Outcome, h *Holder) bool {
		if out.Kind != KindRedirect {
			t.Errorf("a holder of a Redirect judged as kind %d", out.Kind)
		}
		return h.Endpoint == ep(2)
	}
	restarted, _ := newConns(c, nil)
	restarted.Rebuild([]OpenItem{{ID: 1, Source: srcA, Tag: cn.Tag(1024)}})
	for label, conns := range map[string]*Conns{"admitted": cs, "rebuilt from its tag": restarted} {
		if got := conns.JudgeConns(recorded, tb.Live); len(got) != 0 {
			t.Errorf("%s: a live holder of its Redirect keeps the page: %v", label, got)
		}
		if k1, k2 := conns.Open(); k1 != 0 || k2 != 1 {
			t.Errorf("%s: a down page counts as a page: %d %d", label, k1, k2)
		}
	}
	none := func([]byte, netip.Addr) (Outcome, bool) { return Outcome{}, false }
	if got := cs.JudgeConns(recorded, none); len(got) != 1 {
		t.Fatalf("no live holder: %v", got)
	}
}

// 4.5: the classes and the new-before-old rule must not let a newer forward of a holder leave
// before an older one, since the receiver takes the later arrival for the newer decision. It
// fails when both stay queued, when the replaced forward's waiter is forgotten, when a
// replacement loses the urgency of the one it replaces, and when another tenant's forward for
// the same name and source is taken for the same holder.
func TestAForwardTakesThePlaceOfAnOlderOneOfItsHolder(t *testing.T) {
	now := time.Now()
	mk := func(id, acct, e byte) *FwdItem {
		return &FwdItem{ID: ep(id), Account: ep(acct), Endpoint: ep(e), Name: nameX, Src: srcA, Done: make(chan struct{})}
	}
	drain := func(q *FwdQueue) (ids []byte, items []*FwdItem) {
		for {
			it, ok := q.Next(now)
			if !ok {
				return ids, items
			}
			ids, items = append(ids, it.ID[0]), append(items, it)
		}
	}

	// An ask that gives way, then the holder's new outcome: only the second leaves.
	q := NewFwdQueue(DefaultLimits())
	ask := mk(1, 1, 1)
	ask.Ask, ask.Later = true, true
	other := mk(2, 2, 2) // another tenant's holder of the same name and source
	other.Later = true
	newer := mk(3, 1, 1)
	newer.New = true
	for _, it := range []*FwdItem{ask, other, newer} {
		if !q.Offer(it) {
			t.Fatal("setup")
		}
	}
	ids, items := drain(q)
	if !slices.Equal(ids, []byte{3, 2}) {
		t.Fatalf("sent %v, want the newer forward and the other tenant's", ids)
	}
	if got := items[0].Replaced; len(got) != 1 || got[0] != ask.Done {
		t.Fatalf("the waiter of the replaced forward is lost: %d", len(got))
	}

	// A plain forward replaced by an ask stays a plain forward in the first class, in a queue
	// with no room for another item.
	lim := DefaultLimits()
	lim.ForwardQueue = 2
	q = NewFwdQueue(lim)
	plain := mk(1, 1, 1)
	later := mk(2, 2, 2)
	later.Later = true
	if !q.Offer(later) || !q.Offer(plain) {
		t.Fatal("setup")
	}
	again := mk(3, 1, 1)
	again.Ask, again.Later = true, true
	if !q.Offer(again) {
		t.Fatal("a replacement needs no new place")
	}
	if queued, _ := q.Len(); queued != 2 {
		t.Fatalf("%d queued", queued)
	}
	if again.Ask || again.Later {
		t.Fatalf("the replacement lost the urgency of the forward: ask %v later %v", again.Ask, again.Later)
	}
	if ids, _ := drain(q); !slices.Equal(ids, []byte{3, 2}) {
		t.Fatalf("sent %v", ids)
	}

	// The same class and lane: the place in line is kept. An account that leaves a ring in
	// the middle of a round does not make another lose its turn.
	q = NewFwdQueue(DefaultLimits())
	for _, it := range []*FwdItem{mk(1, 1, 1), mk(2, 1, 2), mk(3, 2, 3), mk(4, 3, 4)} {
		it.Later = true
		q.Offer(it)
	}
	if it, ok := q.Next(now); !ok || it.ID != ep(1) {
		t.Fatal("setup")
	}
	up := mk(5, 1, 2) // the last of account 1, moved to the first class
	up.New = true
	q.Offer(up)
	q.Offer(&FwdItem{ID: ep(6), Account: ep(3), Endpoint: ep(4), Name: nameX, Src: srcA, Later: true})
	if ids, _ := drain(q); !slices.Equal(ids, []byte{5, 3, 6}) {
		t.Fatalf("sent %v, want 5 3 6", ids)
	}
}

// An edit from one location to another replaces the entry's outcome and ends nothing (4.2,
// 15.1): an open connection stays on the exit it was dialled through. Mutant:
// grants-replacement-ends-the-connections.
func TestAReplacedOutcomeEndsNoOpenConnection(t *testing.T) {
	tb := NewTable(DefaultLimits(), nil)
	c := NewConns(DefaultLimits(), nil, nil)
	name, src := []byte("\x04site\x03com\x00"), netip.MustParseAddr("192.0.2.7")
	put := func(loc uint16) {
		res := tb.Put(&PutReq{Name: name, Source: src, Validated: true, Out: Outcome{Kind: KindRedirect, Location: loc},
			Holder: Holder{Endpoint: [16]byte{1}, Account: [16]byte{2}}})
		if res.Verdict != Ok || res.Out.Location != loc {
			t.Fatalf("put %d: %+v", loc, res)
		}
	}
	put(5)
	h, ok := tb.Lookup(src, 0, name, WidthExact)
	if !ok {
		t.Fatal("no Grant")
	}
	if _, _, why := c.Admit(1, src, h, []string{"e5"}, "s5"); why != "" {
		t.Fatal(why)
	}
	put(6)
	if ids := c.JudgeConns(func([]byte, netip.Addr, Outcome, *Holder) bool { return false }, tb.Live); len(ids) != 0 {
		t.Fatalf("the open connection is ended by the edit: %v", ids)
	}
}
