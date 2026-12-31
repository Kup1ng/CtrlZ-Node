package grant

import "testing"

var (
	peerB, peerC = ep(0xb0), ep(0xc0)
	runOne       = ep(0x11)
	runTwo       = ep(0x22)
)

// accountPut is a validated Put of account e for outL1 that joins any live outcome. down says an
// answer for the location rests on the peer's copy alone.
func accountPut(e byte, down bool) *PutReq {
	return &PutReq{Name: nameX, Source: srcA, Out: outL1, Validated: true, Joins: yes, Privileged: true,
		Holder:  Holder{Endpoint: ep(e), Account: ep(e), Ident: ep(e)},
		Confirm: func(uint16) bool { return down }}
}

// twoAccepted is a table paired with peerB at run runOne whose peer has accepted the holders of two
// accounts.
func twoAccepted(t *testing.T) (*Table, Holder, Holder) {
	t.Helper()
	c := newClock()
	tb := tbl(c)
	tb.Pair(peerB)
	tb.PeerRun(peerB, runOne)
	var out [2]Holder
	for i := range out {
		e := byte(i + 1)
		r := tb.Put(accountPut(e, false))
		if !r.Offer {
			t.Fatalf("a new holder of %d is not offered: %+v", e, r)
		}
		tb.Sent(nameX, srcA, ep(e), [16]byte{}, "accepted")
		out[i] = r.Holder
		tb.Reload(nameX, srcA, &out[i])
		if !tb.PeerHolds(&out[i]) {
			t.Fatalf("holder %d is not held after the peer accepted: %+v", e, out[i])
		}
	}
	return tb, out[0], out[1]
}

// A new run of the peer's dns is an empty memory: what two accounts learnt from the old one counts
// for nothing, each is offered at its own next query and as a new holder, and nothing walks the
// table. It fails when PeerHolds does not compare the epoch, when a query does not, and when the
// move resets every holder at once.
func TestANewRunOfThePeerMakesAHolderNewAgain(t *testing.T) {
	tb, one, two := twoAccepted(t)

	tb.PeerRun(peerB, runOne)
	if r := tb.Put(accountPut(1, false)); r.Offer || !tb.PeerHolds(&r.Holder) {
		t.Fatalf("the same run told again moved the epoch: %+v", r)
	}

	tb.PeerRun(peerB, runTwo)
	for i, h := range []Holder{one, two} {
		if tb.PeerHolds(&h) {
			t.Fatalf("account %d: an acceptance of the peer's old run is still believed", i+1)
		}
	}
	r := tb.Put(accountPut(1, false))
	if !r.Offer || r.Ask || r.Alone || r.Holder.SentAt != 0 || tb.PeerHolds(&r.Holder) {
		t.Fatalf("account 1 is not a new holder: %+v", r)
	}
	// Account 2 has not asked: nothing walked the table, so its holder reads as before.
	tb.Reload(nameX, srcA, &two)
	if two.SentAt == 0 || tb.PeerHolds(&two) {
		t.Fatalf("account 2 before its own query: %+v", two)
	}
	if r := tb.Put(accountPut(2, false)); !r.Offer || r.Holder.SentAt != 0 {
		t.Fatalf("account 2 is not offered at its own query: %+v", r)
	}
	// Once per epoch: a second query offers nothing more.
	if r := tb.Put(accountPut(1, false)); r.Offer {
		t.Fatalf("offered twice for one run: %+v", r)
	}
}

// Another node in the peer's place holds nothing, told run or not. It fails when only the run
// moves the epoch.
func TestAnotherNodeInThePeersPlaceHoldsNothing(t *testing.T) {
	tb, one, _ := twoAccepted(t)
	tb.Pair(peerB)
	if !tb.PeerHolds(&one) {
		t.Fatal("the same pair peer named again moved the epoch")
	}
	tb.Pair(peerC)
	if tb.PeerHolds(&one) {
		t.Fatal("an acceptance of the node that was the peer is believed of the new one")
	}
	if r := tb.Put(accountPut(1, false)); !r.Offer || r.Holder.SentAt != 0 {
		t.Fatalf("not offered to the new peer at once: %+v", r)
	}
	// Its first run is the first word of its memory, not another one.
	tb.Sent(nameX, srcA, ep(1), [16]byte{}, "accepted")
	tb.PeerRun(peerC, runTwo)
	if r := tb.Put(accountPut(1, false)); r.Offer || !tb.PeerHolds(&r.Holder) {
		t.Fatalf("the first run of the new peer moved the epoch: %+v", r)
	}
}

// What a stream says of a node the served image does not pair is kept, not acted on: the agent may
// apply a table first. It fails when the run of another node moves the epoch, and when the answers
// of the old peer's stream are believed for the new one.
func TestARunOfAnotherNodeChangesNothingUntilTheImageNamesIt(t *testing.T) {
	tb, one, _ := twoAccepted(t)
	tb.PeerRun(peerC, runTwo)
	if !tb.PeerHolds(&one) {
		t.Fatal("a run of a node that is not the pair peer moved the epoch")
	}
	if tb.PeerAnswers() {
		t.Fatal("the answers of a stream to another node are believed")
	}
	tb.Pair(peerC)
	if !tb.PeerAnswers() {
		t.Fatal("the answers of the paired node are not believed")
	}
	// The run kept is the one of C, so C telling it again moves nothing.
	if r := tb.Put(accountPut(1, false)); !r.Offer {
		t.Fatalf("not offered to the new peer: %+v", r)
	}
	tb.Sent(nameX, srcA, ep(1), [16]byte{}, "accepted")
	tb.PeerRun(peerC, runTwo)
	if r := tb.Put(accountPut(1, false)); r.Offer || !tb.PeerHolds(&r.Holder) {
		t.Fatalf("the kept run was forgotten: %+v", r)
	}
	// And another run of it moves.
	tb.PeerRun(peerC, runOne)
	if r := tb.Put(accountPut(1, false)); !r.Offer {
		t.Fatalf("a new run of the new peer: %+v", r)
	}
}

// A source that is not validated queues no forward. Its answer either leaves the peer out or, when
// it would rest on the peer, goes to TCP; nothing is written. It fails when the old acceptance is
// still named.
func TestAnUnvalidatedQueryNamesNoPeerThatLostItsCopy(t *testing.T) {
	for _, down := range []bool{false, true} {
		tb, _, _ := twoAccepted(t)
		tb.PeerRun(peerB, runTwo)
		req := accountPut(1, down)
		req.Validated = false
		r := tb.Put(req)
		if down {
			if r.Verdict != Validate {
				t.Fatalf("an answer that rests on the peer was given over UDP: %+v", r)
			}
		} else if r.Verdict != Ok || !r.Alone || r.Offer || tb.PeerHolds(&r.Holder) {
			t.Fatalf("an unvalidated answer still names the peer: %+v", r)
		}
		h := Holder{Endpoint: ep(1), Account: ep(1)}
		tb.Reload(nameX, srcA, &h)
		if h.SentAt == 0 || h.Alone {
			t.Fatalf("down=%v: the unvalidated query wrote the holder: %+v", down, h)
		}
	}
}

// A refusal of the old run does not outlive it, and an answer of the new one drops what the old
// one taught.
func TestWhatARunTaughtEndsWithIt(t *testing.T) {
	tb, _, _ := twoAccepted(t)
	tb.Sent(nameX, srcA, ep(1), [16]byte{}, "refused")
	if r := tb.Put(accountPut(1, false)); r.Offer || !r.Alone {
		t.Fatalf("refused: %+v", r)
	}
	tb.PeerRun(peerB, runTwo)
	if r := tb.Put(accountPut(1, false)); !r.Offer || r.Alone {
		t.Fatalf("a refusal of the old run keeps the holder alone: %+v", r)
	}

	// The peer did not take the forward of the new run: the old acceptance must not come back
	// under the new epoch.
	h := Holder{Endpoint: ep(2), Account: ep(2)}
	tb.Sent(nameX, srcA, ep(2), [16]byte{}, "unsent")
	tb.Reload(nameX, srcA, &h)
	if h.SentAt != 0 || !h.Alone || tb.PeerHolds(&h) {
		t.Fatalf("the acceptance of the old run survived a forward the new one did not take: %+v", h)
	}
}

// A restart of the peer's dns starts no storm: a holder is offered when its name is asked, once
// for each run, as a new forward, and the forwards of one account's thousands leave another
// account its turn. It fails when a holder is offered again within one run.
func TestARestartOfThePeerOffersEachAskedHolderOnce(t *testing.T) {
	c := newClock()
	tb := tbl(c)
	tb.Pair(peerB)
	tb.PeerRun(peerB, runOne)
	const names = 5000
	req := func(i int) *PutReq {
		p := accountPut(1, false)
		p.Name = []byte("\x05n" + itoa(uint32(10_000+i)) + "\x04test\x00")
		p.Name[0] = byte(len(p.Name) - 7)
		p.EndpointCap = 8 * names
		return p
	}
	for i := range names {
		if r := tb.Put(req(i)); r.Verdict != Ok {
			t.Fatalf("name %d: %+v", i, r)
		}
		tb.Sent(req(i).Name, srcA, ep(1), [16]byte{}, "accepted")
	}
	tb.PeerRun(peerB, runTwo)
	q := NewFwdQueue(DefaultLimits())
	for i := range names {
		r := tb.Put(req(i))
		if !r.Offer || r.Holder.SentAt != 0 {
			t.Fatalf("name %d is not offered as new: %+v", i, r)
		}
		q.Offer(&FwdItem{ID: [16]byte{byte(i), byte(i >> 8), 1}, Account: ep(1), New: true})
	}
	for i := range names {
		if r := tb.Put(req(i)); r.Offer {
			t.Fatalf("name %d is offered twice for one run", i)
		}
	}
	q.Offer(&FwdItem{ID: [16]byte{0, 0, 2}, Account: ep(2), New: true})
	now := c.now()
	for range 2 {
		it, ok := q.Next(now)
		if !ok {
			t.Fatal("the queue is empty")
		}
		if it.Account == ep(2) {
			return
		}
	}
	t.Fatal("the other account's forward did not leave within its turn")
}
