package proxy

// What the loop rule of p4b-proxy 5.6 keeps must never stand against a target that
// works again. An exit that is silent for a few seconds is ordinary on these
// links, and the same GET comes from many devices.

import (
	"io"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// quickSite answers as soon as it has the first bytes and then holds the
// connection, so that it stays well inside a short first-byte time.
func quickSite(c net.Conn, _ []byte) {
	_, _ = c.Write([]byte("ok"))
	_, _ = io.Copy(io.Discard, c)
}

var checkGET = []byte("GET /check HTTP/1.1\r\nHost: example.com\r\n\r\n")

func sendTo(t *testing.T, addr string, first []byte) net.Conn {
	t.Helper()
	c := dialClient(t, addr)
	if _, err := c.Write(first); err != nil {
		t.Fatal(err)
	}
	return c
}

// failSilently sends four equal GETs whose target says nothing, gives each up after
// the first-byte time of firstByte, as a client does, and waits until each has ended
// and left its record. Silence alone ends nothing on port 80 (5.2 step 6).
func failSilently(t *testing.T, r *rig, firstByte time.Duration) {
	t.Helper()
	var cs []net.Conn
	for i := 0; i < loopHTTP; i++ {
		cs = append(cs, sendTo(t, r.addr(0), checkGET))
	}
	time.Sleep(firstByte + 500*time.Millisecond)
	for _, c := range cs {
		_ = c.Close()
	}
	waitEmpty(t, r.p)
}

// Four equal GETs get no answer, then the exit works again: the next one is
// answered at once, and so are all those after it.
// Mutations: no trial (refused until dial_hold has passed); a first byte that
// leaves the ended ones counted (only the trial is answered).
func TestAnEqualRequestIsServedOnceTheExitWorksAgain(t *testing.T) {
	r := loopRig(t, 1000)
	silent, site := newSocks(t, silentSite), newSocks(t, quickSite)
	var up atomic.Bool
	tag := grantTag(t, 1)
	r.answerAll(func(l *sock.LinkLookup) *sock.LinkVerdict {
		if up.Load() {
			return verdictFor(tag, site.addr())(l)
		}
		return verdictFor(tag, silent.addr())(l)
	})
	failSilently(t, r, time.Second)
	up.Store(true)
	// Two at once: one of them is the trial and the other may be held behind it.
	a, b := sendTo(t, r.addr(0), checkGET), sendTo(t, r.addr(0), checkGET)
	wantOK(t, a)
	wantOK(t, b)
	var cs []net.Conn
	for i := 0; i < 2*loopHTTP; i++ {
		cs = append(cs, sendTo(t, r.addr(0), checkGET))
	}
	for _, c := range cs {
		wantOK(t, c)
	}
	if n := r.p.refused[rLoop].Load(); n != 0 {
		t.Fatalf("%d refused as a loop after the exit works again", n)
	}
}

// Two tenants behind one address: the silent failures of one hold none of the
// other's equal requests.
// Mutation: in the set by source a record counts for every account.
func TestTheEndedRequestsOfOneTenantHoldNoOtherAtItsAddress(t *testing.T) {
	r := loopRig(t, 1000)
	silent, site := newSocks(t, silentSite), newSocks(t, quickSite)
	var other atomic.Bool
	tagA, tagB := grantTag(t, 1), grantTag(t, 2)
	r.answerAll(func(l *sock.LinkLookup) *sock.LinkVerdict {
		if other.Load() {
			return verdictFor(tagB, site.addr())(l)
		}
		return verdictFor(tagA, silent.addr())(l)
	})
	failSilently(t, r, time.Second)
	other.Store(true)
	var cs []net.Conn
	for i := 0; i < 2*loopHTTP; i++ {
		cs = append(cs, sendTo(t, r.addr(0), checkGET))
	}
	for _, c := range cs {
		wantOK(t, c)
	}
	if n := r.p.refused[rLoop].Load(); n != 0 {
		t.Fatalf("%d of the second tenant refused for the first one's failures", n)
	}
}

// loopClock is a detector with a clock the test moves.
func loopClock() (*loops, *time.Time) {
	l := newLoops()
	at := time.Unix(1000, 0)
	l.now = func() time.Time { return at }
	return l, &at
}

func checkOf(src, account byte) firstBytes {
	return requestBytes([]byte{10, 0, 0, src}, []byte{account}, checkGET, nil)
}

// fourSilent leaves the records of four that ended after a silent dial.
func fourSilent(l *loops, m firstBytes) {
	var es []*loopEntry
	for range loopHTTP {
		es = append(es, l.enter(m))
	}
	for _, e := range es {
		l.silent(e)
		l.leave(e)
	}
}

// Where only ended requests hold one back, one of the account dials every loopTry
// from whatever address, and no more; its first byte lets everyone in, those
// already held too.
// Mutations: no trial, or one for every arrival; a trial for each address; a
// shorter or longer interval; a dropped record that the held one still counts.
func TestOneTrialInATimeAmongTheEndedOnes(t *testing.T) {
	l, at := loopClock()
	var held []*loopEntry
	for range loopHTTP {
		held = append(held, l.enter(checkOf(1, 1)))
	}
	early := l.enter(checkOf(1, 1))
	if entryFree(early) {
		t.Fatal("the fifth went in beside four that wait")
	}
	for _, e := range held {
		l.silent(e)
		l.leave(e)
	}
	trial := func(src byte, why string) *loopEntry {
		t.Helper()
		e := l.enter(checkOf(src, 1))
		if !entryFree(e) {
			t.Fatalf("%s: no trial", why)
		}
		return e
	}
	refused := func(src byte, why string) {
		t.Helper()
		e := l.enter(checkOf(src, 1))
		if entryFree(e) {
			t.Fatalf("%s: a second trial", why)
		}
		l.leave(e)
	}
	first := trial(1, "at once")
	refused(1, "while the trial waits")
	l.silent(first)
	l.leave(first)
	refused(1, "after it failed")
	refused(2, "from another address of the account")
	*at = at.Add(loopTry - time.Millisecond)
	refused(1, "just before the time")
	*at = at.Add(time.Millisecond)
	second := trial(2, "a trial time after the first")
	late := l.enter(checkOf(1, 1))
	if entryFree(late) || entryFree(early) {
		t.Fatal("went in before the trial was answered")
	}
	l.answered(second, "")
	if !entryFree(late) || !entryFree(early) {
		t.Fatal("still held although an equal request has its byte")
	}
	for i := range loopHTTP - 3 {
		if !entryFree(l.enter(checkOf(1, 1))) {
			t.Fatalf("request %d after the recovery was held", i+1)
		}
	}
}

// Two tenants at one address: what one has tried, failed or had answered changes
// nothing for the other.
// Mutations: one trial time for a whole set; a first byte that forgets the records
// of every account of the address.
func TestTrialsAndRecoveryStayInsideTheAccount(t *testing.T) {
	l, _ := loopClock()
	fourSilent(l, checkOf(1, 1))
	fourSilent(l, checkOf(1, 2))
	a, b := l.enter(checkOf(1, 1)), l.enter(checkOf(1, 2))
	if !entryFree(a) || !entryFree(b) {
		t.Fatal("each account has a trial of its own")
	}
	l.answered(b, "")
	l.silent(a)
	l.leave(a)
	if e := l.enter(checkOf(1, 1)); entryFree(e) {
		t.Fatal("the other account's byte forgot the first one's failures")
	}
	if e := l.enter(checkOf(1, 2)); !entryFree(e) {
		t.Fatal("the account that was answered is still held")
	}
}

// A first byte on a later target is kept for the account that had it: its equal
// requests take that target, another account's keep their own order.
// Mutations: a kept target for every account of the address; a held one of the
// account let go by the dropped records without the target.
func TestAKeptTargetIsTheAccountsOwn(t *testing.T) {
	l, _ := loopClock()
	const second = "127.0.0.20:20001"
	var in []*loopEntry
	for range loopHTTP {
		in = append(in, l.enter(checkOf(1, 1)))
	}
	held := l.enter(checkOf(1, 1))
	for _, e := range in {
		l.silent(e)
		l.leave(e)
	}
	moved := l.enter(checkOf(1, 1)) // the trial
	l.silent(moved)
	l.answered(moved, second)
	if !entryFree(held) || held.only != second {
		t.Fatalf("the held one: free %v, only %q", entryFree(held), held.only)
	}
	next := l.enter(checkOf(1, 1))
	if next.only != second {
		t.Fatalf("the account's next one takes %q", next.only)
	}
	if e := l.enter(checkOf(1, 2)); e.only != "" {
		t.Fatalf("another account is sent to %q", e.only)
	}
	// One that dialled the kept target and ended with no byte was not served by it,
	// whether the proxy gave the target up or the client left first.
	l.leave(next)
	if e := l.enter(checkOf(1, 1)); e.only != "" {
		t.Fatalf("still sent to %q after it did not serve", e.only)
	}
}

// A held one has tried nothing, so its end says nothing about a kept target.
// Mutation: a kept target is forgotten by any connection that ends.
func TestAHeldOneThatGivesUpKeepsTheTarget(t *testing.T) {
	l, _ := loopClock()
	const second = "127.0.0.20:20001"
	m := helloBytes([]byte("copy"))
	moved := l.enter(m)
	l.silent(moved)
	l.answered(moved, second)
	first, held := l.enter(m), l.enter(m)
	if entryFree(held) || held.only != second {
		t.Fatalf("the second copy: free %v, only %q", entryFree(held), held.only)
	}
	if !l.expire(held) {
		t.Fatal("the held one did not expire")
	}
	l.leave(held)
	if first.only != second || len(l.sets[m.keys[0]].kept) != 1 {
		t.Fatal("the target went with a connection that never dialled it")
	}
}

// A kept target that stops serving is forgotten by the connection it fails, and
// the next equal hello has the whole list again: here the first target, which
// works by then. Only 443 keeps a target, since only it moves on after silence.
// Mutation: a kept target stays for dial_hold whether or not it serves.
func TestAKeptTargetThatFailsIsForgotten(t *testing.T) {
	r := loopRig(t, 1000)
	hello := clientHello(t, "example.com")
	var firstUp, secondDown atomic.Bool
	first := newSocks(t, func(c net.Conn, got []byte) {
		if firstUp.Load() {
			quickSite(c, got)
			return
		}
		silentSite(c, got)
	})
	second := newSocks(t, func(c net.Conn, got []byte) {
		if !secondDown.Load() {
			quickSite(c, got)
		}
	})
	r.answerAll(verdictFor(grantTag(t, 1), first.addr(), second.addr()))
	wantOK(t, sendTo(t, r.addr(1), hello))
	firstUp.Store(true)
	secondDown.Store(true)
	expectClosed(t, sendTo(t, r.addr(1), hello))
	if n := len(first.requests()); n != 1 {
		t.Fatalf("%d legs to the first target: the kept one was not the only one", n)
	}
	wantOK(t, sendTo(t, r.addr(1), hello))
}

// A verdict that does not list the kept target sends the connection to its first
// one (443, which alone keeps a target). When that fails, the kept target goes all
// the same: the next one has its whole list again and fails over to the target that
// works. The first target ends the leg by then, so no silent dial is counted.
// Mutation: a kept target is forgotten only by a connection that dialled it.
func TestAKeptTargetThatTheVerdictDroppedIsForgotten(t *testing.T) {
	r := loopRig(t, 1000)
	var gone atomic.Bool
	first := newSocks(t, func(c net.Conn, got []byte) {
		if !gone.Load() {
			silentSite(c, got)
		}
	})
	kept, other := newSocks(t, quickSite), newSocks(t, quickSite)
	tag := grantTag(t, 1)
	r.answerAll(func(l *sock.LinkLookup) *sock.LinkVerdict {
		if gone.Load() {
			return verdictFor(tag, first.addr(), other.addr())(l)
		}
		return verdictFor(tag, first.addr(), kept.addr())(l)
	})
	hello := clientHello(t, "example.com")
	wantOK(t, sendTo(t, r.addr(1), hello))
	gone.Store(true)
	expectClosed(t, sendTo(t, r.addr(1), hello))
	if n := len(other.requests()); n != 0 {
		t.Fatalf("%d legs beside the first target while one was kept", n)
	}
	wantOK(t, sendTo(t, r.addr(1), hello))
}

// One answer takes many records away at once. A held one loses only those that
// agree with it and came before it, or a loop hop would go in beside the ones
// that still wait.
// Mutations: every dropped record counts for every held one; also those of
// requests that came after it.
func TestAHeldOneLosesOnlyTheRecordsItCounted(t *testing.T) {
	l, at := loopClock()
	of := func(body string) firstBytes {
		return requestBytes([]byte{10, 0, 0, 1}, []byte{1}, checkGET, []byte(body))
	}
	silentEnd := func(e *loopEntry) {
		l.silent(e)
		l.leave(e)
	}
	var a, b []*loopEntry
	for range loopHTTP {
		a = append(a, l.enter(of("a")))
		b = append(b, l.enter(of("b")))
	}
	silentEnd(a[0])
	a5 := l.enter(of("a")) // a trial: four wait again
	held := l.enter(of("a"))
	if entryFree(held) {
		t.Fatal("went in beside four that wait and one that ended")
	}

	// Records of another body, older than the held one, dropped by its own answer.
	for _, e := range b[1:] {
		silentEnd(e)
	}
	l.answered(b[0], "")
	if entryFree(held) {
		t.Fatal("let go by the records of another body")
	}

	// A record of an equal request that came after it.
	l.leave(a[1])
	*at = at.Add(loopTry)
	later := l.enter(of("a"))
	if !entryFree(later) {
		t.Fatal("no trial for the later one")
	}
	silentEnd(later)
	*at = at.Add(loopTry)
	last := l.enter(of("a"))
	if !entryFree(last) {
		t.Fatal("no trial for the last one")
	}
	l.answered(last, "") // drops the records of a[0] and of later
	if entryFree(held) {
		t.Fatal("let go by the record of one that came after it")
	}
	l.answered(a5, "")
	if !entryFree(held) {
		t.Fatal("still held with one fewer than the limit before it")
	}
}
