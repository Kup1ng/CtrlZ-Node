package proxy

// Port 80 of p4b-proxy 5.2 step 6 (T-404-proxy-grant-2, T-055-verdict-A-1): a page that takes longer
// than dial_first_byte_ms is a slow page, not a dead exit. Only a failure inside that time moves a
// GET on, and what a silent one leaves in the loop rule (5.6 rule 6) depends on who ended it.
// TestMoveAfterSilenceNamesTheDialItLeft holds 443, where silence still moves on.

import (
	"io"
	"net"
	"testing"
	"time"
)

// keptRecords is how many records of rules 5 and 6 the loop detector holds.
func keptRecords(p *Proxy) int {
	p.loops.mu.Lock()
	defer p.loops.mu.Unlock()
	return len(p.loops.kept)
}

// lateSite has the request, waits for d and then answers, or closes with nothing when answer is "".
func lateSite(d time.Duration, answer string) func(net.Conn, []byte) {
	return func(c net.Conn, _ []byte) {
		time.Sleep(d)
		if answer != "" {
			_, _ = c.Write([]byte(answer))
			_, _ = io.Copy(io.Discard, c)
		}
	}
}

// With one target the fault was an empty reply, with two the slow site was asked twice; each is a
// case of its own.
// Mutations: the silence rule for both ports (with one target the client is closed, with two it gets
// the second one's answer); the request sent again after the first-byte time.
func TestASlowPlainPageStaysWithItsTarget(t *testing.T) {
	for name, targets := range map[string]int{"one target": 1, "two targets": 2} {
		t.Run(name, func(t *testing.T) {
			r := loopRig(t, 500)
			slow := newSocks(t, lateSite(1500*time.Millisecond, "ok"))
			other := newSocks(t, quickSite)
			r.answerAll(verdictTo([]string{slow.addr(), other.addr()}[:targets]...))
			wantOK(t, sendTo(t, r.addr(0), checkGET))
			waitPoll(t, "the slow site listed its request", func() bool { return len(slow.requests()) == 1 })
			time.Sleep(300 * time.Millisecond)
			if n, m := len(slow.requests()), len(other.requests()); n != 1 || m != 0 {
				t.Fatalf("%d requests at the slow site and %d at the next one, want 1 and 0", n, m)
			}
			if w, h := r.p.loops.size(); w != 0 || h != 0 || keptRecords(r.p) != 0 {
				t.Fatalf("%d waiting, %d held, %d records after the answer", w, h, keptRecords(r.p))
			}
		})
	}
}

// socksAnswering is a SOCKS inbound that reads the greeting and request, writes reply and then
// drains, or closes at once when reply is empty.
func socksAnswering(t *testing.T, reply []byte) string {
	t.Helper()
	ln := listenTCP(t)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				if len(reply) == 0 {
					return
				}
				// The client writes both in one piece; all of it is read so that the close is no reset.
				if _, err := c.Read(make([]byte, 512)); err != nil {
					return
				}
				_, _ = c.Write(reply)
				_, _ = io.Copy(io.Discard, c)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// Mutation: a failure inside the first-byte time moves nowhere on port 80.
func TestAPlainPageMovesOnAFailureInsideTheFirstByteTime(t *testing.T) {
	// The method accepted, then "connection refused" for the CONNECT.
	refused := socksAnswering(t, []byte{5, 0, 5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
	hungUp := socksAnswering(t, nil)
	ended := newSocks(t, closeAtOnce)
	reset := newSocks(t, func(c net.Conn, _ []byte) {
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
	})
	for name, first := range map[string]string{"SOCKS error": refused, "closed before the greeting is answered": hungUp,
		"EOF": ended.addr(), "reset": reset.addr()} {
		t.Run(name, func(t *testing.T) {
			r := loopRig(t, 2000)
			live := newSocks(t, quickSite)
			r.answerAll(verdictTo(first, live.addr()))
			wantOK(t, sendTo(t, r.addr(0), checkGET))
		})
	}
}

// What a refusal by `direct` looks like to the proxy (p4b-proxy 7.4): its one target takes the CONNECT and
// ends the leg at once, and the client is closed with it.
// Mutation: an end inside the first-byte time treated as silence on port 80.
func TestAPlainRequestWhoseOnlyTargetEndsAtOnceIsClosed(t *testing.T) {
	r := loopRig(t, 10000)
	ended := newSocks(t, closeAtOnce)
	r.answerAll(verdictTo(ended.addr()))
	expectClosed(t, sendTo(t, r.addr(0), checkGET))
	waitEmpty(t, r.p)
}

// Mutations: a late end that moves on (the site is asked twice); the mark of rule 6 kept when the
// target ended the leg itself.
func TestALateEndOfAPlainPageClosesAndMovesNowhere(t *testing.T) {
	r := loopRig(t, 500)
	gone := newSocks(t, lateSite(1200*time.Millisecond, ""))
	other := newSocks(t, quickSite)
	r.answerAll(verdictTo(gone.addr(), other.addr()))
	expectClosed(t, sendTo(t, r.addr(0), checkGET))
	waitEmpty(t, r.p)
	if n := len(other.requests()); n != 0 {
		t.Fatalf("%d requests moved on after the first-byte time", n)
	}
	if n := keptRecords(r.p); n != 0 {
		t.Fatalf("%d records of a dial that is over", n)
	}
}

// A client that gives a silent page up ends it, and since the exit's dial may go on it is counted
// for dial_hold (5.6 rule 6).
// Mutations: the leg not spliced while the request waits (the client's close is not seen); the mark
// taken back although the client ended the request first; no mark at all.
func TestAClientThatLeavesASilentPlainPageFreesItsPlace(t *testing.T) {
	r := loopRig(t, 500)
	silent := newSocks(t, silentSite)
	r.answerAll(verdictFor(grantTag(t, 1), silent.addr()))
	c := sendTo(t, r.addr(0), checkGET)
	time.Sleep(900 * time.Millisecond)
	if r.p.Open() != 1 {
		t.Fatalf("%d open: silence alone ended the request", r.p.Open())
	}
	_ = c.Close()
	waitPoll(t, "the connection ended", func() bool { return r.p.Open() == 0 })
	waitEmpty(t, r.p)
	if n := keptRecords(r.p); n != 1 {
		t.Fatalf("%d records, want the one of the request its client gave up", n)
	}
}
