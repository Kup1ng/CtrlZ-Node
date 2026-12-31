package alert

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"
)

// gate is a writer that blocks until released, as a journal pipe that stopped draining.
type gate struct {
	mu  sync.Mutex
	buf bytes.Buffer
	ch  chan struct{}
	// in, when set, hears of each line the writer took and is held with.
	in chan struct{}
}

func (g *gate) Write(p []byte) (int, error) {
	if g.in != nil {
		select {
		case g.in <- struct{}{}:
		default:
		}
	}
	<-g.ch
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.buf.Write(p)
}

// p4n-W5b-r3-7: Alert never waits for the writer, so a receive loop that raises one
// is not stopped by a journal that does not drain.
func TestLogAlertDoesNotWaitForTheWriter(t *testing.T) {
	g := &gate{ch: make(chan struct{})}
	l := &Log{W: g}
	done := make(chan struct{})
	go func() {
		for i := 0; i < 5*logQueue; i++ { // more than the queue holds, all different codes
			l.Alert(Alert{Code: fmt.Sprintf("c%d", i), Detail: "x"})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Alert blocked on a writer that does not drain")
	}
	if l.dropped.Load() == 0 {
		t.Error("nothing was dropped although the queue overflowed")
	}
	close(g.ch)
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		n := strings.Count(g.buf.String(), "\n")
		g.mu.Unlock()
		if n >= logQueue {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the queued lines were never written")
}

func TestLogRateLimitsOneCode(t *testing.T) {
	g := &gate{ch: make(chan struct{})}
	close(g.ch)
	now := time.Unix(1000, 0)
	l := &Log{W: g, Now: func() time.Time { return now }}
	l.Alert(Alert{Code: "a", Detail: "1"})
	l.Alert(Alert{Code: "a", Detail: "2"})
	now = now.Add(2 * time.Minute)
	l.Alert(Alert{Code: "a", Detail: "3"})
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		g.mu.Lock()
		s := g.buf.String()
		g.mu.Unlock()
		if strings.Count(s, "\n") == 2 {
			if strings.Contains(s, `"2"`) {
				t.Fatal("a second alert of one code within a minute was written")
			}
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("expected two lines")
}

// A clear is one fixed line, held to one a minute like an alert, and it never keeps the
// next alert of its code from being written.
func TestLogClearLineIsFixedAndBounded(t *testing.T) {
	var buf lockedBuf
	now := time.Unix(1_800_000_000, 0)
	l := &Log{W: &buf, Now: func() time.Time { return now }}
	l.Alert(Alert{Code: HubUnreachable, Detail: "x"})
	l.Clear(HubUnreachable)
	l.Clear(HubUnreachable) // inside the minute: dropped
	l.Alert(Alert{Code: HubUnreachable, Detail: "x"})
	now = now.Add(61 * time.Second)
	l.Alert(Alert{Code: HubUnreachable, Detail: "x"})
	l.Clear(HubUnreachable)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && strings.Count(buf.String(), "\n") < 4 {
		time.Sleep(5 * time.Millisecond)
	}
	got := buf.String()
	if n := strings.Count(got, "alert_clear code=hub_unreachable"); n != 2 {
		t.Errorf("%d clear lines, want 2:\n%s", n, got)
	}
	if n := strings.Count(got, "alert code=hub_unreachable"); n != 2 {
		t.Errorf("%d alert lines, want 2:\n%s", n, got)
	}
}

// A clear is written only for an alert that was: callers say a condition is over at
// every success, raised or not (a root_chain that is empty, a catalogue pass, a bundle).
//
// Mutations: a clear is written whatever was raised; a written clear leaves the code
// open, so every later success writes it again once a minute.
func TestLogWritesNoClearForAnAlertNeverRaised(t *testing.T) {
	var buf lockedBuf
	now := time.Unix(1_800_000_000, 0)
	l := &Log{W: &buf, Now: func() time.Time { return now }}
	if !TryClear(l, RootRefused) {
		t.Fatal("a clear with nothing to end is owed")
	}
	l.Alert(Alert{Code: CatalogFetch, Detail: "x"})
	l.Clear(RootRefused) // another code's alert opens nothing here
	l.Clear(CatalogFetch)
	now = now.Add(2 * time.Minute)
	l.Clear(CatalogFetch)
	l.Alert(Alert{Code: PushRefused, Detail: "last"}) // the writer is in order
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(buf.String(), "last") && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	got := buf.String()
	if n := strings.Count(got, "alert_clear"); n != 1 || !strings.Contains(got, "alert_clear code=catalog_fetch") {
		t.Fatalf("%d clear lines, want the one of catalog_fetch:\n%s", n, got)
	}
}

type lockedBuf struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedBuf) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedBuf) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// A caller that keeps state about an alert needs to know the line was written: Log
// answers false inside the minute and when the minute is over, true again (CA-r1-1).
func TestLogTryReportsWhetherTheLineWasWritten(t *testing.T) {
	var buf lockedBuf
	now := time.Unix(1_800_000_000, 0)
	l := &Log{W: &buf, Now: func() time.Time { return now }}
	a := Alert{Code: HubUnreachable, Detail: "x"}
	if !Raise(l, a) {
		t.Fatal("the first alert was not written")
	}
	if !TryClear(l, HubUnreachable) {
		t.Fatal("the first clear was not written")
	}
	now = now.Add(5 * time.Second)
	if Raise(l, a) {
		t.Fatal("a second alert inside the minute reported written")
	}
	if TryClear(l, HubUnreachable) {
		t.Fatal("a second clear inside the minute reported written")
	}
	now = now.Add(56 * time.Second)
	if !Raise(l, a) || !TryClear(l, HubUnreachable) {
		t.Fatal("the lines were not written when the minute was over")
	}
	// A counter has no bound, so alone it always counts as written.
	var m Memory
	if !Raise(&m, a) || !TryClear(&m, HubUnreachable) {
		t.Fatal("Memory reported a line held back")
	}
	// Beside a journal that held the line back, a counter must not make Multi say
	// written (CA-r2-1), and it hears one edge once however often the caller asks
	// again while the journal holds the line back (CA-r3-1).
	now = now.Add(time.Second)
	mu := NewMulti(l, &m)
	for i := 0; i < 8; i++ {
		if Raise(mu, a) {
			t.Fatal("Multi with a counter reported written while the journal held the line back")
		}
	}
	if m.Count(HubUnreachable) != 2 {
		t.Fatalf("one held-back edge counted %d times (2 before it)", m.Count(HubUnreachable))
	}
	// Once the journal writes, the answer is true and no member hears it again.
	now = now.Add(time.Minute)
	if !Raise(mu, a) || m.Count(HubUnreachable) != 2 {
		t.Fatalf("Multi did not report written once the journal wrote, or told the counter again (%d)", m.Count(HubUnreachable))
	}
	// The clear is an edge of its own, and the minute of its code is over.
	if !TryClear(mu, HubUnreachable) || m.Cleared(HubUnreachable) != 2 {
		t.Fatalf("the clear was held back or counted %d times (1 before it)", m.Cleared(HubUnreachable))
	}
	// Order does not matter, and with no Trier member the answer is true.
	now = now.Add(time.Second)
	if Raise(NewMulti(&m, l), a) {
		t.Fatal("Multi{counter, journal} reported written while the journal held the line back")
	}
	if !Raise(NewMulti(&m, Discard{}), a) || !TryClear(NewMulti(&m), HubUnreachable) {
		t.Fatal("Multi of members that cannot refuse reported held back")
	}
}

// With two journals, the one that took the line is not told again when the other's
// minute ends: one edge is one line in each (CA-r3-1).
func TestMultiTwoJournalsOneLineEach(t *testing.T) {
	var b1, b2 lockedBuf
	now := time.Unix(1_800_000_000, 0)
	clock := func() time.Time { return now }
	l1 := &Log{W: &b1, Now: clock}
	l2 := &Log{W: &b2, Now: clock}
	a := Alert{Code: HubUnreachable, Detail: "x"}
	// l2 already wrote this code a moment ago, so it refuses the next line.
	if !Raise(l2, a) {
		t.Fatal("the first line was not written")
	}
	now = now.Add(time.Second)
	mu := NewMulti(l1, l2)
	if Raise(mu, a) {
		t.Fatal("Multi reported written while l2 held the line back")
	}
	now = now.Add(5 * time.Second)
	if Raise(mu, a) {
		t.Fatal("Multi reported written while l2 held the line back")
	}
	now = now.Add(time.Minute)
	if !Raise(mu, a) {
		t.Fatal("Multi did not report written once l2 wrote")
	}
	waitLines := func(b *lockedBuf, want int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for strings.Count(b.String(), "\n") < want && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond)
		if got := strings.Count(b.String(), "\n"); got != want {
			t.Fatalf("%d lines, want %d", got, want)
		}
	}
	waitLines(&b1, 1)
	waitLines(&b2, 2)
}

// A line dropped because the queue was full does not start the minute of its code, so
// the caller's next look is not refused for a line that was never written (CA-r2-2).
func TestLogDroppedLineDoesNotHoldItsCodeForAMinute(t *testing.T) {
	g := &gate{ch: make(chan struct{}), in: make(chan struct{}, 1)}
	now := time.Unix(1_800_000_000, 0)
	l := &Log{W: g, Now: func() time.Time { return now }}
	// The writer holds one line before the queue is filled: a writer that starts late would take one out of the full queue and
	// make room for the line this test needs refused.
	l.TryAlert(Alert{Code: "held", Detail: "x"})
	select {
	case <-g.in:
	case <-time.After(5 * time.Second):
		t.Fatal("the writer never took the first line")
	}
	for i := 0; i < logQueue; i++ {
		if !l.TryAlert(Alert{Code: fmt.Sprintf("fill%d", i), Detail: "x"}) {
			t.Fatalf("the queue was full after %d lines", i)
		}
	}
	a := Alert{Code: HubUnreachable, Detail: "x"}
	if l.TryAlert(a) {
		t.Fatal("a line was queued although the queue was full")
	}
	close(g.ch) // the journal drains again; the clock has not moved
	deadline := time.Now().Add(5 * time.Second)
	for !l.TryAlert(a) {
		if time.Now().After(deadline) {
			t.Fatal("the dropped line held its code back after the queue drained")
		}
		time.Sleep(time.Millisecond)
	}
	if l.TryAlert(a) {
		t.Fatal("a line written now did not start the minute")
	}
}

// Two dead Unbounds in one minute are two lines: the bound counts the Subject with the code.
// Each is still one line a minute, and a clear of the code ends what a Multi held for both.
//
// Mutations: the key is the code alone; the Subject is dropped from the Multi's memory, so
// the second subject counts as taken; the Subject lifts the bound altogether.
func TestLogCountsASubjectWithItsCode(t *testing.T) {
	var buf lockedBuf
	now := time.Unix(1_800_000_000, 0)
	l := &Log{W: &buf, Now: func() time.Time { return now }}
	var m Memory
	mu := NewMulti(l, &m)
	a := Alert{Code: UnboundDown, Subject: "identified", Detail: "identified"}
	b := Alert{Code: UnboundDown, Subject: "free", Detail: "free"}
	if !Raise(mu, a) || !Raise(mu, b) {
		t.Fatal("the second thing of a code was held back")
	}
	now = now.Add(5 * time.Second)
	if Raise(mu, a) || Raise(mu, b) {
		t.Fatal("a repeat inside the minute reported written")
	}
	if m.Count(UnboundDown) != 4 {
		t.Fatalf("the counter heard %d edges, want 4", m.Count(UnboundDown))
	}
	if !TryClear(mu, UnboundDown) {
		t.Fatal("the clear was held back")
	}
	now = now.Add(time.Minute)
	if !Raise(mu, a) || m.Count(UnboundDown) != 5 {
		t.Fatalf("after the clear the alert is a new edge: counted %d", m.Count(UnboundDown))
	}
}
