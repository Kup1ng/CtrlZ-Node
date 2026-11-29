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
}

func (g *gate) Write(p []byte) (int, error) {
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
	// A counter has no bound, and Multi is written when any member wrote.
	var m Memory
	if !Raise(&m, a) || !TryClear(&m, HubUnreachable) {
		t.Fatal("Memory reported a line held back")
	}
	now = now.Add(time.Second)
	if !Raise(Multi{l, &m}, a) {
		t.Fatal("Multi with a counter reported held back")
	}
}
