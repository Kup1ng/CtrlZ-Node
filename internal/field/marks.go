package field

import (
	"bufio"
	"context"
	"fmt"
	"sync"
	"time"
)

// Mark is a moment the tool prints and records so that we can act on the node at that
// moment: read its grant counters before and after a part (CGNAT, p4b-proxy 4.3),
// hold the primary (T-543) or drop PROXY_IP (T-006). The tool does no SSH: it only
// says when. At is the time the line was printed.
type Mark struct {
	N     int    `json:"n"`
	Part  string `json:"part"`
	Phase string `json:"phase"` // before, after, or the action the mark asks for
	At    string `json:"at"`
}

type marker struct {
	c    *Config
	mu   sync.Mutex
	list []Mark
	in   *bufio.Reader
}

func newMarker(c *Config) *marker {
	m := &marker{c: c}
	if c.Stdin != nil {
		m.in = bufio.NewReader(c.Stdin)
	}
	return m
}

func (m *marker) all() []Mark {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Mark(nil), m.list...)
}

// at records and prints a mark. now is the time it is read from, so a test can set it.
func (m *marker) at(part, phase, ask string) Mark {
	m.mu.Lock()
	defer m.mu.Unlock()
	mk := Mark{N: len(m.list) + 1, Part: part, Phase: phase, At: time.Now().UTC().Format(time.RFC3339Nano)}
	m.list = append(m.list, mk)
	line := fmt.Sprintf("MARK %d %s %s at %s", mk.N, part, phase, mk.At)
	if ask != "" {
		line += " - " + ask
	}
	fmt.Fprintln(m.c.Log, line)
	return mk
}

// pause gives us time to act after a mark. With MarkEnter it waits for a line on
// stdin, else for MarkWait. It returns early when ctx ends.
func (m *marker) pause(ctx context.Context) {
	if m.c.MarkEnter && m.in != nil {
		done := make(chan struct{})
		go func() { _, _ = m.in.ReadString('\n'); close(done) }()
		select {
		case <-done:
		case <-ctx.Done():
		}
		return
	}
	sleep(ctx, m.c.MarkWait)
}

// Step marks a moment and waits for us to act on it.
func (m *marker) Step(ctx context.Context, part, phase, ask string) {
	m.at(part, phase, ask)
	m.pause(ctx)
}

// Around marks the counters before a part and, from the returned function, after it.
// It does nothing when the cgnat part is off.
func (m *marker) Around(ctx context.Context, part string) (end func()) {
	if !m.c.Parts[PartCGNAT] {
		return func() {}
	}
	m.Step(ctx, part, "before", "read the node counters now")
	return func() { m.Step(ctx, part, "after", "read the node counters now") }
}

func sleep(ctx context.Context, d time.Duration) {
	if d <= 0 {
		return
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}
