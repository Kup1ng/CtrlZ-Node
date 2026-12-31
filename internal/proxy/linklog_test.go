package proxy

import (
	"context"
	"errors"
	"net"
	"slices"
	"sync"
	"testing"
	"time"
)

// runLink runs a proxy whose n-th dial of the link succeeds if opens says so, until
// it has dialled last times, and returns what it logged and how long that took. A
// link that opens ends at once.
func runLink(t *testing.T, after, every time.Duration, last int, opens func(n int) bool) ([]string, time.Duration) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	var mu sync.Mutex
	var lines []string
	n := 0
	p := New(Options{
		DialLink: func(context.Context) (net.Conn, error) {
			n++ // Run's own goroutine
			if n == last {
				cancel()
			}
			if !opens(n) {
				return nil, errors.New("no socket")
			}
			a, b := net.Pipe()
			_ = b.Close()
			return a, nil
		},
		Logf: func(format string, _ ...any) {
			mu.Lock()
			defer mu.Unlock()
			lines = append(lines, format)
		},
		Sys: &fakeSys{}, Retry: time.Millisecond, LinkLogAfter: after, LinkLogEvery: every,
	})
	start := time.Now()
	_ = p.Run(ctx)
	took := time.Since(start)
	if n < last {
		t.Fatalf("%d dials in %v, want %d", n, took, last)
	}
	mu.Lock()
	defer mu.Unlock()
	return lines, took
}

// The retry is every second for as long as dns is away, so the failures are not one
// line each.
//
// Mutations: every failed try is logged; nothing says that the link is open again,
// or every open link says so; after the first line a long outage is silent for good.
func TestTheLinkToDNSIsNotLoggedOncePerTry(t *testing.T) {
	const down, up = "proxy: the link to dns could not be opened", "proxy: the link to dns is open again"

	// A negative wait: the first failed dial counts, whatever the clock's step is.
	const atOnce = -time.Nanosecond

	// Down, open at the 20th and 21st try, down again at once.
	got, _ := runLink(t, atOnce, time.Hour, 30, func(n int) bool { return n == 20 || n == 21 })
	if want := []string{down, up}; !slices.Equal(got, want) {
		t.Errorf("logged %q, want %q", got, want)
	}

	// A link that never opens says so again, but not sooner than the wait.
	const every = 40 * time.Millisecond
	got, took := runLink(t, atOnce, every, 200, func(int) bool { return false })
	if most := int(took/every) + 1; len(got) < 2 || len(got) > most || slices.Contains(got, up) {
		t.Errorf("%d lines in %v, want 2 to %d of %q: %q", len(got), took, most, down, got)
	}
}

// At boot the proxy dials before dns listens. That is said only once it has lasted.
//
// Mutations: the first failed dial is logged; the wait is counted from the start of Run
// and not from the first failure after an open link; a link that stays away is never said.
func TestAShortWaitForDNSIsNotLogged(t *testing.T) {
	const down = "proxy: the link to dns could not be opened"

	// Twenty failed dials and then a link, all far inside the wait: not a word, not
	// even that the link is open.
	got, _ := runLink(t, time.Hour, time.Hour, 30, func(n int) bool { return n == 20 })
	if len(got) != 0 {
		t.Errorf("logged %q for a short wait", got)
	}

	// Runs of failures shorter than the wait, with a link between them, do not add up.
	// Each run is 50 dials of at least 1 ms and the wait is longer than any one of them
	// but not than all of them together.
	const after = 2 * time.Second
	got, took := runLink(t, after, time.Hour, 2000, func(n int) bool { return n%50 == 0 })
	if len(got) != 0 {
		t.Errorf("logged %q in %v, with a link every 50 dials", got, took)
	}

	// Away for good: said, and not before the wait.
	const wait = 60 * time.Millisecond
	got, took = runLink(t, wait, time.Hour, 200, func(int) bool { return false })
	if !slices.Equal(got, []string{down}) || took < wait {
		t.Errorf("logged %q in %v, want one %q after %v", got, took, down, wait)
	}
}
