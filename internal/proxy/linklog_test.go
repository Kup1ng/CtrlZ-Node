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
func runLink(t *testing.T, every time.Duration, last int, opens func(n int) bool) ([]string, time.Duration) {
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
		Sys: &fakeSys{}, Retry: time.Millisecond, LinkLogEvery: every,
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

	// Down, open at the 20th and 21st try, down again at once.
	got, _ := runLink(t, time.Hour, 30, func(n int) bool { return n == 20 || n == 21 })
	if want := []string{down, up}; !slices.Equal(got, want) {
		t.Errorf("logged %q, want %q", got, want)
	}

	// A link that never opens says so again, but not sooner than the wait.
	const every = 40 * time.Millisecond
	got, took := runLink(t, every, 200, func(int) bool { return false })
	if most := int(took/every) + 1; len(got) < 2 || len(got) > most || slices.Contains(got, up) {
		t.Errorf("%d lines in %v, want 2 to %d of %q: %q", len(got), took, most, down, got)
	}
}
