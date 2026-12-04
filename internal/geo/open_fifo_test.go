//go:build unix

package geo

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// A FIFO in place of a file must be refused at once. A blocking open of one waits for a writer that
// never comes and would hang the agent's geoip handler.
func TestOpenRefusesAFifoWithoutBlocking(t *testing.T) {
	dir := t.TempDir()
	_, a := goodPair(t, dir, "IR")
	fifo := filepath.Join(dir, "fifo.mmdb")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip("no fifo here")
	}
	g, _ := newGeo(t)
	done := make(chan error, 1)
	go func() { done <- g.Open(fifo, a) }()
	select {
	case err := <-done:
		if !errors.Is(err, ErrRefused) {
			t.Fatalf("a fifo was taken: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Open blocked on a fifo")
	}
}
