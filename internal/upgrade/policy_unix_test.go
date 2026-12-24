//go:build unix

package upgrade

import (
	"context"
	"io"
	"testing"
	"time"
)

// A read-only check that ignores TERM, as a stopped one would, is killed when its time is up.
// Mutant: it is asked with TERM and waited for as apply.sh is, for ten minutes.
func TestAReadOnlyCommandIsKilledWhenItsTimeIsUp(t *testing.T) {
	ctx, cancel := context.WithTimeout(readOnly(context.Background()), 300*time.Millisecond)
	defer cancel()
	done := make(chan error, 1)
	start := time.Now()
	go func() {
		done <- ExecRunner{}.Run(ctx, io.Discard, io.Discard, "sh", "-c", `trap "" TERM; exec sleep 60`)
	}()
	select {
	case err := <-done:
		if err == nil || time.Since(start) > 20*time.Second {
			t.Fatalf("%v after %v", err, time.Since(start))
		}
	case <-time.After(30 * time.Second):
		t.Fatal("still waiting for a command that ignores TERM")
	}
}
