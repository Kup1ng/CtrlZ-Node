package control

// Zone bundles and block intermediates wait apart (p4-nodes 7.3, lane PROXYPLACES): the hub sends a
// zone's bundle once a stream, so intermediates that gather while their worker stands still must not push
// one out, and what a full queue drops is counted.

import (
	"context"
	"sync"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// Mutations: one queue for both uses; the zone's queue of one place; the drops not counted.
func TestIntermediatesDoNotPushAZoneBundleOut(t *testing.T) {
	stuck, gate := make(chan struct{}), make(chan struct{})
	open := sync.OnceFunc(func() { close(gate) })
	held, zones := make(chan struct{}, 1), make(chan string, 64)
	r := newRig(t, func(c *Config, _ *rig) {
		c.CB.CertBundle = func(ctx context.Context, b *hubv1.CertBundle) {
			if b.GetUse() == hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE {
				select {
				case held <- struct{}{}:
				default:
				}
				<-stuck
				return
			}
			name := string(b.GetChainPem())
			zones <- name
			if name == "hold" {
				<-gate
			}
		}
	})
	r.start()
	// Registered after start, so it runs before the rig's cleanup waits for the workers.
	t.Cleanup(func() { close(stuck); open() })
	s, err := r.hub.NextSession(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	send := func(b *hubv1.CertBundle) {
		t.Helper()
		if err := s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_CertBundle{CertBundle: b}}); err != nil {
			t.Fatal(err)
		}
	}
	intermediates := func(n int) {
		t.Helper()
		for range n {
			send(&hubv1.CertBundle{Use: hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE})
		}
	}
	zone := func(name string) { t.Helper(); send(&hubv1.CertBundle{ChainPem: []byte(name)}) }
	taken := func(want string) {
		t.Helper()
		select {
		case got := <-zones:
			if got != want {
				t.Fatalf("the zone worker took %q, want %q", got, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("the zone bundle %q never arrived", want)
		}
	}

	// One intermediate is in its worker's hands before the rest come, so that the count is exact.
	intermediates(1)
	select {
	case <-held:
	case <-time.After(5 * time.Second):
		t.Fatal("no intermediate was taken")
	}
	intermediates(64)
	zone("before")
	taken("before")
	intermediates(64)
	zone("after")
	taken("after")

	// The zone's worker is slow: two zones that arrive together wait for it, with a burst
	// of intermediates between them and another behind them, and both are handed over.
	zone("hold")
	taken("hold")
	zone("first")
	intermediates(64)
	zone("second")
	intermediates(64)
	// 257 were sent; one is with its worker and 16 wait.
	eventually(t, "the last intermediate is judged", func() bool { return r.c.Stats().BlockCertsDropped == 257-17 })
	if n := r.c.Stats().ZoneCertsDropped; n != 0 {
		t.Fatalf("%d zone bundles dropped of the two that waited", n)
	}
	open()
	taken("first")
	taken("second")
}
