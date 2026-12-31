package dns

// The share of the background lookups of new holders (p4b-proxy 4.2, T404-SEC-3).

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

// holdsFor is the fake backend that never answers one account until the test lets go.
type holdsFor struct {
	*fakeBackend
	account account.ID
	release chan struct{}
}

func (b holdsFor) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	if id, ok := account.From(ctx); ok && id == b.account {
		select {
		case <-b.release:
		case <-ctx.Done():
		}
		return nil, "", errors.New("no answer")
	}
	return b.fakeBackend.Exchange(ctx, req)
}

// Account A's new holders name hosts that never answer. It gets 8 of the background lookups, the
// next is counted and not made, and B's is made all the same. It fails when one account may take
// every place.
func TestOneAccountCannotTakeEveryWarmLookup(t *testing.T) {
	w, g, _ := newProxyWorld(t)
	one, two := account.ID{1}, account.ID{2}
	release := make(chan struct{})
	w.res.Backend = holdsFor{w.back, one, release}
	t.Cleanup(func() {
		close(release)
		g.waitWarm(t)
	})
	for i := range 2 * warmPerAccount {
		g.warmA(names.MustString("a"+strconv.Itoa(i)+".example.com"), one)
	}
	skipped := func() uint64 {
		named, _ := g.Table().Stats()
		return named["warm_skipped"]
	}
	if len(g.warm) != warmPerAccount || skipped() != warmPerAccount {
		t.Fatalf("A has %d places and %d skipped, want %d and %d", len(g.warm), skipped(), warmPerAccount, warmPerAccount)
	}
	g.warmA(names.MustString("b.example.com"), two)
	for deadline := time.Now().Add(3 * time.Second); w.back.hitCount("b.example.com", dns.TypeA) == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("B's lookup was not made")
		}
	}
}
