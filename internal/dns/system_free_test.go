package dns

// A row of section 8 with no wildcard, asked by a source with no identity, is looked up
// on the identified path (SC 8, Queries with no identity): the shared segment, the
// identified fetches and the identified resolver. So the free path cannot hold it up,
// and its answer lives in the cache as an identified one does (T-559).

import (
	"context"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/cache"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/policy"
)

// gateBackend holds every exchange until it is let go. entered is closed when the first
// one is held.
type gateBackend struct {
	*fakeBackend
	entered, open chan struct{}
	enter, leave  sync.Once
}

func (g *gateBackend) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	g.enter.Do(func() { close(g.entered) })
	select {
	case <-g.open:
	case <-ctx.Done():
		return nil, "", ctx.Err()
	}
	return g.fakeBackend.Exchange(ctx, req)
}

func (g *gateBackend) release() { g.leave.Do(func() { close(g.open) }) }

// A free fetch of the very name and type is in flight and will not end. The stranger's
// query is answered by the identified resolver meanwhile.
//
// Mutations: stepSystem gives a row with no wildcard to the free path (the stranger
// joins the held fetch and is answered SERVFAIL at its deadline); flights shared across
// the two segments (the same).
func TestNoIdentitySystemNameWaitsForNoFreeFetch(t *testing.T) {
	const name = "captive.apple.com"
	w := newWorld(t)
	r := newRig(t, w)
	held := &gateBackend{fakeBackend: r.back, entered: make(chan struct{}), open: make(chan struct{})}
	r.res.Backend = held
	// Far longer than the queries below take, so the fetch is still in flight when they
	// are answered, and short enough that a mutant fails and does not hang.
	r.res.Deadline = 10 * time.Second
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = r.res.Lookup(context.Background(), names.MustString(name), dns.TypeA, sharedpolicy.ResolveParams{})
	}()
	t.Cleanup(func() { held.release(); <-done })
	<-held.entered

	for _, c := range []struct {
		what string
		from qopt
	}{
		{"plain DNS on FREE_IP", qopt{t: listen.TCP, src: stranger, free: true}},
		{"DoT", qopt{t: listen.DoT, sni: testZone}},
	} {
		// A miss each time.
		w.cache.Purge(cache.Shared)
		before := w.back.total.Load()
		wantA(t, c.what, w.call(c.from, name, dns.TypeA), "17.253.1.1")
		if w.back.total.Load() != before+1 {
			t.Fatalf("%s: the identified resolver was not asked", c.what)
		}
		select {
		case <-done:
			t.Fatalf("%s: the free fetch ended before the answer, so the test proved nothing", c.what)
		default:
		}
	}
	if n := r.srv.MissesInFlight(); n != 0 {
		t.Fatalf("%d free misses: a row with no wildcard used the free path", n)
	}
}

// The answer is in the shared segment under its byte budget and its order of use, as an
// identified answer is: the free segment's flood does not push it out and identified
// lookups do, together with an identified entry of the same age.
//
// Mutations: the unidentified lookup stored in the free segment (it is not in the shared
// one); the row's answer kept apart from the segment's budget, so that nothing evicts it.
func TestNoIdentitySystemNameIsEvictedAsAnIdentifiedEntry(t *testing.T) {
	const system, twin = "captive.apple.com", "twin.example.com"
	w := newWorld(t)
	// Small enough to fill: 8 KiB a shard, a handful of answers each.
	w.cache = cache.New(cache.Config{SharedBytes: 128 << 10, FreeBytes: 128 << 10})
	w.res.Cache = w.cache
	key := func(name string) cache.Key {
		return cache.KeyOf(names.MustString(name), dns.TypeA, dns.ClassINET, sharedpolicy.ResolveParams{}, "")
	}
	stored := func(name string) bool {
		_, ok := w.cache.Peek(cache.Shared, key(name))
		return ok
	}

	wantA(t, "stranger", w.call(qopt{t: listen.TCP, src: stranger, free: true}, system, dns.TypeA), "17.253.1.1")
	wantA(t, "identified", w.dot(epB, twin, dns.TypeA), "192.0.2.99")
	if !stored(system) || !stored(twin) {
		t.Fatalf("stored in the shared segment: system name %t, identified name %t", stored(system), stored(twin))
	}

	const fill = 2000 // many times what a segment holds
	free := &policy.Resolver{Cache: w.cache, Segment: cache.Free, Backend: newFakeBackend(), Deadline: 2 * time.Second}
	for i := range fill {
		n := names.MustString(fmt.Sprintf("f%d.fill.example.com", i))
		if _, err := free.Lookup(context.Background(), n, dns.TypeA, sharedpolicy.ResolveParams{}); err != nil {
			t.Fatal(err)
		}
	}
	if w.cache.Stats(cache.Free).Evicted == 0 {
		t.Fatal("the free segment was not filled")
	}
	if !stored(system) || !stored(twin) {
		t.Fatalf("after the free segment's flood: system name %t, identified name %t", stored(system), stored(twin))
	}

	for i := range fill {
		w.dot(epB, fmt.Sprintf("s%d.fill.example.com", i), dns.TypeA)
	}
	if stored(system) || stored(twin) {
		t.Fatalf("after %d identified lookups: system name %t, identified name %t: both are to be evicted", fill, stored(system), stored(twin))
	}
}
