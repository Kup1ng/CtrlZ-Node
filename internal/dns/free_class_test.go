package dns

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/freelimit"
)

// classBackend records, for each name, whether its fetch carried the mark of a
// source that may be spoofed. refuseUnverified makes it the full pool of that
// class: the marked fetches wait for release and are then turned away.
type classBackend struct {
	*fakeBackend
	refuseUnverified bool
	release, started chan struct{}

	mu         sync.Mutex
	unverified map[string][]bool
}

func (b *classBackend) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	spoofable := freelimit.Unverified(ctx)
	name := strings.ToLower(req.Question[0].Name)
	b.mu.Lock()
	if b.unverified == nil {
		b.unverified = map[string][]bool{}
	}
	b.unverified[name] = append(b.unverified[name], spoofable)
	b.mu.Unlock()
	if spoofable && b.refuseUnverified {
		b.started <- struct{}{}
		<-b.release
		return nil, "", errTestPoolFull
	}
	return b.fakeBackend.Exchange(ctx, req)
}

func (b *classBackend) classes(name string) []bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.unverified[dns.Fqdn(name)]
}

// The pools share out their streams by the class of the source, so the mark has to
// arrive at the Backend: over the shared fetch, which keeps nothing else of the
// query.
//
// Mutations: policy fetches on context.Background (no mark arrives); FreeServer
// marks every miss, or none.
func TestFreeMissCarriesTheClassOfItsSource(t *testing.T) {
	w := newWorld(t)
	r := newRig(t, w)
	b := &classBackend{fakeBackend: r.back}
	r.res.Backend = b
	for _, c := range []struct {
		name string
		opt  qopt
		want bool
	}{
		{"plain.example.com", freeUDP(stranger), true},
		{"cookie.example.com", freeUDPCookie(stranger), false},
		{"tcp.example.com", freeTCP(stranger), false},
	} {
		if rep := w.call(c.opt, c.name, dns.TypeA); !answered(rep, "192.0.2.99") {
			t.Fatalf("%s: %v", c.name, rcodeOf(rep))
		}
		if got := b.classes(c.name); len(got) != 1 || got[0] != c.want {
			t.Fatalf("%s: fetched with unverified = %v, want one fetch with %v", c.name, got, c.want)
		}
	}
}

// Every miss of a name shares one fetch. A proven source that joins a spoofable
// one's, which the pool then turns away, asks again with its own class.
//
// Mutation: the joined refusal is handed on (no second lookup): the TCP client is
// REFUSED for a name a spoofed flood asked first.
func TestFreeProvenMissDoesNotInheritARefusalOfTheSpoofable(t *testing.T) {
	w := newWorld(t)
	r := newRig(t, w)
	b := &classBackend{fakeBackend: r.back, refuseUnverified: true, release: make(chan struct{}), started: make(chan struct{}, 4)}
	r.res.Backend = b
	const name = "shared.example.com"

	var spoofed, proven string
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		spoofed = rcodeOf(w.call(freeUDP("100.66.1.1"), name, dns.TypeA))
	}()
	<-b.started
	wg.Add(1)
	go func() {
		defer wg.Done()
		proven = rcodeOf(w.call(freeTCP(stranger), name, dns.TypeA))
	}()
	// Nothing tells that a caller has joined a fetch. A proven miss that is late
	// starts its own and is answered too, so the sleep cannot fail a correct node.
	time.Sleep(200 * time.Millisecond)
	close(b.release)
	wg.Wait()
	if spoofed != "REFUSED" || proven != "NOERROR" {
		t.Fatalf("spoofed %s, proven %s; want REFUSED and NOERROR", spoofed, proven)
	}
}
