package dns

// The memory of names with no A (p4b-proxy 5.3, T404-SEC-2) with two tenants behind their own
// sources, over the real resolver and the fake backend.

import (
	"context"
	"errors"
	"net/netip"
	"strconv"
	"testing"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/cache"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

// failsFor is the fake backend with one account's lookups failing.
type failsFor struct {
	*fakeBackend
	account account.ID
	err     error
}

func (b failsFor) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	if id, ok := account.From(ctx); ok && id == b.account {
		return nil, "", b.err
	}
	return b.fakeBackend.Exchange(ctx, req)
}

// Account A's lookup of an Iranian-hosted name is turned away for its share of the streams, or is
// asked and fails. B's connection to the same name asks for itself and leaves through direct. A
// lookup that was turned away asked nothing: A gets no verdict and no mark, while one that failed
// is remembered for A, which goes to the location by name. It fails when a turned-away lookup is
// marked or given a verdict, and when a mark is not of its account.
func TestOneAccountsLookupNeverDecidesAnothers(t *testing.T) {
	turned := errors.New("the account holds its share of the streams")
	for _, tc := range []struct {
		name  string
		err   error
		marks int
	}{{"turned away", turned, 0}, {"asked and failed", errors.New("backend down"), 1}} {
		t.Run(tc.name, func(t *testing.T) {
			w, g, _ := newProxyWorld(t)
			w.res.Shed = func(err error) bool { return errors.Is(err, turned) }
			w.h.cfg.LookupTurned = w.res.LookupTurned
			w.res.Backend = failsFor{w.back, account.ID(eid(epP1)), tc.err}
			for len(g.warm) < cap(g.warm) { // nothing puts the name in the cache ahead of the verdicts
				g.warm <- struct{}{}
			}
			const name = "ir.example.com"
			w.dot(epP1, name, dns.TypeA)   // A, from 127.0.0.1
			w.plain(epP2, name, dns.TypeA) // B, from its own address
			w.cache.Purge(cache.Shared)    // what the queries looked up has expired
			a := g.look(1, name)
			if tc.err == turned && a.Kind != sock.VerdictNone {
				t.Fatalf("A with nothing asked: %+v", a)
			}
			if tc.err != turned && (a.Kind != sock.VerdictProxy || a.Targets[0].Host != name) {
				t.Fatalf("A with a failed lookup goes to its location by name: %+v", a)
			}
			g.mu.Lock()
			marks := g.noA.n
			g.mu.Unlock()
			if marks != tc.marks {
				t.Fatalf("%d marks, want %d", marks, tc.marks)
			}
			b := g.Lookup(context.Background(), 2, netip.MustParseAddr("127.0.0."+itoa(int(epP2))), wn(name), 443)
			if b.Kind != sock.VerdictProxy || len(b.Targets) == 0 || b.Targets[0].Host != "5.200.1.1" {
				t.Fatalf("B did not leave through direct by the address it asked for: %+v", b)
			}
		})
	}
}

// One account fills its marks: its own are forgotten and no other account's. The node's bound
// forgets all. It fails when an account may take the whole table.
func TestTheMarksOfOneAccountAreBounded(t *testing.T) {
	var m noAMarks
	one, two := [16]byte{1}, [16]byte{2}
	m.put(two, "kept", noAMark{})
	for i := range maxNoAAccount {
		m.put(one, strconv.Itoa(i), noAMark{})
	}
	m.put(one, "0", noAMark{gated: true}) // known already: nothing is forgotten
	if m.n != maxNoAAccount+1 {
		t.Fatalf("%d marks", m.n)
	}
	m.put(one, "over", noAMark{})
	if m.n != 2 {
		t.Fatalf("%d marks after the account's bound", m.n)
	}
	if _, ok := m.get(two, "kept"); !ok {
		t.Fatal("another account's mark went with it")
	}
	for i := range maxNoA/maxNoAAccount + 1 {
		for k := range maxNoAAccount {
			m.put([16]byte{3, byte(i)}, strconv.Itoa(k), noAMark{})
		}
	}
	if m.n > maxNoA {
		t.Fatalf("%d marks on the node", m.n)
	}
}
