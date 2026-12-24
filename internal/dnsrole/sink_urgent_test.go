package dnsrole

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// A newly cut Endpoint does not wait for the 5 s tick: the stats go at the next second, once.
// Mutants: urgent is never asked; it is asked only on the 5th second.
func TestAnUrgentChangeSendsTheStatsAtTheNextSecond(t *testing.T) {
	var sent []sock.Stats
	s := newSink(func(m *sock.Msg) bool {
		if m.Type == sock.TypeStats {
			sent = append(sent, *m.Stats)
		}
		return true
	})
	changed := false
	s.SetStats(func() sock.Stats { return sock.Stats{CutTotal: 1} })
	s.SetUrgent(func() bool { was := changed; changed = false; return was })
	s.tickStats(1)
	if len(sent) != 0 {
		t.Fatal("sent with nothing urgent")
	}
	changed = true
	s.tickStats(2)
	s.tickStats(3)
	if len(sent) != 1 || sent[0].CutTotal != 1 {
		t.Fatalf("%d sends after one change", len(sent))
	}
	s.tickStats(5)
	if len(sent) != 2 {
		t.Fatalf("the 5 s tick: %d sends", len(sent))
	}
}
