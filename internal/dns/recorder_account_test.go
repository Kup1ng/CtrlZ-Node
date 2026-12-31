package dns

import (
	"bytes"
	"testing"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
)

// The Event names the account the Endpoint counts in: the record's account_hash, else the
// Endpoint id. The recorder bounds an account's log rows of a day with it (p5-analytics 4.3),
// so a wrong one here charges one user for another.
//
// Mutations: the Endpoint id always used (two Endpoints of one account look like two); no
// account set for a refusal or for an Endpoint without a hash (it arrives zero); the field of
// a pooled Event kept from the query before.
func TestRecorderEventNamesTheAccount(t *testing.T) {
	account := epID(0x5a)
	w := newWorldTuned(t, func(in *image.Input, _ func(string, []byte, [32]byte)) {
		for _, id := range []byte{epB, epC, epF} {
			in.Endpoints[epID(id)].AnalyticsLevel = lvlFull
		}
		// B and C are one user's; F's record names no account.
		for _, id := range []byte{epB, epC} {
			in.Endpoints[epID(id)].AccountHash = bytes.Clone(account[:])
		}
	})
	l := &evlog{}
	w.h.cfg.Recorder = l

	// In turn, so that a pooled Event still holds the account of the query before.
	for i := range 3 {
		w.dot(epB, "www.example.com", dns.TypeA)
		if e := one(t, l, "B"); e.Account != account || e.Endpoint != epID(epB) {
			t.Fatalf("round %d, B: account %x", i, e.Account)
		}
		w.dot(epF, "www.example.com", dns.TypeA)
		if e := one(t, l, "F"); e.Account != epID(epF) {
			t.Fatalf("round %d, F, whose record names no account: %x", i, e.Account)
		}
		// C is hard_disabled: the refusal is the same user's as B.
		w.dot(epC, "www.example.com", dns.TypeA)
		if e := one(t, l, "C"); e.Account != account || e.Refusal == 0 {
			t.Fatalf("round %d, C refused: account %x", i, e.Account)
		}
	}
}
