// Package pairid reads an Endpoint's pair_id against a PairTable. It is the one place on
// the node that says which pair an Endpoint belongs to, so that the DNS answers, the
// Grants and the peer channel cannot read one record in different ways.
//
// The rule is step 2 of contract 8a.2, which every reader of pair_id follows: an id that
// names a pair of the table means that pair; an empty id, or one that names no pair,
// means the global pair. In v1 the Panel writes 16 zero bytes for every Endpoint (D30),
// which names no pair, so a reader that took only an empty id as the global pair found no
// pair for any real Endpoint.
//
// The zone answers do not come here: zone.Target applies the same step to its zone.Table.
package pairid

import (
	"bytes"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
)

// Partner is the other member of the pair that the node self is in: the pair peer of
// p4b-proxy 4.5, for the peer channel and for dns's memory of it alike. It is false when
// self is in no pair with two members; a pair with no fallback has no peer for either.
func Partner(pt *policyv1.PairTable, self [16]byte) (peer [16]byte, ok bool) {
	for _, p := range pt.GetPairs() {
		if len(p.GetPrimary()) != 16 || len(p.GetFallback()) != 16 {
			continue
		}
		switch self {
		case [16]byte(p.Primary):
			return [16]byte(p.Fallback), true
		case [16]byte(p.Fallback):
			return [16]byte(p.Primary), true
		}
	}
	return peer, false
}

// Of returns the pair of an Endpoint whose record says pairID. It returns nil when there
// is none: the id names no pair and the table has no global pair. A pair with no fallback
// is a pair like any other and is returned, so its Endpoints are never moved to the
// global pair; the caller looks at the members.
//
// A table older or newer than the record may not hold the pair the record names. The
// answer is then the global pair, which is also whose address the Endpoint's hostname
// answers on that table (zone.Target), so the Endpoint is served where its clients are
// sent.
func Of(pt *policyv1.PairTable, pairID []byte) *policyv1.Pair {
	globalID := pt.GetGlobalPairId()
	var global *policyv1.Pair
	for _, p := range pt.GetPairs() {
		// An empty id is no id on either side, never a name that matches an empty one.
		if len(pairID) != 0 && bytes.Equal(p.GetPairId(), pairID) {
			return p
		}
		if len(globalID) != 0 && bytes.Equal(p.GetPairId(), globalID) {
			global = p
		}
	}
	return global
}
