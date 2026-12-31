package pairid

import (
	"bytes"
	"testing"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
)

// The pair of an Endpoint (contract 8a.2 step 2). The Panel writes 16 zero bytes for every
// Endpoint of v1, so that case is the one every real record takes. The other rows are the
// trust side: a pair that exists is that pair, also without a fallback, and nothing is
// invented where the table has no global pair.
func TestOfReadsAPairIDAsStep2Says(t *testing.T) {
	id := func(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }
	global := &policyv1.Pair{PairId: id(1), Primary: id(0xa0), Fallback: id(0xa1)}
	other := &policyv1.Pair{PairId: id(2), Primary: id(0xa2), Fallback: id(0xa3)}
	lone := &policyv1.Pair{PairId: id(3), Primary: id(0xa4)}
	// The global pair is not the first one, so "the first pair" is not mistaken for it.
	full := &policyv1.PairTable{GlobalPairId: id(1), Pairs: []*policyv1.Pair{other, global, lone}}
	noGlobal := &policyv1.PairTable{Pairs: []*policyv1.Pair{other, lone}}
	lostGlobal := &policyv1.PairTable{GlobalPairId: id(9), Pairs: []*policyv1.Pair{other}}

	for _, c := range []struct {
		label string
		pt    *policyv1.PairTable
		id    []byte
		want  *policyv1.Pair
	}{
		{"16 zero bytes, what the Panel writes", full, make([]byte, 16), global},
		{"an empty id", full, nil, global},
		{"an id the table does not hold", full, id(7), global},
		{"a short id", full, []byte{2}, global},
		{"the global pair by its own id", full, id(1), global},
		{"another pair", full, id(2), other},
		{"a pair with no fallback", full, id(3), lone},
		{"no global pair, a zero id", noGlobal, make([]byte, 16), nil},
		{"no global pair, an empty id", noGlobal, nil, nil},
		{"no global pair, a named pair", noGlobal, id(2), other},
		{"a global pair id that names no pair", lostGlobal, make([]byte, 16), nil},
		{"a table with no pair", &policyv1.PairTable{}, make([]byte, 16), nil},
		{"no table", nil, make([]byte, 16), nil},
	} {
		if got := Of(c.pt, c.id); got != c.want {
			t.Errorf("%s: got %v, want %v", c.label, got, c.want)
		}
	}
}
