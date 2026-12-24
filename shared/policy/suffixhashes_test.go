package policy

import (
	"math/rand"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/names"
)

// get must equal a direct hash for every depth, in any order and however often
// it is asked, across the inline cache and the heap tail behind it.
func TestSuffixHashesEqualDirectHashes(t *testing.T) {
	key := [16]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	for _, labels := range []int{1, 2, 7, 8, 9, 20, 60, 100} {
		n := names.MustString(strings.Repeat("a.", labels-1) + "b")
		if n.Labels() != labels {
			t.Fatalf("built %d labels, want %d", n.Labels(), labels)
		}
		var s suffixHashes
		s.init(key, &n)
		order := rand.New(rand.NewSource(int64(labels))).Perm(labels + 1)
		for round := 0; round < 2; round++ {
			for _, k := range order {
				if got, want := s.get(k), names.Hash64(key, n.SuffixWire(k)); got != want {
					t.Fatalf("%d labels, suffix %d: %x, want %x", labels, k, got, want)
				}
			}
		}
		// Reusing the cache for another name must not leak the first name's hashes.
		m := names.MustString("other.example")
		s.init(key, &m)
		for k := 0; k <= m.Labels(); k++ {
			if got, want := s.get(k), names.Hash64(key, m.SuffixWire(k)); got != want {
				t.Fatalf("after init, suffix %d: %x, want %x", k, got, want)
			}
		}
	}
}
