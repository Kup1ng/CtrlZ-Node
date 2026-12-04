// Package noredirect is the one definition of "a name that is never proxied" (D42,
// contract 10.5). The panel's write path calls Pattern to refuse a Redirect on such a
// pattern, and the evaluator calls Name to turn a Redirect on such a name into Bypass, so
// the two cannot disagree about which names are Iranian.
//
// The package holds no list. The list is catalog_no_redirect_domain, and the caller
// brings it as a List. The panel brings the rows that matter to the question in hand as
// Entries: Suffixes and PatternSuffixes say which canonical texts to look up, so a caller
// with a database asks for exactly those. A node brings the table of the catalogue
// version, a gtable of kind KindNoRedirect, through FromTable. Both go through NameIn,
// so the write path and the evaluator cannot disagree about a name.
package noredirect

import (
	"errors"
	"fmt"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/rules"
)

// MaxLabels is the most labels an entry may have (the CHECK of catalog_no_redirect_domain),
// so it is also the deepest suffix a lookup has to try.
const MaxLabels = 8

// Scope says what an entry covers.
type Scope uint8

const (
	// ScopeDomain covers the name and everything under it.
	ScopeDomain Scope = 1
	// ScopeHost covers that exact name only.
	ScopeHost Scope = 2
)

// List answers what a suffix of a name is on the never-proxied list. domain says an entry
// covers that suffix and everything under it, host says an entry covers that exact name
// only. suffix is a suffix of the name being judged of at most MaxLabels labels; a list
// never sees a deeper one, because no entry has more labels.
type List interface {
	Scope(suffix names.Name) (domain, host bool)
}

// Entries maps the canonical text of an entry (lower case, LDH labels, an IDN as its
// A-label, no dots at the ends) to its scope.
type Entries map[string]Scope

// Scope implements List.
func (e Entries) Scope(suffix names.Name) (domain, host bool) {
	s := e[suffix.String()]
	return s == ScopeDomain, s == ScopeHost
}

// FromTable returns the List of a table of kind KindNoRedirect: a domain entry is a suffix
// key of the table, a host entry an exact key (contract 9.4). The table is read where it
// lies, so a table that is mapped from disk is not copied. A table of another kind is
// refused: a filter table has the same entry, and taking one for the list would make a
// blocklist the set of names that are never proxied.
func FromTable(t *gtable.Table) (List, error) {
	if t == nil {
		return nil, errors.New("noredirect: no table")
	}
	if t.Kind() != gtable.KindNoRedirect {
		return nil, fmt.Errorf("noredirect: a table of kind %d is not the never-proxied list", t.Kind())
	}
	return tableList{t}, nil
}

type tableList struct{ t *gtable.Table }

// Scope implements List. One hash of the suffix gives both probes (contract 2.3).
func (l tableList) Scope(suffix names.Name) (domain, host bool) {
	if suffix.Labels() > l.t.MaxLabels() {
		return false, false
	}
	h := names.Hash64(l.t.Key(), suffix.Wire())
	return l.t.Contains(names.SuffixKey(h)), l.t.Contains(names.ExactKey(h))
}

// The two built-in top-level domains: .ir, and .ایران in its A-label form. A U-label is
// turned into the A-label by names.ParseUser before it reaches any function here, so the
// two spellings are one name.
const (
	tldIR   = "ir"
	tldIran = "xn--mgba3a4f16a"
)

func iranianTLD(label []byte) bool {
	s := string(label)
	return s == tldIR || s == tldIran
}

// Suffixes returns the canonical texts of the suffixes of n that an entry can equal: the
// last 1 to MaxLabels labels, and so n itself when it is short enough, longest first.
func Suffixes(n names.Name) []string {
	var out []string
	for _, k := range n.Suffixes(MaxLabels) {
		s, err := names.FromCanonicalWire(n.SuffixWire(k))
		if err != nil {
			continue
		}
		out = append(out, s.String())
	}
	return out
}

// Name reports whether n is Iranian: at or under .ir or .ایران, at or under a domain
// entry, or equal to a host entry. It is NameIn over Entries.
func Name(n names.Name, e Entries) bool { return NameIn(n, e) }

// NameIn is Name over any List. A nil List holds no entry, so only the two top-level
// domains count: a caller that has no list at all must not use it to mean "nothing is
// never proxied" (policy.CatalogSet.NeverProxied answers true there).
func NameIn(n names.Name, l List) bool {
	if n.Labels() == 0 {
		return false
	}
	if iranianTLD(n.Label(n.Labels() - 1)) {
		return true
	}
	for _, k := range n.Suffixes(MaxLabels) {
		s, err := names.FromCanonicalWire(n.SuffixWire(k))
		if err != nil {
			continue
		}
		if l == nil {
			continue
		}
		domain, host := l.Scope(s)
		// A host entry is an exact name: only the whole of n can equal it.
		if domain || (host && k == n.Labels()) {
			return true
		}
	}
	return false
}

// literal returns the name a pattern is judged by: the name itself for a domain, the
// literal suffix right of the star for a wildcard. ok is false for a pattern that
// matches no name (a country or an AS).
func literal(p rules.Pattern) (names.Name, bool) {
	switch p.Kind {
	case rules.KindDomain, rules.KindSubdomains, rules.KindGlob:
		n, err := names.FromCanonicalWire(p.LiteralSuffix())
		return n, err == nil
	}
	return names.Name{}, false
}

// PatternSuffixes returns the canonical texts Pattern will look up in Entries, so a caller
// can fetch only those rows.
func PatternSuffixes(p rules.Pattern) []string {
	n, ok := literal(p)
	if !ok {
		return nil
	}
	return Suffixes(n)
}

// Pattern reports whether a rule pattern is Iranian, which is what the write path refuses
// a Redirect for:
//
//   - a domain pattern whose own name is Iranian (Name);
//   - a wildcard whose literal suffix is at or under .ir or .ایران or at or under a domain
//     entry. A host entry does not count: the wildcard never matches its suffix itself, and
//     the names below the suffix that are Iranian are left to the evaluator;
//   - a destination country pattern @IR. A negated one (!@IR) is not.
func Pattern(p rules.Pattern, e Entries) bool {
	switch p.Kind {
	case rules.KindDestCC:
		return !p.Negated && string(p.CC[:]) == "IR"
	case rules.KindDomain:
		n, ok := literal(p)
		return ok && Name(n, e)
	case rules.KindSubdomains, rules.KindGlob:
		n, ok := literal(p)
		if !ok || n.Labels() == 0 {
			return false
		}
		if iranianTLD(n.Label(n.Labels() - 1)) {
			return true
		}
		for _, k := range n.Suffixes(MaxLabels) {
			s, err := names.FromCanonicalWire(n.SuffixWire(k))
			if err == nil && e[s.String()] == ScopeDomain {
				return true
			}
		}
	}
	return false
}
