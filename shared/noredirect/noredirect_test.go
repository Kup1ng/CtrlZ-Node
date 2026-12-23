package noredirect

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/rules"
)

var testEntries = Entries{"digikala.com": ScopeDomain, "shop.example.com": ScopeHost}

func TestNameAndPattern(t *testing.T) {
	for _, c := range []struct {
		in   string
		want bool
	}{
		{"example.ir", true}, {"example.xn--mgba3a4f16a", true}, {"www.digikala.com", true},
		{"shop.example.com", true}, {"www.shop.example.com", false}, {"example.com", false},
		{"*.digikala.com", true}, {"*.shop.example.com", false}, {"@IR", true}, {"!@IR", false},
	} {
		p, err := rules.Parse(c.in)
		if err != nil {
			t.Fatalf("%s: %v", c.in, err)
		}
		if got := Pattern(p, testEntries); got != c.want {
			t.Errorf("Pattern(%s) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestNameEntryAboveTheLabelBoundIsNeverFound(t *testing.T) {
	// A name of 10 labels is judged by its last 8 only: an entry has at most 8 labels, so a
	// lookup of the whole name could never match and Suffixes must not ask for it.
	n := names.MustString("a.b.c.d.e.f.g.h.example.com")
	for _, s := range Suffixes(n) {
		if len(s) > 0 && countDots(s)+1 > MaxLabels {
			t.Errorf("suffix %q has more than %d labels", s, MaxLabels)
		}
	}
	if !Name(n, Entries{"d.e.f.g.h.example.com": ScopeDomain}) {
		t.Error("an entry of 6 labels under a 10 label name must match")
	}
	if Name(n, Entries{"a.b.c.d.e.f.g.h.example.com": ScopeHost}) {
		t.Error("a host entry longer than the bound is not a valid entry and must not match")
	}
}

func countDots(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '.' {
			n++
		}
	}
	return n
}

var tableKey = [16]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 1, 2, 3, 4, 5, 6}

func wireOf(s string) []byte {
	n := names.MustString(s)
	return append([]byte(nil), n.Wire()...)
}

// tableOf builds the never-proxied table of a set of entries, the way the catalogue build
// does: a domain entry is a suffix key and a host entry an exact key.
func tableOf(t *testing.T, e Entries) *gtable.Table {
	t.Helper()
	var es []gtable.Entry
	for text, sc := range e {
		n := names.MustString(text)
		es = append(es, gtable.Entry{Name: append([]byte(nil), n.Wire()...), Exact: sc == ScopeHost})
	}
	d, err := (&gtable.Builder{Kind: gtable.KindNoRedirect, CatalogVersion: 3, Key: tableKey, Entries: es}).Build()
	if err != nil {
		t.Fatal(err)
	}
	tb, err := gtable.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

// The same names, judged by Entries and by the table made of them, must agree: that is
// what lets the write path (rows) and the node (table) share one answer.
func TestFromTableAgreesWithEntries(t *testing.T) {
	e := Entries{
		"digikala.com": ScopeDomain, "shop.example.com": ScopeHost, "a.b.c.d.e.f.g.h": ScopeDomain,
		"x.y.z.w.v.u.t.s": ScopeHost, "bank.example.org": ScopeDomain,
	}
	l, err := FromTable(tableOf(t, e))
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range []string{
		"digikala.com", "www.digikala.com", "a.b.c.digikala.com", "mydigikala.com", "com",
		"shop.example.com", "www.shop.example.com", "example.com", "bank.example.org", "pay.bank.example.org",
		"example.org", "example.ir", "ir", "example.xn--mgba3a4f16a", "example.net",
		"a.b.c.d.e.f.g.h", "z.a.b.c.d.e.f.g.h", "x.y.z.w.v.u.t.s", "q.x.y.z.w.v.u.t.s",
		"deep.deeper.a.b.c.d.e.f.g.h", "one.two.three.four.five.six.seven.eight.nine.example.com",
	} {
		n := names.MustString(in)
		if got, want := NameIn(n, l), Name(n, e); got != want {
			t.Errorf("%s: table says %v, entries say %v", in, got, want)
		}
	}
}

func TestFromTableScopeIsSuffixAgainstExactKey(t *testing.T) {
	l, err := FromTable(tableOf(t, Entries{"digikala.com": ScopeDomain, "shop.example.com": ScopeHost}))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		in           string
		domain, host bool
	}{
		{"digikala.com", true, false}, {"shop.example.com", false, true}, {"example.com", false, false},
		{"www.digikala.com", false, false},
	} {
		d, h := l.Scope(names.MustString(c.in))
		if d != c.domain || h != c.host {
			t.Errorf("Scope(%s) = %v, %v; want %v, %v", c.in, d, h, c.domain, c.host)
		}
	}
}

func TestFromTableRefusesWhatIsNotTheList(t *testing.T) {
	if _, err := FromTable(nil); err == nil {
		t.Error("a nil table was taken")
	}
	d, err := (&gtable.Builder{Kind: gtable.KindFilter, CatalogVersion: 3, Key: tableKey, Entries: []gtable.Entry{{Name: wireOf("ads.example.com")}}}).Build()
	if err != nil {
		t.Fatal(err)
	}
	f, err := gtable.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FromTable(f); err == nil {
		t.Error("a filter table was taken for the never-proxied list")
	}
}

func TestNameInNilListKnowsOnlyTheTLDs(t *testing.T) {
	if !NameIn(names.MustString("example.ir"), nil) || NameIn(names.MustString("digikala.com"), nil) {
		t.Error("a nil list is the two top-level domains and nothing else")
	}
	if NameIn(names.Name{}, Entries{"digikala.com": ScopeDomain}) {
		t.Error("the root is never Iranian")
	}
}
