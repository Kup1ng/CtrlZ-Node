package policy

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
)

var setKey = [16]byte{4, 4, 4, 4, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}

func setTable(t *testing.T, kind gtable.Kind, version uint64, key [16]byte, rows ...string) *gtable.Table {
	t.Helper()
	var es []gtable.Entry
	for i, r := range rows {
		n := names.MustString(r)
		es = append(es, gtable.Entry{Name: append([]byte(nil), n.Wire()...), Exact: i%2 == 1, Wire: uint32(i + 1)})
	}
	d, err := (&gtable.Builder{Kind: kind, CatalogVersion: version, Key: key, Entries: es}).Build()
	if err != nil {
		t.Fatal(err)
	}
	tb, err := gtable.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

// A set with no list answers true for every name, a nil set too: the node with no
// catalogue yet turns every Redirect into Bypass (D42 fails closed, p6-catalog 11.3).
func TestNeverProxiedWithoutAListIsTrueForEveryName(t *testing.T) {
	for _, set := range []*CatalogSet{nil, {}, {Cat: &Catalog{}, Version: 7}} {
		for _, in := range []string{"example.com", "example.ir", "digikala.com", "a.b.c.d.e.f.g.h.i.example.org"} {
			if !set.NeverProxied(names.MustString(in)) {
				t.Errorf("set %+v: %s is proxiable with no list", set, in)
			}
		}
	}
}

func TestNeverProxiedOverTheTable(t *testing.T) {
	nr := setTable(t, gtable.KindNoRedirect, 12, setKey, "digikala.com", "shop.example.com")
	c, err := NewCatalog(nil, nil, nil, nr, Rewrite{})
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != 12 || c.Key != setKey {
		t.Errorf("catalog version %d key %x", c.Version, c.Key)
	}
	set, err := NewCatalogSet(c)
	if err != nil {
		t.Fatal(err)
	}
	if set.Version != 12 || set.Cat != c || set.NoRedirect == nil {
		t.Fatalf("set %+v", set)
	}
	for in, want := range map[string]bool{
		"digikala.com": true, "www.digikala.com": true, "shop.example.com": true, "www.shop.example.com": false,
		"example.com": false, "example.ir": true, "example.xn--mgba3a4f16a": true, "example.net": false,
	} {
		if got := set.NeverProxied(names.MustString(in)); got != want {
			t.Errorf("%s: %v, want %v", in, got, want)
		}
	}
}

func TestNewCatalogSetOfACatalogWithoutTheTableHasNoList(t *testing.T) {
	c, err := NewCatalog(setTable(t, gtable.KindService, 3, setKey, "svc.example.com"), nil, nil, nil, Rewrite{})
	if err != nil {
		t.Fatal(err)
	}
	set, err := NewCatalogSet(c)
	if err != nil {
		t.Fatal(err)
	}
	if set.NoRedirect != nil || !set.NeverProxied(names.MustString("example.com")) {
		t.Error("a catalogue with no never-proxied table must fail closed")
	}
	if _, err := NewCatalogSet(nil); err == nil {
		t.Error("a set of no catalog")
	}
}

// NewCatalog holds the never-proxied table to the rule of one key and one version: a
// table of another key would find no name, and "no name is Iranian" is the answer D42 must
// never give by accident.
func TestNewCatalogRefusesAMixedNoRedirectTable(t *testing.T) {
	svc := setTable(t, gtable.KindService, 5, setKey, "svc.example.com")
	other := setKey
	other[0]++
	for name, nr := range map[string]*gtable.Table{
		"another key":     setTable(t, gtable.KindNoRedirect, 5, other, "digikala.com"),
		"another version": setTable(t, gtable.KindNoRedirect, 6, setKey, "digikala.com"),
		"a filter table":  setTable(t, gtable.KindFilter, 5, setKey, "digikala.com"),
	} {
		if _, err := NewCatalog(svc, nil, nil, nr, Rewrite{}); err == nil {
			t.Errorf("%s was accepted as the never-proxied table", name)
		}
	}
	// Seen first or last, the rule is the same.
	if _, err := NewCatalog(nil, nil, nil, setTable(t, gtable.KindNoRedirect, 5, setKey, "a.example.ir"), Rewrite{}); err != nil {
		t.Errorf("the table alone: %v", err)
	}
	f := setTable(t, gtable.KindFilter, 6, setKey, "ads.example.com")
	if _, err := NewCatalog(nil, map[uint32]*gtable.Table{FilterWire(1, 1): f}, nil, setTable(t, gtable.KindNoRedirect, 5, setKey, "digikala.com"), Rewrite{}); err == nil {
		t.Error("a filter of version 6 beside a list of version 5 was accepted")
	}
}

// The list's depth must not widen the walk of the evaluator.
func TestNoRedirectDepthDoesNotWidenTheQueryWalk(t *testing.T) {
	nr := setTable(t, gtable.KindNoRedirect, 5, setKey, "a.b.c.d.e.f.g.example.com")
	svc := setTable(t, gtable.KindService, 5, setKey, "svc.com")
	c, err := NewCatalog(svc, nil, nil, nr, Rewrite{})
	if err != nil {
		t.Fatal(err)
	}
	if c.MaxDepth != svc.MaxLabels() {
		t.Errorf("MaxDepth %d, the service table's is %d", c.MaxDepth, svc.MaxLabels())
	}
}

// An empty never-proxied table is a builder that fetched nothing. Taken as the list it
// would say that no name but .ir is Iranian, and every Redirect would then be proxied.
func TestNewCatalogSetRefusesAnEmptyNeverProxiedTable(t *testing.T) {
	d, err := (&gtable.Builder{Kind: gtable.KindNoRedirect, CatalogVersion: 12, Key: setKey}).Build()
	if err != nil {
		t.Fatal(err)
	}
	tb, err := gtable.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	c, err := NewCatalog(nil, nil, nil, tb, Rewrite{})
	if err != nil {
		t.Fatal(err)
	}
	if set, err := NewCatalogSet(c); err == nil || set != nil {
		t.Errorf("an empty never-proxied table made a set: %v, %v", set, err)
	}
}
