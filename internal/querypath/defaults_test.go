package querypath

import (
	"sync/atomic"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/catalog"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog/catalogtest"
	"github.com/Kup1ng/CtrlZ-Node/internal/geo"
)

// fakeNode is the part of the dns role the defaults read, with a set that a test swaps the way
// dnsrole does on a catalog message.
type fakeNode struct {
	set atomic.Pointer[catalog.Set]
	geo *geo.Geo
}

func (f *fakeNode) Catalog() *catalog.Set { return f.set.Load() }
func (f *fakeNode) CatalogSet() *sharedpolicy.CatalogSet {
	if s := f.set.Load(); s != nil {
		return s.Policy
	}
	return nil
}
func (f *fakeNode) Geo() *geo.Geo { return f.geo }

// N1C-r1-1: the D42 guarantee is carried by the three defaults of New. With no set every name is
// never-proxied (every Redirect is Bypass); once a set arrives its list decides, and the geosite
// rules follow the set in force. Reverting NeverProxied to an interim predicate, or dropping the
// Geo or GeoView default, fails here.
func TestDefaultsFollowTheSetInForce(t *testing.T) {
	dir := t.TempDir()
	w := catalogtest.New(t, 1, 1)
	w.Install(t, dir)
	node := &fakeNode{geo: &geo.Geo{}}
	opt := withNodeDefaults(node, Options{})
	if opt.NeverProxied == nil || opt.Geo == nil || opt.GeoView == nil {
		t.Fatalf("a default is missing: %v %v %v", opt.NeverProxied == nil, opt.Geo == nil, opt.GeoView == nil)
	}
	if opt.GeoView != any(node.geo) {
		t.Fatal("GeoView is not the node's GeoIP pair")
	}
	nm := func(s string) names.Name { return names.MustString(s) }
	example, bank, ir := nm("example.com"), nm("www.bank.example"), nm("digikala.ir")
	if !opt.NeverProxied(example) || !opt.NeverProxied(bank) {
		t.Fatal("with no set a name may be proxied: every Redirect must be Bypass")
	}
	if opt.Geo.Has("geosite:ir", &ir) {
		t.Fatal("geosite:ir answered yes with no set")
	}
	set, err := catalog.Open(dir, w.Ref, catalog.OpenOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = set.Close() })
	node.set.Store(set)
	if opt.NeverProxied(example) {
		t.Fatal("the set's list does not decide: a name outside it is still never-proxied")
	}
	if !opt.NeverProxied(bank) {
		t.Fatal("a name of the never-proxied list is proxied")
	}
	if !opt.Geo.Has("geosite:ir", &ir) || !opt.Geo.Has("geosite:ir", &bank) {
		t.Fatal("geosite:ir does not follow the set in force")
	}
	// A caller's own predicate is kept.
	own := func(names.Name) bool { return false }
	if withNodeDefaults(node, Options{NeverProxied: own}).NeverProxied(bank) {
		t.Fatal("the caller's predicate was replaced")
	}
}
