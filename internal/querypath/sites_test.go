package querypath

import (
	"sync/atomic"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Node/internal/catalog"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog/catalogtest"
)

type fakeSrc struct{ p atomic.Pointer[catalog.Set] }

func (f *fakeSrc) Catalog() *catalog.Set { return f.p.Load() }

// A Router that was built once keeps following the set in force: no set answers no, a set answers
// by its tables, and the next set answers by its own.
func TestSetSitesFollowTheSetInForce(t *testing.T) {
	dir := t.TempDir()
	w1, w2 := catalogtest.New(t, 1, 1), catalogtest.New(t, 2, 2)
	w1.Install(t, dir)
	w2.Install(t, dir)
	open := func(w *catalogtest.World) *catalog.Set {
		s, err := catalog.Open(dir, w.Ref, catalog.OpenOptions{})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		return s
	}
	src := &fakeSrc{}
	sites := setSites{src: src}
	has := func(tag, name string) bool { n := names.MustString(name); return sites.Has(tag, &n) }
	if has("geosite:ir", "digikala.ir") || has("geosite:svc-7", "video.example") {
		t.Fatal("a node with no set answered yes")
	}
	src.p.Store(open(w1))
	if !has("geosite:ir", "digikala.ir") || !has("geosite:ir", "x.bank.example") || !has("geosite:svc-7", "a.video.example") || has("geosite:svc-8", "a.video.example") {
		t.Fatal("the set in force does not answer")
	}
	src.p.Store(nil)
	if has("geosite:ir", "digikala.ir") {
		t.Fatal("a node that lost its set answered yes")
	}
}
