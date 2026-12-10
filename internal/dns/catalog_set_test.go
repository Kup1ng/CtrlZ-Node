package dns

import (
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"

	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
)

// K6 (p6-catalog 17.2): a query reads the CatalogSet pointer once. The function the Handler is
// given is the pointer load of the node, so one query is one call, however many steps look at the
// tables, and the set a query got is the set all of it used.
func TestAQueryReadsTheCatalogSetOnce(t *testing.T) {
	w := newWorld(t)
	var calls atomic.Int32
	set := &sharedpolicy.CatalogSet{}
	w.h.cfg.Catalog = func() *sharedpolicy.CatalogSet { calls.Add(1); return set }
	for _, c := range []struct {
		ep   byte
		name string
	}{{epA, "www.example.com"}, {epB, "ads.example.com"}, {epA, "allow.example.com"}} {
		calls.Store(0)
		w.plain(c.ep, c.name, dns.TypeA)
		if n := calls.Load(); n != 1 {
			t.Errorf("a query for %s read the set %d times", c.name, n)
		}
	}
}

// Two tenants read the one set: the catalogue is global, and a swap changes what both are judged by
// at the same instant (p6-catalog 17.1: nothing here is a tenant's).
func TestTwoTenantsAreJudgedByTheSameSetAfterASwap(t *testing.T) {
	w := newWorld(t)
	var cur atomic.Pointer[sharedpolicy.CatalogSet]
	cur.Store(&sharedpolicy.CatalogSet{})
	var seen [2]atomic.Pointer[sharedpolicy.CatalogSet]
	i := 0
	w.h.cfg.Catalog = func() *sharedpolicy.CatalogSet { s := cur.Load(); seen[i].Store(s); return s }
	i = 0
	w.plain(epA, "www.example.com", dns.TypeA)
	i = 1
	w.plain(epB, "www.example.com", dns.TypeA)
	if seen[0].Load() != seen[1].Load() || seen[0].Load() == nil {
		t.Fatal("the two tenants were not judged by one set")
	}
	next := &sharedpolicy.CatalogSet{Version: 2}
	cur.Store(next)
	i = 0
	w.plain(epA, "www.example.com", dns.TypeA)
	i = 1
	w.plain(epB, "www.example.com", dns.TypeA)
	if seen[0].Load() != next || seen[1].Load() != next {
		t.Fatal("a swap did not reach both tenants")
	}
}
