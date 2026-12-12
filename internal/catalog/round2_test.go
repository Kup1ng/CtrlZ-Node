package catalog

import (
	"context"
	"strings"
	"testing"
)

// N1C-r2-1 and N1C-r2-4: a fault of the host that lasts removes nothing and fetches nothing, so the
// node cannot take a new set; the operator must be told, and the alert ends with the fault.
func TestAFaultOfTheHostThatLastsRaisesCatalogFetchAndEndsWithIt(t *testing.T) {
	w1, w2 := newWorld(t, 1, 1), newWorld(t, 2, 2)
	h := newHub(w1, w2)
	r := newRig(t, h)
	r.mustServe(w1)

	// The agent restarts on a host that cannot open its files: Start judges nothing and says so.
	r2 := &rig{t: t, dir: r.dir, hub: h, free: 100 << 30}
	r2.build()
	r2.m.open = failOpen
	r2.m.Start()
	if !strings.Contains(r2.alerts(), AlertFetch) {
		t.Fatalf("Start met a fault of the host and raised nothing: %s", r2.alerts())
	}

	// A new set arrives while the fault lasts: the pass retries and raises the alert each time.
	r2.mu.Lock()
	r2.alert = nil
	r2.mu.Unlock()
	r2.m.SetTarget(w2.ref)
	if err := r2.m.Converge(context.Background()); err == nil {
		t.Fatal("a pass that could not read its files reported success")
	}
	if !strings.Contains(r2.alerts(), AlertFetch) {
		t.Fatalf("a pass that met a fault of the host raised nothing: %s", r2.alerts())
	}

	// The fault ends: the set is taken and the alert is cleared.
	r2.m.open = nil
	if err := r2.m.Converge(context.Background()); err != nil {
		t.Fatalf("after the fault: %v", err)
	}
	r2.mu.Lock()
	got := strings.Join(r2.clear, ",")
	r2.mu.Unlock()
	if !strings.Contains(got, AlertFetch) {
		t.Fatalf("catalog_fetch was not cleared when the pass succeeded (cleared: %s)", got)
	}
}
