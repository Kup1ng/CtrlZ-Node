package apply_test

import (
	"bytes"
	"context"
	"testing"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
)

// catRef is a reference the wire validator takes: a key, one table of each of the kinds a
// version has and a rewrite.
func catRef(version uint64) *policyv1.CatalogRef {
	h := func(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }
	return &policyv1.CatalogRef{
		CatalogVersion: version, Key: bytes.Repeat([]byte{9}, 16),
		Tables: []*policyv1.TableRef{
			{WireId: 1<<16 | 1, Kind: policyv1.TableKind_TABLE_KIND_FILTER, Hash: h(1), Size: 100},
			{Kind: policyv1.TableKind_TABLE_KIND_SERVICE, Hash: h(2), Size: 100},
			{Kind: policyv1.TableKind_TABLE_KIND_NO_REDIRECT, Hash: h(3), Size: 100},
		},
	}
}

func cloneSnap(s *signv1.Snapshot) *signv1.Snapshot { return proto.Clone(s).(*signv1.Snapshot) }

func appliedCatalog(e *env) (ref *policyv1.CatalogRef) {
	e.a.Inspect(func(ap *store.Applied) { ref = ap.Catalog })
	return ref
}

// The reference of an entry is the one in force, and a later entry without one leaves it.
// It survives a restart, because the state file holds it (p6-catalog 11.3, State).
func TestCatalogEntryReferenceIsKeptAcrossEntriesAndARestart(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	if appliedCatalog(e) != nil {
		t.Fatal("a fresh node holds a reference")
	}
	e.mustApply(&policyv1.ConfigEntry{Catalog: catRef(5)})
	if r := appliedCatalog(e); r.GetCatalogVersion() != 5 {
		t.Fatalf("reference after the entry: %v", r)
	}
	a := e.blob("a.example.com")
	e.mustApply(putEntry([][]byte{a}))
	if r := appliedCatalog(e); r.GetCatalogVersion() != 5 {
		t.Fatalf("an entry without a reference changed it: %v", r)
	}
	e.mustApply(&policyv1.ConfigEntry{Catalog: catRef(6)})
	e.reopen()
	if r := appliedCatalog(e); r.GetCatalogVersion() != 6 || !proto.Equal(r, catRef(6)) {
		t.Fatalf("reference after a restart: %v", r)
	}
}

// A snapshot's reference is judged like an entry's (C0-r1-7): a bad one refuses the snapshot,
// a good one is taken, and one without a reference leaves the one in force.
func TestCatalogSnapshotReferenceIsValidatedAndCarried(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, b := e.blob("a.example.com"), e.blob("b.example.com")
	snap, _ := snapshotAt50(e, a, b)
	badSnap := cloneSnap(snap)
	badSnap.Catalog = catRef(7)
	badSnap.Catalog.Key = make([]byte, 16) // all zero: what an unset key looks like
	if res := e.a.ApplySnapshot(context.Background(), badSnap); res.Err == nil && res.Report.Entry == nil {
		t.Fatalf("a snapshot with a zero catalogue key was accepted: %+v", res)
	}
	if e.a.AppliedSeq() != 0 || appliedCatalog(e) != nil {
		t.Fatal("a refused snapshot moved the state")
	}
	good := cloneSnap(snap)
	good.Catalog = catRef(7)
	if res := e.a.ApplySnapshot(context.Background(), good); res.Err != nil || !res.Report.Advanced {
		t.Fatalf("%+v", res)
	}
	if r := appliedCatalog(e); r.GetCatalogVersion() != 7 {
		t.Fatalf("reference after the snapshot: %v", r)
	}
	// A later snapshot with no reference keeps it.
	next := cloneSnap(snap)
	next.Seq = 60
	next.EntryHash = bytes.Repeat([]byte{0x60}, 32)
	next.Catalog = nil
	if res := e.a.ApplySnapshot(context.Background(), next); res.Err != nil {
		t.Fatalf("%+v", res)
	}
	if r := appliedCatalog(e); r.GetCatalogVersion() != 7 {
		t.Fatalf("a snapshot without a reference changed it: %v", r)
	}
}
