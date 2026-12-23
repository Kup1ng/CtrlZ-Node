package apply_test

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/apply"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// A call whose first publish (of the stale image) fails and whose commit then publishes
// reports no image failure: the agent would say dns serves the previous image while it is
// being told of the new one. Mutation caught: ImageErr kept across a successful swap.
func TestASwapThatSucceedsEndsTheImageFailureOfTheSameCall(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a := e.blob("a.example.com")
	e.mustApply(putEntry([][]byte{a}, storetest.Endpoint(1, a)))
	e.hook = failSwap
	if res := e.apply(&policyv1.ConfigEntry{}); !res.Report.Advanced || res.ImageErr == nil {
		t.Fatalf("%+v", res)
	}
	failed := 0
	e.hook = func(p string, s fsx.Step) error {
		if err := failSwap(p, s); err != nil && failed == 0 {
			failed++
			return err
		}
		return nil
	}
	res := e.apply(&policyv1.ConfigEntry{})
	if failed != 1 {
		t.Fatal("the stale image was not published first")
	}
	if !res.Report.Advanced || res.Err != nil || res.ImageErr != nil || res.Image != e.currentName() {
		t.Fatalf("%+v, current %s", res, e.currentName())
	}
}

// failStateSync makes a state write fail after its rename, so the new state is on disk and
// the call reports an error.
func failStateSync(p string, s fsx.Step) error {
	if s == fsx.StepSyncDir && strings.Contains(p, string(filepath.Separator)+store.DirState+string(filepath.Separator)) {
		return fsx.ErrInjected
	}
	return nil
}

// bringBack puts a node with two tenants in the position where tenant 1's old blob is noted
// for deletion, and fails the write of the state that names it again (and a new blob for
// tenant 3) after the rename. It returns the blobs: old, replacement, new.
func bringBack(t *testing.T, e *env) (a, a2, c []byte) {
	t.Helper()
	a, a2, c = e.blob("a.example.com"), e.blob("a2.example.com"), e.blob("c.example.com")
	b := e.blob("b.example.com")
	e.mustApply(putEntry([][]byte{a, b}, storetest.Endpoint(1, a), storetest.Endpoint(2, b)))
	e.move(1, a, a2)
	e.a.ImageAcked(e.currentName()) // the grace starts; it has not passed
	ha2 := storetest.Hash(a2)
	ent := putEntry([][]byte{a, c}, storetest.Endpoint(1, a), storetest.Endpoint(3, c))
	ent.DelBlobs = [][]byte{ha2[:]}
	e.hook = failStateSync
	if res := e.apply(ent); res.Err == nil {
		t.Fatalf("%+v", res)
	}
	e.hook = nil
	return a, a2, c
}

// A state write that reports an error can have reached the disk, and the next start reads
// it, so no file it names may be deleted meanwhile. Mutation caught: the notes of those
// files kept after a failed write.
func TestAFailedStateWriteKeepsTheBlobsItNames(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, _, _ := bringBack(t, e)
	e.mono = e.mono.Add(apply.DefaultBlobGrace)
	e.a.Retry(context.Background())
	// The panel is gone at the next start.
	e.noSnap = true
	e.reopen()
	if len(e.rep.Load.Lost) != 0 || !e.holds(a) {
		t.Fatalf("a blob the state on disk names was deleted: %x", e.rep.Load.Lost)
	}
}

// Once a later write succeeds the disk holds that state, and what only the failed one named
// goes like any other file. Mutation caught: the held back files never noted again.
func TestTheNextStateWriteReleasesWhatTheFailedOneHeld(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, a2, c := bringBack(t, e)
	e.mustApply(&policyv1.ConfigEntry{})
	e.serve()
	e.a.Retry(context.Background())
	if e.holds(a) || e.holds(c) || !e.holds(a2) {
		t.Fatalf("old %v, new of the failed entry %v, in use %v", e.holds(a), e.holds(c), e.holds(a2))
	}
}
