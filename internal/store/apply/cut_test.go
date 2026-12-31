package apply_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"testing"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/apply"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// A rotted or unreadable profile file of an open profile is written again from memory, with
// the hub unreachable, at most once in the restore time, and nothing else changes. Mutants:
// the state or the image is touched; the file is not written for a dns that cannot read it;
// there is no time limit.
func TestARestoredProfileFileComesFromMemory(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	one, two := e.blob("one.example.com"), e.blob("two.example.com")
	e.mustApply(putEntry([][]byte{one, two}, storetest.Endpoint(1, one), storetest.Endpoint(2, two)))
	h := storetest.Hash(one)
	e.hub.Remove(h)
	opens := e.hub.Count[h]
	img := e.current().Seq()
	writes := 0
	e.hook = func(p string, s fsx.Step) error {
		if p == e.root.BlobPath(h) && s == fsx.StepRename {
			writes++
		}
		return nil
	}
	rot := func() {
		if err := os.WriteFile(e.root.BlobPath(h), []byte("rotted"), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	restore := func(unreadable, want bool) {
		t.Helper()
		got, err := e.a.RestoreProfile(h, unreadable)
		if err != nil || got != want {
			t.Fatalf("restore(%v) = %v, %v", unreadable, got, err)
		}
	}

	restore(false, false) // the file is good
	pass := func(d time.Duration) { e.mono = e.mono.Add(d) }
	pass(30 * time.Second)
	rot()
	restore(false, true)
	if !e.root.BlobIntact(h) || writes != 1 {
		t.Fatalf("intact %v, writes %d", e.root.BlobIntact(h), writes)
	}
	rot()
	pass(29 * time.Second)
	restore(false, false) // too soon
	pass(time.Second)
	restore(false, true)
	// dns cannot read it although this process can: written all the same.
	pass(30 * time.Second)
	restore(true, true)
	if writes != 3 || e.hub.Count[h] != opens || e.current().Seq() != img || e.a.AppliedSeq() != 1 {
		t.Fatalf("writes %d, hub opens %d->%d, image %d->%d", writes, opens, e.hub.Count[h], img, e.current().Seq())
	}
	// A hash the state does not hold is none of its business.
	if got, err := e.a.RestoreProfile([32]byte{9}, true); got || err != nil {
		t.Fatalf("%v %v", got, err)
	}
}

// The Endpoints the state cuts, of two tenants and no other: a missing profile is waited for,
// a refused one is not and carries its code, a soft_disabled Endpoint is not listed, and a
// healthy one is not.
func TestCutEndpointsOfTheState(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	good := e.blob("good.example.com")
	refused := []byte("bytes that hash to their name and are no profile")
	e.hub.Add(refused)
	missing := storetest.Blob(t, "not-on-the-hub.example.com")
	soft := storetest.Endpoint(4, missing)
	soft.AdminState = commonv1.AdminState_ADMIN_STATE_SOFT_DISABLED
	e.mustApply(putEntry([][]byte{good, refused, missing},
		storetest.Endpoint(1, missing), storetest.Endpoint(2, refused), storetest.Endpoint(3, good), soft))
	var cuts []apply.Cut
	e.a.Inspect(func(a *store.Applied) { cuts = apply.CutEndpoints(a) })
	if len(cuts) != 2 || cuts[0].Endpoint != key16(1) || cuts[1].Endpoint != key16(2) {
		t.Fatalf("%+v", cuts)
	}
	if !cuts[0].Waiting || cuts[0].Reason != reason.HashMismatch {
		t.Fatalf("missing: %+v", cuts[0])
	}
	if cuts[1].Waiting || cuts[1].Reason == reason.HashMismatch || cuts[1].Reason == "" {
		t.Fatalf("refused: %+v", cuts[1])
	}
}

// A put that cannot be bound keeps the binding before it: the Endpoint is not cut, after a
// restart and an acknowledgement too, and its file stays. A snapshot keeps it the same way.
// Mutants: the newer record replaces the binding; a bound file is deleted.
func TestAKeptBindingIsNotCutAcrossARestart(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	old := e.blob("old.example.com")
	e.mustApply(putEntry([][]byte{old}, storetest.Endpoint(1, old)))
	missing := storetest.Blob(t, "newer.example.com")
	res := e.mustApply(putEntry([][]byte{missing}, storetest.Endpoint(1, missing)))
	if len(res.Report.KeptPrevious) != 1 {
		t.Fatalf("%+v", res.Report)
	}
	check := func(when string) {
		t.Helper()
		var cuts []apply.Cut
		e.a.Inspect(func(a *store.Applied) { cuts = apply.CutEndpoints(a) })
		ep, ok := e.current().ByEndpointID(key16(1))
		if len(cuts) != 0 || !ok || ep.Degraded || !bytes.Equal(ep.Record.Base.Profile1Hash, storetest.Ref(old).Hash) || !e.root.BlobIntact(storetest.Hash(old)) {
			t.Fatalf("%s: cuts %+v, degraded %v", when, cuts, ep.Degraded)
		}
	}
	check("after the put")
	e.reopen()
	check("after a restart")
	e.serve()
	if r := e.a.Retry(context.Background()); r.Err != nil {
		t.Fatalf("%+v", r)
	}
	check("after an acknowledgement")
}

// A profile that could not be opened at start stays on disk, also past an acknowledgement, and
// Retry takes it from there before it asks the hub. Mutants: a wanted file deleted; Retry asks
// only the hub.
func TestALostProfileIsReadAgainFromDisk(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	b := e.blob("lost.example.com")
	e.mustApply(putEntry([][]byte{b}, storetest.Endpoint(1, b)))
	h := storetest.Hash(b)
	if err := os.WriteFile(e.root.BlobPath(h), []byte("rotted"), 0o640); err != nil {
		t.Fatal(err)
	}
	e.hub.Remove(h)
	e.reopen()
	if len(e.rep.Load.Lost) != 1 {
		t.Fatalf("%+v", e.rep.Load)
	}
	e.serve()
	if r := e.a.Retry(context.Background()); r.Err != nil {
		t.Fatalf("%+v", r)
	}
	if !e.root.HasBlob(h) {
		t.Fatal("a file that is wanted was deleted")
	}
	if ep, _ := e.current().ByEndpointID(key16(1)); !ep.Degraded {
		t.Fatal("not cut")
	}
	if err := os.WriteFile(e.root.BlobPath(h), b, 0o640); err != nil {
		t.Fatal(err)
	}
	r := e.a.Retry(context.Background())
	if r.Err != nil || r.Image == "" {
		t.Fatalf("%+v", r)
	}
	if ep, _ := e.current().ByEndpointID(key16(1)); ep.Degraded {
		t.Fatal("still cut with the good file on disk")
	}
}

// A lost state file leaves no earlier binding, while dns goes on answering by the served
// image. A snapshot whose newer records name blobs nobody can give keeps the binding of the
// image for the first tenant: it is the healthy earlier version, and cutting it would be the
// wrong answer to a lost file. The second tenant has a bad profile file and the third was
// never served, so their DNS is cut. The newer record still takes over when its blob arrives.
// Mutations caught: the image not asked, a binding kept without its file, the record of the
// image taken whole, the newer record dropped.
func TestASnapshotAfterALostStateKeepsWhatTheImageServes(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	one, two := e.blob("one.example.com"), e.blob("two.example.com")
	e.mustApply(putEntry([][]byte{one, two}, storetest.Endpoint(1, one), storetest.Endpoint(2, two)))
	if err := os.WriteFile(e.root.BlobPath(storetest.Hash(two)), []byte("rotted"), 0o640); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(e.root.Path(store.DirState, "state.bin")); err != nil {
		t.Fatal(err)
	}
	e.reopen()
	if e.a.Floor() != 1 {
		t.Fatalf("floor %d: the test proves nothing", e.a.Floor())
	}

	snap := &signv1.Snapshot{Seq: 50, EntryHash: bytes.Repeat([]byte{0x50}, 32)}
	var newer [][]byte // on no hub yet
	for i, token := range []string{"new-one.example.com", "new-two.example.com", "new-three.example.com"} {
		d := storetest.Blob(t, token)
		newer = append(newer, d)
		snap.Blobs = append(snap.Blobs, storetest.Ref(d))
		snap.Endpoints = append(snap.Endpoints, storetest.Endpoint(byte(i+1), d))
	}
	snap.Endpoints[0].AdminState = commonv1.AdminState_ADMIN_STATE_SOFT_DISABLED
	res := e.a.ApplySnapshot(context.Background(), snap)
	if res.Err != nil || !res.Report.Advanced || res.Image != e.currentName() || len(res.Report.Degraded) != 2 {
		t.Fatalf("%+v", res)
	}
	check := func(when string, first []byte) {
		t.Helper()
		if h, degraded := e.bound(1); degraded || !bytes.Equal(h, ref(first)) {
			t.Fatalf("%s: endpoint 1 degraded %v, bound %x", when, degraded, h[:4])
		}
		for _, id := range []byte{2, 3} {
			if _, degraded := e.bound(id); !degraded {
				t.Fatalf("%s: endpoint %d is served", when, id)
			}
		}
		ep, _ := e.current().ByEndpointID(key16(1))
		if ep.Record.AdminState != commonv1.AdminState_ADMIN_STATE_SOFT_DISABLED {
			t.Fatalf("%s: the record of the image replaced that of the snapshot", when)
		}
	}
	check("after the snapshot", one)
	e.reopen()
	check("after a restart", one)
	e.hub.Add(newer[0])
	if r := e.a.Retry(context.Background()); r.Err != nil {
		t.Fatalf("%+v", r)
	}
	check("after the blob arrived", newer[0])
}

// Restoring a profile file writes, so like every call that writes it deletes the released
// files first: on a full disk they are the room it needs, and an idle node has no other call
// that would. Mutation caught: the write tried before the delete.
func TestARestoreFreesTheRoomItNeeds(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, a2 := e.blob("a.example.com"), e.blob("a2.example.com")
	e.mustApply(putEntry([][]byte{a}, storetest.Endpoint(1, a)))
	e.move(1, a, a2)
	h := storetest.Hash(a2)
	if err := os.WriteFile(e.root.BlobPath(h), []byte("rotted"), 0o640); err != nil {
		t.Fatal(err)
	}
	e.serve() // released, and no call has run since
	e.fullWhile(a)
	got, err := e.a.RestoreProfile(h, false)
	if !got || err != nil || e.holds(a) || !e.root.BlobIntact(h) {
		t.Fatalf("%v %v: old file %v", got, err, e.holds(a))
	}
}

// sortedPair is two profiles that are not on the hub, first the one the wanted walk reaches
// first.
func sortedPair(t *testing.T) (first, second []byte) {
	t.Helper()
	first, second = storetest.Blob(t, "stalled.example.com"), storetest.Blob(t, "other.example.com")
	a, b := storetest.Hash(first), storetest.Hash(second)
	if bytes.Compare(a[:], b[:]) > 0 {
		first, second = second, first
	}
	return first, second
}

// cutOfSecond says whether the second tenant's Endpoint of e is still cut.
func (e *env) cutOfSecond() (cut bool) {
	e.a.Inspect(func(a *store.Applied) { cut = a.Q.Degraded[key16(2)] })
	return cut
}

// One tenant's blob that stalls must not be the first fetch of every Retry: the Retry after an
// interrupted one goes on after it, across a restart too, so another tenant's blob is asked
// for. Mutants: the cursor goes back to before the interrupted fetch; a cursor that moved alone
// is not saved; a Retry that only moved the cursor builds an image.
func TestAnInterruptedRetryGoesOnAfterTheStalledBlob(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	e.timeout = 30 * time.Second
	e.reopen()
	stalled, other := sortedPair(t)
	e.mustApply(putEntry([][]byte{stalled, other}, storetest.Endpoint(1, stalled), storetest.Endpoint(2, other)))
	e.hub.Add(other)
	var cancel context.CancelFunc
	e.hub.OpenHook = func(ctx context.Context, h [32]byte) (io.ReadCloser, error, bool) {
		if h != storetest.Hash(stalled) {
			return nil, nil, false
		}
		cancel() // the next entry, while the fetch stalls
		<-ctx.Done()
		return nil, ctx.Err(), true
	}
	retry := func() {
		t.Helper()
		ctx, c := context.WithCancel(context.Background())
		defer c()
		cancel = c
		if r := e.a.Retry(ctx); r.Err != nil {
			t.Fatalf("%+v", r)
		}
	}
	name := func() string {
		n, err := image.CurrentName(e.imagesDir())
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := name()
	retry()
	if !e.cutOfSecond() || name() != before {
		t.Fatalf("cut %v, image %s -> %s", e.cutOfSecond(), before, name())
	}
	e.reopen()
	retry()
	if e.cutOfSecond() {
		t.Fatal("the stalled blob was first again, and the other one was not asked for")
	}
}

// The same for the entries and for a snapshot, whose failing fetches have one budget: a call
// whose budget a stalled blob used up leaves the cursor at it, so the next call starts behind
// it. Mutant: the cursor stays where the walk over the refused hashes left it.
func TestAStalledBlobDoesNotTakeTheBudgetOfEveryCall(t *testing.T) {
	skipWindows(t)
	start := func(t *testing.T) (e *env, stalled, other []byte) {
		e = newEnv(t)
		e.timeout = 400 * time.Millisecond
		e.budget = 300 * time.Millisecond
		e.reopen()
		stalled, other = sortedPair(t)
		h := storetest.Hash(stalled)
		e.hub.OpenHook = func(ctx context.Context, k [32]byte) (io.ReadCloser, error, bool) {
			if k != h {
				return nil, nil, false
			}
			<-ctx.Done()
			return nil, ctx.Err(), true
		}
		return e, stalled, other
	}
	t.Run("entries", func(t *testing.T) {
		e, stalled, other := start(t)
		e.mustApply(putEntry([][]byte{stalled, other}, storetest.Endpoint(1, stalled), storetest.Endpoint(2, other)))
		e.hub.Add(other)
		e.mustApply(&policyv1.ConfigEntry{})
		if !e.cutOfSecond() {
			t.Fatal("the stall did not use the budget: the test proves nothing")
		}
		e.mustApply(&policyv1.ConfigEntry{})
		if e.cutOfSecond() {
			t.Fatal("the stalled blob was first again")
		}
	})
	t.Run("snapshot", func(t *testing.T) {
		e, stalled, other := start(t)
		e.hub.Add(other)
		snap, _ := snapshotAt50(e, stalled, other)
		if r := e.a.ApplySnapshot(context.Background(), snap); r.Err != nil || !r.Report.Advanced {
			t.Fatalf("%+v", r)
		}
		if !e.cutOfSecond() {
			t.Fatal("the stall did not use the budget: the test proves nothing")
		}
		if r := e.a.Retry(context.Background()); r.Err != nil {
			t.Fatalf("%+v", r)
		}
		if e.cutOfSecond() {
			t.Fatal("the stalled blob was first again")
		}
	})
}
