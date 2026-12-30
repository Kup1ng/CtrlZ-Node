package apply_test

// When a blob file is deleted (p4-nodes 7.2a, blobgc.go). The acknowledgements are given by
// hand here; that the real dns and the real socket give them, and that dns needs the files
// until then, is proved end to end in internal/querypath (blob_window_e2e_test.go).

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/apply"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/push"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// move puts Endpoint id on a new blob and deletes the one it had, which is what an edit of
// a tenant's profile looks like in the log.
func (e *env) move(id byte, from, to []byte) {
	e.t.Helper()
	h := storetest.Hash(from)
	ent := putEntry([][]byte{to}, storetest.Endpoint(id, to))
	ent.DelBlobs = [][]byte{h[:]}
	e.mustApply(ent)
}

func (e *env) holds(d []byte) bool { return e.root.HasBlob(storetest.Hash(d)) }

// A file goes only when dns serves an image that does not list it. Tenant 1 edits its
// profile and the log goes on while dns still serves the first image; tenant 2's file is
// never touched. Mutations caught: the delete one commit later, an acknowledgement of an
// older image releasing the file, the grace ignored.
func TestABlobFileWaitsForDnsToServeAnImageWithoutIt(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, b, a2 := e.blob("a.example.com"), e.blob("b.example.com"), e.blob("a2.example.com")
	e.mustApply(putEntry([][]byte{a, b}, storetest.Endpoint(1, a), storetest.Endpoint(2, b)))
	e.a.ImageAcked(e.currentName())
	e.move(1, a, a2)
	without := e.currentName()
	for range 2 {
		e.mono = e.mono.Add(time.Hour)
		e.mustApply(&policyv1.ConfigEntry{})
	}
	if !e.holds(a) {
		t.Fatal("a file was deleted while dns serves an image that lists it")
	}
	e.a.ImageAcked(without)
	e.mono = e.mono.Add(apply.DefaultBlobGrace - time.Second)
	e.mustApply(&policyv1.ConfigEntry{})
	if !e.holds(a) {
		t.Fatal("a file was deleted inside the grace")
	}
	e.mono = e.mono.Add(time.Second)
	e.mustApply(&policyv1.ConfigEntry{})
	if e.holds(a) {
		t.Fatal("a file dns has moved past stayed on disk")
	}
	if !e.holds(b) || !e.holds(a2) {
		t.Fatal("a file the state names was deleted")
	}
}

// An idle node has no commit, so the Retry that runs every minute deletes, also when it
// has nothing to fetch. The acknowledgement comes from the socket's reader while an Apply
// may hold the lock. Mutations caught: deletion in commit only or behind Retry's early
// return, ImageAcked taking the apply lock.
func TestAnIdleNodeDeletesAtARetry(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, a2 := e.blob("a.example.com"), e.blob("a2.example.com")
	e.mustApply(putEntry([][]byte{a}, storetest.Endpoint(1, a)))
	e.move(1, a, a2)
	name := e.currentName()
	e.a.Inspect(func(*store.Applied) { // holds the apply lock
		done := make(chan struct{})
		go func() {
			defer close(done)
			e.a.ImageAcked(name)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Error("ImageAcked waits for the apply lock")
		}
	})
	e.mono = e.mono.Add(apply.DefaultBlobGrace)
	e.a.Retry(context.Background())
	if e.holds(a) || !e.holds(a2) {
		t.Fatalf("after the Retry: old %v, new %v", e.holds(a), e.holds(a2))
	}
}

// A node whose image changes more often than the grace still deletes: a newer
// acknowledgement does not restart the wait of the one that is counting, and is counted
// itself afterwards. Mutations caught: one slot that every acknowledgement replaces
// (nothing is ever deleted), a newer one dropped while another counts.
func TestAStreamOfAcknowledgementsDoesNotPostponeTheDelete(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, b := e.blob("a.example.com"), e.blob("b.example.com")
	a2, b2 := e.blob("a2.example.com"), e.blob("b2.example.com")
	e.mustApply(putEntry([][]byte{a, b}, storetest.Endpoint(1, a), storetest.Endpoint(2, b)))
	half := apply.DefaultBlobGrace / 2
	e.move(1, a, a2)
	e.a.ImageAcked(e.currentName())
	e.mono = e.mono.Add(half)
	e.move(2, b, b2)
	e.a.ImageAcked(e.currentName())
	e.mono = e.mono.Add(half)
	e.a.Retry(context.Background())
	if e.holds(a) || !e.holds(b) {
		t.Fatalf("one grace after the first: a %v, b %v", e.holds(a), e.holds(b))
	}
	e.mustApply(&policyv1.ConfigEntry{})
	e.a.ImageAcked(e.currentName())
	e.mono = e.mono.Add(half)
	e.a.Retry(context.Background())
	if e.holds(b) {
		t.Fatal("the second acknowledgement never counted")
	}
}

// dns cannot serve an image newer than the current one, so an acknowledgement of one is
// from before the state and the image were lost and says nothing. Mutation caught: the
// check against image/current removed.
func TestAnAcknowledgementOfAnImageNeverBuiltReleasesNothing(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, a2 := e.blob("a.example.com"), e.blob("a2.example.com")
	e.mustApply(putEntry([][]byte{a}, storetest.Endpoint(1, a)))
	e.move(1, a, a2)
	for _, name := range []string{image.DirName(99, 0), image.DirName(e.a.AppliedSeq(), 7), "current", ""} {
		e.a.ImageAcked(name)
	}
	e.mono = e.mono.Add(time.Hour)
	e.a.Retry(context.Background())
	if !e.holds(a) {
		t.Fatal("a file was deleted on the word of an image that was never built")
	}
}

// At start nothing is deleted: a dns that runs across a restart of the agent may serve an
// older image. Neither what the run before had acknowledged nor a file that nothing names
// goes until dns acknowledges an image again. Mutations caught: a sweep at start, the
// acknowledgements or the grace carried over a restart, orphans never noted.
func TestNothingIsDeletedAtStart(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, b, a2 := e.blob("a.example.com"), e.blob("b.example.com"), e.blob("a2.example.com")
	e.mustApply(putEntry([][]byte{a, b}, storetest.Endpoint(1, a), storetest.Endpoint(2, b)))
	e.move(1, a, a2)
	e.a.ImageAcked(e.currentName()) // ripe by the restart, and no commit ran to use it
	e.mono = e.mono.Add(time.Hour)
	stray := storetest.Blob(t, "stray.example.com")
	if err := e.root.PutBlob(storetest.Hash(stray), stray); err != nil {
		t.Fatal(err)
	}
	e.reopen()
	if e.rep.Orphans != 2 {
		t.Fatalf("orphans %d, want the replaced blob and the stray one", e.rep.Orphans)
	}
	e.mono = e.mono.Add(time.Hour)
	e.a.Retry(context.Background())
	if !e.holds(a) || !e.holds(stray) {
		t.Fatal("a file was deleted before dns acknowledged anything in this run")
	}
	e.serve()
	e.a.Retry(context.Background())
	if e.holds(a) || e.holds(stray) {
		t.Fatal("the orphans stayed after an acknowledgement")
	}
	if !e.holds(a2) || !e.holds(b) {
		t.Fatal("a file the state names was deleted")
	}
}

// An acknowledgement leaves what the state cannot open and still wants or binds: the file is
// the copy of the node, one read from ending a cut or for the next build to judge. It goes once
// nothing names it. The first tenant binds refused bytes that are in blobs/ too, the second a
// file that rotted. Mutations caught: only open files kept (both deleted), the note of a held
// file dropped (it stays for ever).
func TestAnAcknowledgementLeavesWhatTheStateWantsOrBinds(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	two := e.blob("two.example.com")
	junk := []byte("bytes that hash to their name and are no profile")
	jh := e.hub.Add(junk)
	e.mustApply(putEntry([][]byte{junk, two}, storetest.Endpoint(1, junk), storetest.Endpoint(2, two)))
	h := storetest.Hash(two)
	if err := e.root.PutBlob(jh, junk); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(e.root.BlobPath(h), []byte("rotted"), 0o640); err != nil {
		t.Fatal(err)
	}
	e.hub.Remove(h)
	e.reopen()
	if e.rep.Orphans != 0 {
		t.Fatalf("%d files the state names were counted as orphans", e.rep.Orphans)
	}
	e.serve()
	e.a.Retry(context.Background())
	if !e.holds(junk) || !e.holds(two) {
		t.Fatalf("a file the state names was deleted: refused %v, wanted %v", e.holds(junk), e.holds(two))
	}
	e.mustApply(&policyv1.ConfigEntry{
		DelEndpoints: [][]byte{bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{2}, 16)},
		DelBlobs:     [][]byte{jh[:], h[:]},
	})
	e.serve()
	e.a.Retry(context.Background())
	if e.holds(junk) || e.holds(two) {
		t.Fatalf("a file nothing names stayed: refused %v, wanted %v", e.holds(junk), e.holds(two))
	}
}

// A Retry that fetches nothing saves only where its walk got to. That write settles which state
// is on disk like any other: an idle node makes no other, so without it what a failed write
// named would stay for ever. And such a write that fails says so. The walk moves here because
// two wanted blobs stall and each call has budget for one. Mutations caught: the cursor write
// settling nothing, its failure swallowed.
func TestTheCursorWriteOfARetrySettlesWhatAFailedWriteNamed(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	e.timeout = 400 * time.Millisecond
	e.budget = 300 * time.Millisecond
	e.reopen()
	a, c := e.blob("a.example.com"), e.blob("c.example.com")
	one, two := sortedPair(t)
	e.mustApply(putEntry([][]byte{a, one, two}, storetest.Endpoint(1, a), storetest.Endpoint(2, one), storetest.Endpoint(3, two)))
	e.hook = failStateSync
	if res := e.apply(putEntry([][]byte{c}, storetest.Endpoint(4, c))); res.Err == nil || !e.holds(c) {
		t.Fatalf("%+v: file %v", res, e.holds(c))
	}
	h1, h2 := storetest.Hash(one), storetest.Hash(two)
	e.hub.OpenHook = func(ctx context.Context, k [32]byte) (io.ReadCloser, error, bool) {
		if k != h1 && k != h2 {
			return nil, nil, false
		}
		<-ctx.Done()
		return nil, ctx.Err(), true
	}
	if res := e.a.Retry(context.Background()); res.Err == nil || !strings.Contains(res.Err.Error(), "wanted cursor") {
		t.Fatalf("%+v", res)
	}
	e.hook = nil
	if res := e.a.Retry(context.Background()); res.Err != nil || res.Image != "" {
		t.Fatalf("%+v", res)
	}
	e.serve()
	if res := e.a.Retry(context.Background()); res.Err != nil {
		t.Fatalf("%+v", res)
	}
	if e.holds(c) || !e.holds(a) {
		t.Fatalf("the file only the failed write named: %v, the served one: %v", e.holds(c), e.holds(a))
	}
}

// A blob that came back into the state and left again waits for an image built after the
// second departure: the image between the two lists it. Mutation caught: the note of the
// first departure kept.
func TestABlobThatCameBackGetsANewNote(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, a2 := e.blob("a.example.com"), e.blob("a2.example.com")
	e.mustApply(putEntry([][]byte{a}, storetest.Endpoint(1, a)))
	e.move(1, a, a2)
	e.move(1, a2, a)
	listsA := e.currentName()
	e.move(1, a, a2)
	e.a.ImageAcked(listsA)
	e.mono = e.mono.Add(time.Hour)
	e.a.Retry(context.Background())
	if !e.holds(a) {
		t.Fatal("a file was deleted while dns may serve an image that lists it")
	}
	e.serve()
	e.a.Retry(context.Background())
	if e.holds(a) || !e.holds(a2) {
		t.Fatalf("after the last image: a %v, a2 %v", e.holds(a), e.holds(a2))
	}
}

// After a lost state the served image keeps its files. When the state catches up without
// one of them, that file waits for the acknowledgement like any other. Mutation caught:
// the files of the floor image never noted, or deleted as soon as the floor lifts.
func TestTheFloorImagesFilesWaitForTheAcknowledgement(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, b := e.blob("a.example.com"), e.blob("b.example.com")
	e.mustApply(putEntry([][]byte{a, b}, storetest.Endpoint(1, a), storetest.Endpoint(2, b)))
	damageState(t, e)
	e.reopen()
	if e.a.Floor() == 0 {
		t.Fatal("no floor after the state was lost")
	}
	var head [32]byte
	head[0] = 0x50
	res := e.a.ApplySnapshot(context.Background(), &signv1.Snapshot{Seq: 50, EntryHash: head[:],
		Blobs: []*policyv1.BlobRef{storetest.Ref(a)}, Endpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, a)}})
	if res.Err != nil || !res.Report.Advanced || res.ImageErr != nil || e.a.Floor() != 0 {
		t.Fatalf("%+v", res)
	}
	e.mono = e.mono.Add(time.Hour)
	e.a.Retry(context.Background())
	if !e.holds(b) {
		t.Fatal("a file of the floor image was deleted before dns acknowledged another")
	}
	e.serve()
	e.a.Retry(context.Background())
	if e.holds(b) || !e.holds(a) {
		t.Fatalf("after the acknowledgement: a %v, b %v", e.holds(a), e.holds(b))
	}
}

// While the node catches up under a lost state, a file that only its own entries named is
// deleted and the files of the served image stay, without that image being read again for
// each entry. Mutation caught: the served image opened on every pass below the floor.
func TestBelowTheFloorTheServedImageIsNotReadAgain(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, c := e.blob("a.example.com"), e.blob("c.example.com")
	e.mustApply(putEntry([][]byte{a}, storetest.Endpoint(1, a)))
	for range 3 {
		e.mustApply(&policyv1.ConfigEntry{})
	}
	damageState(t, e)
	e.reopen()
	floor := e.a.Floor()
	if floor == 0 {
		t.Fatal("no floor after the state was lost")
	}
	// Nothing can open the served image from here on.
	served := filepath.Join(e.imagesDir(), e.currentName())
	files, err := os.ReadDir(served)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if err := os.Remove(filepath.Join(served, f.Name())); err != nil {
			t.Fatal(err)
		}
	}
	snapshot := func(seq uint64, blobs ...[]byte) {
		t.Helper()
		s := &signv1.Snapshot{Seq: seq, EntryHash: bytes.Repeat([]byte{byte(seq)}, 32)}
		for _, d := range blobs {
			s.Blobs = append(s.Blobs, storetest.Ref(d))
		}
		if res := e.a.ApplySnapshot(context.Background(), s); res.Err != nil || !res.Report.Advanced {
			t.Fatalf("%+v", res)
		}
	}
	snapshot(1, a, c)
	snapshot(2)
	if e.a.Floor() != floor {
		t.Fatalf("the floor moved to %d", e.a.Floor())
	}
	e.serve()
	e.a.Retry(context.Background())
	if e.holds(c) || !e.holds(a) {
		t.Fatalf("below the floor: a %v, c %v", e.holds(a), e.holds(c))
	}
}

// fullWhile makes the disk full for as long as the file of d is on it: what a node whose
// blobs/ filled the disk meets, where deleting the released file is what frees the room.
func (e *env) fullWhile(d []byte) {
	e.hook = func(string, fsx.Step) error {
		if e.holds(d) {
			return fsx.ErrInjected
		}
		return nil
	}
}

// A call that needs room deletes what dns has moved past before it writes, so a full disk
// cannot keep the files that fill it: no commit succeeds and the agent runs no Retry while
// its log sync fails. Mutations caught: ApplyEntry or ApplySnapshot deleting only after a
// commit, which leaves both failing for ever.
func TestAFullDiskIsFreedByTheCallThatNeedsTheRoom(t *testing.T) {
	skipWindows(t)
	for name, call := range map[string]func(e *env, held []byte) apply.Result{
		"entry": func(e *env, _ []byte) apply.Result { return e.apply(&policyv1.ConfigEntry{}) },
		"snapshot": func(e *env, held []byte) apply.Result {
			return e.a.ApplySnapshot(context.Background(), &signv1.Snapshot{Seq: 50, EntryHash: bytes.Repeat([]byte{0x50}, 32),
				Blobs: []*policyv1.BlobRef{storetest.Ref(held)}, Endpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, held)}})
		},
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			a, a2 := e.blob("a.example.com"), e.blob("a2.example.com")
			e.mustApply(putEntry([][]byte{a}, storetest.Endpoint(1, a)))
			e.move(1, a, a2)
			e.serve() // released, and no call has run since
			e.fullWhile(a)
			res := call(e, a2)
			if res.Err != nil || res.ImageErr != nil || !res.Report.Advanced || e.holds(a) || !e.holds(a2) {
				t.Fatalf("%+v: old file %v, new %v", res, e.holds(a), e.holds(a2))
			}
		})
	}
}

// The same with an image still to build: the released file goes first, so the rebuild has
// the room, and what the stale image lists stays. Mutation caught: the delete after the
// rebuild, which then fails and reports the publish as failed.
func TestAReleasedFileMakesRoomForTheImageStillToBuild(t *testing.T) {
	skipWindows(t)
	for name, call := range map[string]func(e *env) apply.Result{
		"entry": func(e *env) apply.Result { return e.apply(&policyv1.ConfigEntry{}) },
		"retry": func(e *env) apply.Result { return e.a.Retry(context.Background()) },
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			a, b := e.blob("a.example.com"), e.blob("b.example.com")
			a2, b2 := e.blob("a2.example.com"), e.blob("b2.example.com")
			e.mustApply(putEntry([][]byte{a, b}, storetest.Endpoint(1, a), storetest.Endpoint(2, b)))
			e.move(1, a, a2)
			e.hook = failSwap
			h := storetest.Hash(b)
			ent := putEntry([][]byte{b2}, storetest.Endpoint(2, b2))
			ent.DelBlobs = [][]byte{h[:]}
			if res := e.apply(ent); !res.Report.Advanced || res.ImageErr == nil {
				t.Fatalf("%+v", res)
			}
			e.serve() // of the image before b's departure: a goes, b stays
			e.fullWhile(a)
			res := call(e)
			if res.Err != nil || res.ImageErr != nil || res.Image == "" || res.Image != e.currentName() {
				t.Fatalf("%+v", res)
			}
			if e.holds(a) || !e.holds(b) {
				t.Fatalf("old files: a %v, b %v", e.holds(a), e.holds(b))
			}
		})
	}
}

// failSwap fails the rename of image/current: the state commits and dns keeps the image
// before it.
func failSwap(p string, s fsx.Step) error {
	if filepath.Base(p) == image.CurrentLink && s == fsx.StepCreate {
		return fsx.ErrInjected
	}
	return nil
}

// A start that keeps a stale image finds files that image lists and the state no longer
// names. No commit will see them leave, so the start notes them, for the image built after
// the stale one. Mutations caught: listed files never noted at a stale start (they stay
// until the next restart), or noted with the stale image itself, which dns may serve and
// which lists them.
func TestAFileOnlyTheStaleImageListsGoesAfterTheNextImage(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, a2 := e.blob("a.example.com"), e.blob("a2.example.com")
	e.mustApply(putEntry([][]byte{a}, storetest.Endpoint(1, a)))
	old := e.currentName()
	e.hook = failSwap
	h := storetest.Hash(a)
	ent := putEntry([][]byte{a2}, storetest.Endpoint(1, a2))
	ent.DelBlobs = [][]byte{h[:]}
	if res := e.apply(ent); !res.Report.Advanced || res.ImageErr == nil {
		t.Fatalf("%+v", res)
	}
	e.hook = func(string, fsx.Step) error { return fsx.ErrInjected }
	e.reopen()
	if e.rep.Image != apply.ImageStale || e.rep.Orphans != 1 {
		t.Fatalf("%+v", e.rep)
	}
	e.hook = nil
	if res := e.a.Retry(context.Background()); res.Image == "" || res.Image == old || res.ImageErr != nil {
		t.Fatalf("%+v", res)
	}
	e.a.ImageAcked(old) // dns is still on the image that lists a
	e.mono = e.mono.Add(apply.DefaultBlobGrace)
	e.a.Retry(context.Background())
	if !e.holds(a) {
		t.Fatal("a file was deleted while dns serves an image that lists it")
	}
	e.serve()
	e.a.Retry(context.Background())
	if e.holds(a) || !e.holds(a2) {
		t.Fatalf("after the new image: a %v, a2 %v", e.holds(a), e.holds(a2))
	}
}

// panicTables panics in the check of a PairTable while boom is set.
type panicTables struct {
	*push.Writer
	boom *bool
}

func (p panicTables) CheckMembership(pt *policyv1.PairTable) error {
	if *p.boom {
		panic("boom")
	}
	return p.Writer.CheckMembership(pt)
}

// An entry that panics after the call rebuilt a stale image still names that image: it is
// current, and no later call has anything to rebuild. Mutation caught: the recover
// returning only the error.
func TestAPanicKeepsTheImageTheCallRebuilt(t *testing.T) {
	skipWindows(t)
	boom := false
	e := newEnv(t)
	e.fakeTables = func(w *push.Writer) apply.Tables { return panicTables{w, &boom} }
	e.reopen()
	a := e.blob("a.example.com")
	e.mustApply(putEntry([][]byte{a}, storetest.Endpoint(1, a)))
	old := e.currentName()
	e.hook = failSwap
	if res := e.apply(&policyv1.ConfigEntry{}); !res.Report.Advanced || res.ImageErr == nil {
		t.Fatalf("%+v", res)
	}
	e.hook, boom = nil, true
	res := e.apply(&policyv1.ConfigEntry{PairTable: storetest.Table(3, 0)})
	if res.Err == nil || res.Image == "" || res.Image == old || res.Image != e.currentName() {
		t.Fatalf("%+v, current %s", res, e.currentName())
	}
}
