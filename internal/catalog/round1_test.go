package catalog

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"strings"
	"syscall"
	"testing"
)

// failOpen is an open that fails the way a host out of descriptors does: nothing is wrong with the
// file.
func failOpen(string) (*os.File, error) {
	return nil, &fs.PathError{Op: "open", Path: "x", Err: syscall.EMFILE}
}

// N1C-r1-2: gc removed files but kept their entries in the per-run cache, so a version restored
// after it was collected was taken for whole, nothing was fetched, and the judge failed it.
func TestARestoredOlderVersionIsFetchedAgainAfterItsFilesWereCollected(t *testing.T) {
	ws := []*world{newWorld(t, 1, 1), newWorld(t, 2, 2), newWorld(t, 3, 3)}
	h := newHub(ws...)
	r := newRig(t, h)
	for _, w := range ws {
		r.mustServe(w)
	}
	if exists(PathOf(r.dir, FilesOf(ws[0].ref)[0].Hash)) {
		t.Fatal("the first version's files were kept")
	}
	// The log returns to version 1 (an admin's restore).
	if err := r.converge(ws[0]); err != nil {
		t.Fatalf("the restored version was not fetched in the first pass: %v", err)
	}
	if s := r.m.Serving(); s == nil || s.CatalogVersion != 1 {
		t.Fatalf("serving %v, want 1", s.GetCatalogVersion())
	}
}

// N1C-r1-3: a failed open is a fault of the host, not a missing file. The judge must not remove a
// good file for it, and the fetch must not download it again.
func TestAFaultOfTheHostIsNotAMissingFile(t *testing.T) {
	for _, tc := range []struct {
		err  error
		code string
	}{
		{&fs.PathError{Op: "open", Err: syscall.EMFILE}, CodeIO},
		{&fs.PathError{Op: "open", Err: syscall.EACCES}, CodeIO},
		{&fs.PathError{Op: "open", Err: fs.ErrNotExist}, CodeMissing},
		{&fs.PathError{Op: "open", Err: syscall.ELOOP}, CodeMissing},
	} {
		var h [32]byte
		var ce *Error
		if !errors.As(openFault(tc.err, h), &ce) || ce.Code != tc.code {
			t.Errorf("%v classified as %v, want %s", tc.err, ce, tc.code)
		}
	}

	w := newWorld(t, 1, 1)
	h := newHub(w)
	r := newRig(t, h)
	r.mustServe(w)
	n := h.count()

	// A restart on a host that cannot open files: nothing is judged, nothing is removed.
	r2 := &rig{t: t, dir: r.dir, hub: h, free: 100 << 30}
	r2.build()
	r2.m.open = failOpen
	if r2.m.Start() || r2.m.Ready() {
		t.Fatal("a set was served although no file could be opened")
	}
	for _, f := range FilesOf(w.ref) {
		if !exists(PathOf(r.dir, f.Hash)) {
			t.Fatal("a file was removed for a fault of the host")
		}
	}
	if !exists(r.dir + "/" + useFile) {
		t.Fatal("the stored reference was removed")
	}
	// The same fault during a pass: the file is not downloaded again.
	r2.m.SetTarget(w.ref)
	if err := r2.m.Converge(context.Background()); err == nil {
		t.Fatal("a pass that could not read its files reported success")
	}
	if h.count() != n {
		t.Fatalf("%d fetches after the fault, want none", h.count()-n)
	}
	for _, f := range FilesOf(w.ref) {
		if !exists(PathOf(r.dir, f.Hash)) {
			t.Fatal("a file was removed for a fault of the host")
		}
	}
	// The fault ends: the same files serve, with no fetch.
	r2.m.open = nil
	if err := r2.m.Converge(context.Background()); err != nil || !r2.m.Ready() || h.count() != n {
		t.Fatalf("after the fault: %v, ready %v, fetches %d", err, r2.m.Ready(), h.count()-n)
	}
}

// N1C-r1-4: the log returning to the set in use ends the alerts that the target it left raised.
func TestReturningToTheSetInUseClearsTheAlerts(t *testing.T) {
	w1, w2 := newWorld(t, 1, 1), newWorld(t, 2, 2)
	r := newRig(t, newHub(w1, w2))
	r.mustServe(w1)
	r.mu.Lock()
	r.free = 1 << 30
	r.mu.Unlock()
	if err := r.converge(w2); !errors.Is(err, errNoSpace) || !strings.Contains(r.alerts(), AlertDisk) {
		t.Fatalf("%v, alerts %s", err, r.alerts())
	}
	r.mu.Lock()
	r.clear = nil
	r.mu.Unlock()
	if err := r.converge(w1); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	got := strings.Join(r.clear, ",")
	r.mu.Unlock()
	for _, code := range []string{AlertDisk, AlertRefused, AlertFetch} {
		if !strings.Contains(got, code) {
			t.Errorf("%s was not cleared (cleared: %s)", code, got)
		}
	}
}

// N1C-r1-5 and N1C-r1-7: a set that dns cannot be handed (the agent's socket refuses the message) is
// not counted as served. It is set aside and reported, the references on disk stay what dns holds,
// and a restart does not start onto it.
func TestASetThatCannotBeHandedToDNSIsNotServed(t *testing.T) {
	w1, w2 := newWorld(t, 1, 1), newWorld(t, 2, 2)
	h := newHub(w1, w2)
	r := newRig(t, h)
	r.mustServe(w1)

	r.mu.Lock()
	r.serveErr = errors.New("the socket refuses it")
	r.mu.Unlock()
	if err := r.converge(w2); err != nil {
		t.Fatalf("Converge: %v", err)
	}
	if s := r.m.Serving(); s == nil || s.CatalogVersion != 1 {
		t.Fatalf("serving %v, want the set dns holds (1)", s.GetCatalogVersion())
	}
	if !strings.Contains(r.alerts(), AlertRefused) {
		t.Fatalf("no catalog_refused alert, alerts %s", r.alerts())
	}
	if ref := r.m.loadRef(useFile); ref == nil || ref.CatalogVersion != 1 {
		t.Fatalf("use.ref names %v after a refused hand-over, want 1", ref.GetCatalogVersion())
	}
	// It is not tried again until another reference arrives.
	n := len(r.served())
	if err := r.m.Converge(context.Background()); err != nil || len(r.served()) != n {
		t.Fatalf("the refused set was tried again: %v", err)
	}

	// A restart, with the socket now taking everything, still does not start onto it.
	r2 := &rig{t: t, dir: r.dir, hub: h, free: 100 << 30}
	r2.build()
	if !r2.m.Start() || r2.m.Serving().CatalogVersion != 1 {
		t.Fatalf("the restart serves %v", r2.m.Serving().GetCatalogVersion())
	}
}

// N1C-r1-8: the floor is the space that must remain after the fetch, so the bytes about to be
// written count against it, less what a part already holds.
func TestTheFreeSpaceFloorCountsWhatIsAboutToBeFetched(t *testing.T) {
	w := newWorld(t, 1, 1)
	h := newHub(w)
	r := newRig(t, h)
	var need uint64
	for _, f := range FilesOf(w.ref) {
		need += f.Size
	}
	r.mu.Lock()
	r.free = MinFree + need - 1
	r.mu.Unlock()
	r.m.SetTarget(w.ref)
	if err := r.m.Converge(context.Background()); !errors.Is(err, errNoSpace) || h.count() != 0 {
		t.Fatalf("a fetch that would cross the floor ran: %v, %d fetches", err, h.count())
	}
	if !strings.Contains(r.alerts(), AlertDisk) {
		t.Fatalf("no catalog_disk alert, alerts %s", r.alerts())
	}
	r.mu.Lock()
	r.free = MinFree + need
	r.mu.Unlock()
	if err := r.m.Converge(context.Background()); err != nil || !r.m.Ready() {
		t.Fatalf("a fetch that ends on the floor was refused: %v", err)
	}
}
