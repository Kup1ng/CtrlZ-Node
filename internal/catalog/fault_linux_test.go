//go:build linux

package catalog

import (
	"context"
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"
)

// A mapped file that loses its pages under the reader (a failing disk, here a truncation) is a
// SIGBUS. With panic-on-fault set, as Open sets it, the read is a panic that isFault recognises,
// and not the end of the process. The read must use its value: a bare `_ = b[i]` is only a bounds
// check and the compiler drops the load.
func TestAFaultOnAMappedFileIsARecoverablePanic(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, make([]byte, 2*os.Getpagesize()), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	m, err := mapDescriptor(f, 2*os.Getpagesize())
	if err != nil {
		t.Fatal(err)
	}
	defer m.close()
	if err := os.Truncate(p, 0); err != nil {
		t.Fatal(err)
	}
	var got any
	func() {
		defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
		defer func() { got = recover() }()
		touchPages(m.data)
	}()
	if got == nil || !isFault(got) {
		t.Fatalf("the read of a lost page gave %v", got)
	}
}

// The fault happens while Open reads the table, inside the decoder's own recover. Open must still
// say CodeFault (not CodeOpen) so that a good table is dropped and fetched again and not set aside.
func TestOpenReportsAFaultOnATableAsAFault(t *testing.T) {
	w := newWorld(t, 1, 1)
	dir := mkdir(t, tmpCatalogDir(t))
	w.install(t, dir)
	first := FilesOf(w.ref)[0]
	_, err := Open(dir, w.ref, OpenOptions{afterMap: func(path string) {
		if path == PathOf(dir, first.Hash) {
			if err := os.Truncate(path, 0); err != nil {
				t.Error(err)
			}
		}
	}})
	ce, ok := err.(*Error)
	if !ok || ce.Code != CodeFault || ce.File != first.Hash {
		t.Fatalf("Open: %#v", err)
	}
}

// The judge drops a file that faulted and fetches it again: no .bad file, no bad reference, no
// quarantine report to the hub, and the set is served after the second pass.
func TestAFaultWhileJudgingIsRefetchedNotSetAside(t *testing.T) {
	w := newWorld(t, 1, 1)
	h := newHub(w)
	r := newRig(t, h)
	first := FilesOf(w.ref)[0]
	fired := false
	r.m.afterMap = func(path string) {
		if !fired && path == PathOf(r.dir, first.Hash) {
			fired = true
			if err := os.Truncate(path, 0); err != nil {
				t.Error(err)
			}
		}
	}
	r.m.SetTarget(w.ref)
	if err := r.m.Converge(context.Background()); err == nil || !fired {
		t.Fatalf("the faulted pass must ask for another (fired %v, err %v)", fired, err)
	}
	if r.m.isBad(w.ref) || exists(PathOf(r.dir, first.Hash)+badExt) || exists(filepath.Join(r.dir, badFile)) {
		t.Fatal("a file that faulted was set aside as bad")
	}
	r.mu.Lock()
	nq := len(r.quar)
	r.mu.Unlock()
	if nq != 0 {
		t.Fatalf("%d quarantine reports for a disk fault", nq)
	}
	r.mustServe(w)
}
