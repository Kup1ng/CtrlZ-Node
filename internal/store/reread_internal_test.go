package store

import (
	"os"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/blob"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// A profile that cannot be opened at start is read once more before it counts as lost: a lost
// profile cuts every Endpoint that binds it (p4-nodes 7.6a). Mutants: no second read; a
// second read of a file that is not there.
func TestAProfileIsReadASecondTimeAtStart(t *testing.T) {
	r, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	d := storetest.Blob(t, "twice.example.com")
	h := storetest.Hash(d)
	p, err := blob.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	ap := NewApplied()
	ap.Q.AppliedSeq, ap.Q.Profiles[h] = 1, p
	if err := r.SaveApplied(ap); err != nil {
		t.Fatal(err)
	}
	write := func(b []byte) {
		if err := os.WriteFile(r.BlobPath(h), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}

	waits := 0
	write([]byte("a torn read"))
	r.wait = func(time.Duration) { waits++; write(d) }
	got, rep, err := r.LoadApplied()
	if err != nil || len(rep.Lost) != 0 || got.Q.Profiles[h] == nil || waits != 1 {
		t.Fatalf("err %v, lost %d, waits %d", err, len(rep.Lost), waits)
	}

	waits = 0
	if err := os.Remove(r.BlobPath(h)); err != nil {
		t.Fatal(err)
	}
	r.wait = func(time.Duration) { waits++ }
	if _, rep, err = r.LoadApplied(); err != nil || len(rep.Lost) != 1 || waits != 0 {
		t.Fatalf("a missing file: err %v, lost %d, waits %d", err, len(rep.Lost), waits)
	}
}

// The start waits once for every file it could not read, not once per file, and not at all
// for bytes that were read whole and that this build refuses: a second read gives the same
// answer, and after a rollback that can be every profile of the node, one tenant's and the
// next one's (p4-nodes 7.6a). Mutants: a refused blob read again; a wait per file.
func TestAStartWaitsOnceAndNotForARefusedProfile(t *testing.T) {
	r, err := Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	ap := NewApplied()
	ap.Q.AppliedSeq = 1
	hold := func(d []byte) ([32]byte, []byte) {
		h := storetest.Hash(d)
		p, err := blob.Open(storetest.Blob(t, "any.example.com"))
		if err != nil {
			t.Fatal(err)
		}
		ap.Q.Profiles[h] = p // the state names the hash, and the file is what the test makes it
		if err := os.WriteFile(r.BlobPath(h), d, 0o640); err != nil {
			t.Fatal(err)
		}
		return h, d
	}
	for _, d := range [][]byte{[]byte("refused of one tenant"), []byte("refused of another")} {
		hold(d)
	}
	save := func() {
		if err := r.SaveApplied(ap); err != nil {
			t.Fatal(err)
		}
	}
	save()
	waits := 0
	r.wait = func(time.Duration) { waits++ }
	if _, rep, err := r.LoadApplied(); err != nil || len(rep.Lost) != 2 || waits != 0 {
		t.Fatalf("refused: err %v, lost %d, waits %d", err, len(rep.Lost), waits)
	}

	one, d1 := hold(storetest.Blob(t, "one.example.com"))
	two, d2 := hold(storetest.Blob(t, "two.example.com"))
	save()
	torn := func() {
		for _, h := range [][32]byte{one, two} {
			if err := os.WriteFile(r.BlobPath(h), []byte("a torn read"), 0o640); err != nil {
				t.Fatal(err)
			}
		}
	}
	torn()
	r.wait = func(time.Duration) {
		waits++
		for h, d := range map[[32]byte][]byte{one: d1, two: d2} {
			if err := os.WriteFile(r.BlobPath(h), d, 0o640); err != nil {
				t.Fatal(err)
			}
		}
	}
	got, rep, err := r.LoadApplied()
	if err != nil || len(rep.Lost) != 2 || got.Q.Profiles[one] == nil || got.Q.Profiles[two] == nil || waits != 1 {
		t.Fatalf("torn reads: err %v, lost %d, waits %d", err, len(rep.Lost), waits)
	}
}
