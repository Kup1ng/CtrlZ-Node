package apply_test

import (
	"bytes"
	"context"
	"io"
	"os"
	"slices"
	"testing"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// A state.bin that is older than the served image has an older binding of its own, or none,
// while dns answers by the image's. When the state reaches the image again, by the entry that
// brings it to the floor or by a snapshot, an Endpoint whose latest record cannot be bound is
// served with what the image has: it is not cut, and it does not go back to the older profile
// the state still holds (p4-nodes 7.6a, Plan D167 item 2). The second tenant keeps its own
// binding throughout.
//
// The first tenant goes from A to B, B coming by a Retry, and then to D, which nobody can
// give or which this build refuses. state.bin is put back to before B was bound. Mutants: the
// entry path left out; only Degraded Endpoints looked at; the held back (Blocked) ones left
// out.
func TestARolledBackStateKeepsWhatTheImageServes(t *testing.T) {
	skipWindows(t)
	for _, tc := range []struct {
		name                    string
		snapshot, refused, lost bool
	}{
		{name: "entry, A lost, D missing", lost: true},
		{name: "entry, A lost, D refused", lost: true, refused: true},
		{name: "entry, A on disk, D missing"},
		{name: "entry, A on disk, D refused", refused: true},
		{name: "snapshot, A lost, D missing", snapshot: true, lost: true},
		{name: "snapshot, A on disk, D missing", snapshot: true},
		{name: "snapshot, A on disk, D refused", snapshot: true, refused: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.noSnap = true
			e.reopen()
			a, c := e.blob("a.example.com"), e.blob("c.example.com")
			b, d := storetest.Blob(t, "b.example.com"), storetest.Blob(t, "d.example.com")
			if tc.refused {
				d = badBlob(t, "d.example.com")
				e.hub.Add(d)
			}
			e.mustApply(putEntry([][]byte{a, c}, storetest.Endpoint(1, a), storetest.Endpoint(2, c)))
			e.mustApply(putEntry([][]byte{b}, storetest.Endpoint(1, b)))
			statePath := e.root.Path(store.DirState, "state.bin")
			old, err := os.ReadFile(statePath)
			if err != nil {
				t.Fatal(err)
			}
			e.hub.Add(b)
			if r := e.a.Retry(context.Background()); r.Err != nil {
				t.Fatalf("%+v", r)
			}
			third := e.chain.Marshal(t, putEntry([][]byte{d}, storetest.Endpoint(1, d)))
			if r := e.a.ApplyEntry(context.Background(), third); r.Err != nil || !r.Report.Advanced {
				t.Fatalf("%+v", r)
			}
			if tc.lost {
				if err := os.Remove(e.root.BlobPath(storetest.Hash(a))); err != nil {
					t.Fatal(err)
				}
				e.hub.Remove(storetest.Hash(a))
			}
			if err := os.WriteFile(statePath, old, 0o600); err != nil {
				t.Fatal(err)
			}
			e.reopen()
			if e.a.Floor() != 3 || e.a.AppliedSeq() != 2 {
				t.Fatalf("floor %d applied %d: the test proves nothing", e.a.Floor(), e.a.AppliedSeq())
			}

			if tc.snapshot {
				snap := &signv1.Snapshot{Seq: 50, EntryHash: bytes.Repeat([]byte{0x50}, 32),
					Blobs:     []*policyv1.BlobRef{storetest.Ref(c), storetest.Ref(d)},
					Endpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, d), storetest.Endpoint(2, c)}}
				if r := e.a.ApplySnapshot(context.Background(), snap); r.Err != nil || !r.Report.Advanced || len(r.Report.Degraded) != 0 {
					t.Fatalf("%+v", r)
				}
			} else if r := e.a.ApplyEntry(context.Background(), third); r.Err != nil || !r.Report.Advanced || len(r.Report.Degraded) != 0 {
				t.Fatalf("%+v", r)
			}
			check := func(when string, first []byte) {
				t.Helper()
				for id, want := range map[byte][]byte{1: first, 2: c} {
					h, degraded := e.bound(id)
					ep, ok := e.current().ByEndpointID(key16(id))
					if degraded || !ok || ep.Degraded || !bytes.Equal(h, ref(want)) || !bytes.Equal(ep.Record.Base.Profile1Hash, ref(want)) {
						t.Fatalf("%s: endpoint %d degraded %v, bound %x", when, id, degraded, h[:4])
					}
				}
			}
			if e.a.Floor() != 0 {
				t.Fatalf("floor %d", e.a.Floor())
			}
			check("at the floor", b)
			e.reopen()
			check("after a restart", b)
			if !tc.refused {
				// The latest record was not dropped.
				e.hub.Add(d)
				if r := e.a.Retry(context.Background()); r.Err != nil {
					t.Fatalf("%+v", r)
				}
				check("after D arrived", d)
			}
		})
	}
}

// stalls makes the hub never answer for one blob.
func (e *env) stalls(d []byte) {
	h := storetest.Hash(d)
	e.hub.OpenHook = func(ctx context.Context, k [32]byte) (io.ReadCloser, error, bool) {
		if k != h {
			return nil, nil, false
		}
		<-ctx.Done()
		return nil, ctx.Err(), true
	}
}

// The budget of failing fetches bounds the wait for the hub, not the reading of a file the
// node has: one tenant's blob that stalls does not keep another's good file from being
// loaded. A read of a file behind a refused fetch does not move the cursor past that one, or
// the hub would not be asked for it again in that lap. Mutants: the budget asked before the
// disk; the cursor moved by a local read after a refusal.
func TestAStalledBlobDoesNotKeepALocalFileOut(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	e.timeout, e.budget = 400*time.Millisecond, 300*time.Millisecond
	e.reopen()
	blobs := [][]byte{storetest.Blob(t, "one.example.com"), storetest.Blob(t, "two.example.com"), storetest.Blob(t, "three.example.com")}
	slices.SortFunc(blobs, func(a, b []byte) int { return bytes.Compare(ref(a), ref(b)) })
	stalled, remote, local := blobs[0], blobs[1], blobs[2] // the order of the wanted walk
	e.mustApply(putEntry(blobs, storetest.Endpoint(1, stalled), storetest.Endpoint(2, remote), storetest.Endpoint(3, local)))
	e.stalls(stalled)
	e.hub.Add(remote)
	// The file is there although the state does not hold it, as after a read that failed.
	if err := os.WriteFile(e.root.BlobPath(storetest.Hash(local)), local, 0o640); err != nil {
		t.Fatal(err)
	}
	cut := func(id byte) bool {
		_, degraded := e.bound(id)
		return degraded
	}
	if r := e.a.Retry(context.Background()); r.Err != nil {
		t.Fatalf("%+v", r)
	}
	if !cut(2) {
		t.Fatal("the stall did not use the budget: the test proves nothing")
	}
	if cut(3) {
		t.Fatal("a file on disk was refused with the budget")
	}
	if r := e.a.Retry(context.Background()); r.Err != nil {
		t.Fatalf("%+v", r)
	}
	if cut(2) {
		t.Fatal("the cursor went past a fetch that was refused")
	}
}
