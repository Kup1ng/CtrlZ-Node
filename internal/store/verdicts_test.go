package store_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// putFixture writes the state of testdata/state-v2.hex and its blobs.
func putFixture(t *testing.T, r *store.Root) (state []byte) {
	t.Helper()
	for _, d := range [][]byte{storetest.Blob(t, "a.example.com"), storetest.Blob(t, "b.example.com"), fixturePage(t, "Blocked here")} {
		if err := r.PutBlob(storetest.Hash(d), d); err != nil {
			t.Fatal(err)
		}
	}
	state = storetest.HexFile(t, "testdata/state-v2.hex")
	if err := os.WriteFile(r.Path(store.DirState, "state.bin"), state, 0o600); err != nil {
		t.Fatal(err)
	}
	return state
}

// verdictFiles lists the verdict records beside the state.
func verdictFiles(t *testing.T, r *store.Root) []string {
	t.Helper()
	got, err := filepath.Glob(r.Path(store.DirState, "verdicts-*"))
	if err != nil {
		t.Fatal(err)
	}
	return got
}

// The build before this one must read state.bin after a rollback: a file of a version it
// does not know is set aside, every binding goes with it, and an Endpoint whose put it
// refuses is then served with no filter. So the state with everything this build records
// about refusals is, byte for byte, the file that build writes, and the rest is beside it.
// Mutations caught: the version raised, anything about verdicts appended to state.bin.
func TestTheStateFileStaysReadableByTheBuildBefore(t *testing.T) {
	r := open(t, t.TempDir(), nil)
	old := putFixture(t, r)
	a, rep, err := r.LoadApplied()
	if err != nil || rep.Fresh || len(rep.Lost) != 0 || rep.VerdictsCorrupt != nil {
		t.Fatalf("%v %+v", err, rep)
	}
	page := [32]byte{0xaa}
	a.Decoder = "v9"
	a.Refused = map[[32]byte]*policyv1.BlobRef{page: {Hash: page[:], Size: 7, Kind: policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE}}
	if err := r.SaveApplied(a); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(r.Path(store.DirState, "state.bin"))
	if err != nil || !bytes.Equal(got, old) {
		t.Fatalf("state.bin differs from the file of the build before: %v, %d and %d bytes", err, len(got), len(old))
	}
	back, _, err := r.LoadApplied()
	if err != nil || back.Decoder != "v9" || len(back.Refused) != 1 || len(back.Blocked) != 1 {
		t.Fatalf("%v: decoder %q refused %v blocked %v", err, back.Decoder, back.Refused, back.Blocked)
	}
}

// Verdicts count only with the state they were saved with. An older build that writes its
// own state leaves the file behind, and reading it then would hold back a put that the
// older build has replaced. A damaged record is said and costs nothing else. Mutations
// caught: one fixed file name, records of earlier states left to pile up, a damaged record
// failing the load or setting the state aside.
func TestVerdictsBelongToOneState(t *testing.T) {
	r := open(t, t.TempDir(), nil)
	a, _ := fullState(t, r)
	a.Decoder = "v1"
	blocked := storetest.Endpoint(2, storetest.Blob(t, "refused.example.com"))
	a.Blocked = map[[16]byte]*policyv1.EndpointRecord{[16]byte(blocked.EndpointId): blocked}
	if err := r.SaveApplied(a); err != nil {
		t.Fatal(err)
	}
	a.Q.AppliedSeq++
	if err := r.SaveApplied(a); err != nil {
		t.Fatal(err)
	}
	files := verdictFiles(t, r)
	if len(files) != 1 {
		t.Fatalf("records %v", files)
	}

	// The older build's write: the state alone.
	a.Q.AppliedSeq++
	b, err := store.EncodeApplied(a)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.Path(store.DirState, "state.bin"), b, 0o600); err != nil {
		t.Fatal(err)
	}
	got, rep, err := r.LoadApplied()
	if err != nil || rep.Fresh || rep.VerdictsCorrupt != nil || got.Decoder != "" || proto.Equal(got.Blocked[[16]byte(blocked.EndpointId)], blocked) {
		t.Fatalf("verdicts of another state were read: %v %+v, decoder %q blocked %v", err, rep, got.Decoder, got.Blocked)
	}

	if err := r.SaveApplied(a); err != nil {
		t.Fatal(err)
	}
	files = verdictFiles(t, r)
	if len(files) != 1 {
		t.Fatalf("records %v", files)
	}
	if err := os.WriteFile(files[0], []byte("not a record"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, rep, err = r.LoadApplied()
	if err != nil || rep.Fresh || rep.Corrupt != nil || rep.VerdictsCorrupt == nil || got.Q.AppliedSeq != a.Q.AppliedSeq || got.Decoder != "" {
		t.Fatalf("%v %+v", err, rep)
	}
}

// A save cut at any step leaves a state with its own verdicts, the old pair or the new
// one. Mutations caught: the verdicts written after the state, the old record removed
// before the new state is in place.
func TestACutSaveKeepsStateAndVerdictsTogether(t *testing.T) {
	writes := 0
	for cut := 0; ; cut++ {
		n := -1 // counts from the save under test
		armed := false
		w := &fsx.Writer{Hook: func(string, fsx.Step) error {
			if !armed {
				return nil
			}
			if n++; n >= cut {
				return fsx.ErrInjected
			}
			return nil
		}}
		r := open(t, t.TempDir(), w)
		a := store.NewApplied()
		a.Q.AppliedSeq, a.Decoder = 7, "old"
		if err := r.SaveApplied(a); err != nil {
			t.Fatal(err)
		}
		oldSeq := a.Q.AppliedSeq
		a.Q.AppliedSeq++
		a.Decoder = "new"
		armed = true
		err := r.SaveApplied(a)
		got, rep, lerr := r.LoadApplied()
		if lerr != nil || rep.Fresh || rep.VerdictsCorrupt != nil {
			t.Fatalf("cut %d: %v %+v", cut, lerr, rep)
		}
		want := "old"
		if got.Q.AppliedSeq != oldSeq {
			want = "new"
		}
		if got.Decoder != want {
			t.Fatalf("cut %d: the state of seq %d has the verdicts of %q", cut, got.Q.AppliedSeq, got.Decoder)
		}
		if err == nil {
			writes = cut
			break
		}
	}
	if writes < 2*len(fsx.Steps()) {
		t.Fatalf("only %d steps: both files were not cut", writes)
	}
}

// Without a state that decodes, the node addresses come from the image being served: Xray
// and the firewall refuse them, and must not lose them with the state. Mutation caught: no
// table from a lost or damaged state.
func TestPeekMemberFallsBackToTheServedImage(t *testing.T) {
	r := open(t, t.TempDir(), nil)
	in := image.Input{Seq: 1, Member: storetest.Table(3, 0)}
	name, err := image.Build(r.W, r.Path(store.DirImage), in)
	if err != nil {
		t.Fatal(err)
	}
	if err := image.SetCurrent(r.W, r.Path(store.DirImage), name); err != nil {
		if strings.Contains(err.Error(), "privilege") {
			t.Skip("no symlinks here")
		}
		t.Fatal(err)
	}
	if m := r.PeekMember(); !proto.Equal(m, in.Member) {
		t.Fatalf("no state file: %v", m)
	}
	if err := os.WriteFile(r.Path(store.DirState, "state.bin"), []byte("not a state"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m := r.PeekMember(); !proto.Equal(m, in.Member) {
		t.Fatalf("damaged state: %v", m)
	}
	// A state that decodes is what counts, also when no entry of it carried a table.
	if err := r.SaveApplied(store.NewApplied()); err != nil {
		t.Fatal(err)
	}
	if m := r.PeekMember(); m != nil {
		t.Fatalf("a table although the state has none: %v", m)
	}
}
