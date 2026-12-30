package store_test

import (
	"bytes"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// What a later build needs to take back a verdict is part of the state: it survives a
// save, a load and a Clone (state/verdicts-*, p4-nodes 7.2a). Mutations caught: a field
// that is not encoded or not decoded, a kind lost on the way, a Clone that drops them.
func TestStateKeepsWhatATakenBackVerdictNeeds(t *testing.T) {
	r := open(t, t.TempDir(), nil)
	a, _ := fullState(t, r)
	page := [32]byte{0xaa}
	a.Decoder = "v1.2.3"
	a.Refused = map[[32]byte]*policyv1.BlobRef{
		{0xee}: {Hash: append([]byte{0xee}, make([]byte, 31)...), Size: 9, Kind: policyv1.BlobKind_BLOB_KIND_PROFILE},
		page:   {Hash: page[:], Size: 7, Kind: policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE},
	}
	blocked := storetest.Endpoint(2, storetest.Blob(t, "refused.example.com"))
	a.Blocked = map[[16]byte]*policyv1.EndpointRecord{[16]byte(blocked.EndpointId): blocked}

	same := func(what string, got *store.Applied) {
		t.Helper()
		if got.Decoder != "v1.2.3" || len(got.Refused) != 2 || got.Refused[page].GetKind() != policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE ||
			got.Refused[page].GetSize() != 7 || !proto.Equal(got.Blocked[[16]byte(blocked.EndpointId)], blocked) {
			t.Fatalf("%s: decoder %q refused %v blocked %v", what, got.Decoder, got.Refused, got.Blocked)
		}
	}
	same("clone", a.Clone())
	if err := r.SaveApplied(a); err != nil {
		t.Fatal(err)
	}
	got, rep, err := r.LoadApplied()
	if err != nil || rep.Fresh || rep.Corrupt != nil {
		t.Fatalf("%v %+v", err, rep)
	}
	same("load", got)
	b1, _ := store.EncodeApplied(a)
	b2, _ := store.EncodeApplied(got)
	if !bytes.Equal(b1, b2) {
		t.Fatal("the loaded state encodes differently")
	}
}

// testdata/state-v2.hex is a state file written by the encoder of a build that recorded no
// verdicts (commit dac82c7), in hex because the publish gate takes no unlisted binary file.
// Every record of it loads. What it could not record is absent, except that a degraded
// Endpoint still holds the put that was refused. Mutations caught: refusing the file, no
// recovery of the blocked put.
func TestStateOfVersion2LoadsEveryRecord(t *testing.T) {
	r := open(t, t.TempDir(), nil)
	a, b := storetest.Blob(t, "a.example.com"), storetest.Blob(t, "b.example.com")
	refused, missing := storetest.Blob(t, "c.example.com"), storetest.Blob(t, "missing.example.com")
	page, refusedPage := fixturePage(t, "Blocked here"), fixturePage(t, "Blocked there")
	for _, d := range [][]byte{a, b, page} {
		if err := r.PutBlob(storetest.Hash(d), d); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(r.Path(store.DirState, "state.bin"), storetest.HexFile(t, "testdata/state-v2.hex"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, rep, err := r.LoadApplied()
	if err != nil || rep.Fresh || rep.Corrupt != nil || len(rep.Lost) != 0 {
		t.Fatalf("%v %+v", err, rep)
	}
	q := got.Q
	if q.AppliedSeq != 7 || q.Head != [32]byte{7} || q.WantedCursor != [32]byte{3} {
		t.Fatalf("head: %d %x %x", q.AppliedSeq, q.Head[:4], q.WantedCursor[:4])
	}
	if len(q.Profiles) != 2 || !q.BlockPages[storetest.Hash(page)] || len(q.Quarantined) != 3 || len(q.Wanted) != 1 ||
		len(q.Endpoints) != 4 || len(q.Claims) != 1 || len(q.Degraded) != 2 || len(q.Pending) != 1 {
		t.Fatalf("%+v", q)
	}
	for _, h := range [][32]byte{storetest.Hash(refused), storetest.Hash(refusedPage), {0xee}} {
		if _, ok := q.Quarantined[h]; !ok {
			t.Fatalf("a verdict was lost: %x", h[:4])
		}
	}
	if _, ok := q.Wanted[storetest.Hash(missing)]; !ok || q.Pending[key16(4)] == nil || len(q.Pending[key16(4)].Wants) != 1 {
		t.Fatal("the wanted blob or the pending put was lost")
	}
	if got.FreeDNS.GetQps() != 50 || len(got.Member.GetNodes()) != 2 || !proto.Equal(got.Catalog, refForState()) {
		t.Fatalf("free %v member %v catalog %v", got.FreeDNS, got.Member, got.Catalog)
	}
	if got.Decoder != "" || len(got.Refused) != 0 {
		t.Fatalf("decoder %q refused %v", got.Decoder, got.Refused)
	}
	// Endpoint 3 is degraded and binds a refused hash. Endpoint 4 is degraded too, but
	// only waits for a blob.
	want := storetest.Endpoint(3, refused)
	want.PairId = bytes.Repeat([]byte{9}, 16) // what the recorded state holds
	if len(got.Blocked) != 1 || !proto.Equal(got.Blocked[key16(3)], want) {
		t.Fatalf("blocked %v", got.Blocked)
	}
}

func key16(b byte) [16]byte { return [16]byte(bytes.Repeat([]byte{b}, 16)) }

// fixturePage is a block page of the fixture, byte for byte.
func fixturePage(t *testing.T, title string) []byte {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(&policyv1.BlockPage{
		Title: title, ProfileId: bytes.Repeat([]byte{7}, 16), UnblockMode: policyv1.UnblockMode_UNBLOCK_MODE_NONE})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.ValidBlockPage(b); err != nil {
		t.Fatal(err)
	}
	return b
}
