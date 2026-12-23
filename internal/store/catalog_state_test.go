package store_test

import (
	"bytes"
	"encoding/binary"
	"os"
	"testing"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
)

func refForState() *policyv1.CatalogRef {
	return &policyv1.CatalogRef{
		CatalogVersion: 9, Key: bytes.Repeat([]byte{4}, 16), SysnamesVersion: 2,
		Tables:   []*policyv1.TableRef{{Kind: policyv1.TableKind_TABLE_KIND_SERVICE, Hash: bytes.Repeat([]byte{5}, 32), Size: 77}},
		Rewrites: []*policyv1.RewriteRow{{Name: []byte("\x06google\x03com\x00"), Target: []byte("\x13forcesafesearch\x06google\x03com\x00"), Kind: policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH}},
	}
}

// The catalogue reference is part of the state (state.bin since version 2), is kept by Clone and comes
// back whole after a save and a load (p6-catalog 11.3).
func TestStateKeepsTheCatalogReference(t *testing.T) {
	r := open(t, t.TempDir(), nil)
	a := store.NewApplied()
	a.Q.AppliedSeq = 3
	a.Catalog = refForState()
	if c := a.Clone(); !proto.Equal(c.Catalog, a.Catalog) {
		t.Fatal("Clone dropped the reference")
	}
	if err := r.SaveApplied(a); err != nil {
		t.Fatal(err)
	}
	got, rep, err := r.LoadApplied()
	if err != nil || rep.Fresh || rep.Corrupt != nil {
		t.Fatalf("%v %+v", err, rep)
	}
	if !proto.Equal(got.Catalog, a.Catalog) {
		t.Fatalf("reference after a load: %v", got.Catalog)
	}
	b1, _ := store.EncodeApplied(a)
	b2, _ := store.EncodeApplied(got)
	if !bytes.Equal(b1, b2) {
		t.Fatal("the loaded state encodes differently")
	}
}

// A state file of version 1, written before P6, still loads, with no reference.
func TestStateOfVersion1LoadsWithNoCatalogReference(t *testing.T) {
	r := open(t, t.TempDir(), nil)
	a := store.NewApplied()
	a.Q.AppliedSeq = 11
	b, err := store.EncodeApplied(a)
	if err != nil {
		t.Fatal(err)
	}
	body, err := fsx.Unseal("CZST", b)
	if err != nil {
		t.Fatal(err)
	}
	// A version 1 body has no catalogue byte, which since version 2 sits after the version, the
	// sequence, the two hashes and the two presence bytes of the free value and the membership.
	// It also ends with the pending list: version 3 added an empty name and two empty counts.
	const at = 4 + 8 + 32 + 32 + 1 + 1
	const v3Tail = 3 * 4
	if body[at] != 0 || !bytes.Equal(body[len(body)-v3Tail:], make([]byte, v3Tail)) {
		t.Fatalf("test layout is out of date: byte %d is %d", at, body[at])
	}
	v1 := append(append([]byte(nil), body[:at]...), body[at+1:len(body)-v3Tail]...)
	binary.LittleEndian.PutUint32(v1, 1)
	if err := os.WriteFile(r.Path(store.DirState, "state.bin"), fsx.Seal("CZST", v1), 0o600); err != nil {
		t.Fatal(err)
	}
	got, rep, err := r.LoadApplied()
	if err != nil || rep.Fresh || rep.Corrupt != nil {
		t.Fatalf("a version 1 state was refused: %v %+v", err, rep)
	}
	if got.Q.AppliedSeq != 11 || got.Catalog != nil {
		t.Fatalf("%+v %v", got.Q, got.Catalog)
	}
	// A version 4 file is refused, as any other it does not know.
	v4 := append([]byte(nil), body...)
	binary.LittleEndian.PutUint32(v4, 4)
	if err := os.WriteFile(r.Path(store.DirState, "state.bin"), fsx.Seal("CZST", v4), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, rep, _ := r.LoadApplied(); !rep.Fresh || rep.Corrupt == nil {
		t.Fatalf("a version 4 state was taken: %+v", rep)
	}
}

// catalog/ is made by Open with the group-readable mode of the other directories dns reads.
func TestCatalogDirectoryIsMade(t *testing.T) {
	r := open(t, t.TempDir(), nil)
	st, err := os.Stat(r.Path(store.DirCatalog))
	if err != nil || !st.IsDir() {
		t.Fatalf("%v %v", st, err)
	}
}
