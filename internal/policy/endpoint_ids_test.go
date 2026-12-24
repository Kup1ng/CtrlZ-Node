package policy

import (
	"bytes"
	"path/filepath"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
)

// Two profiles of equal content share one blob hash, so the recorder can only tell them
// apart by the ids the compiler wrote beside the hashes (p5-analytics 3.2 item 1, A10).
func TestCompileKeepsProfileIDs(t *testing.T) {
	dir := t.TempDir()
	h := writeBlob(t, dir, &blob.Spec{Default: blob.ActBypass})
	p := NewProfiles(8).Bind(func(x [32]byte) (string, bool) { return filepath.Join(dir, nameOf(x)), true })
	id := func(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }

	rec := &policyv1.EndpointRecord{
		EndpointId: id(1),
		// Both slots name the same blob and two different profiles.
		Base: &policyv1.StackRecord{Profile1Hash: h[:], Profile2Hash: h[:], Profile1Id: id(0xa1), Profile2Id: id(0xa2)},
		Clients: []*policyv1.ClientRecord{
			{ClientHash: id(3), Stack: &policyv1.StackRecord{Profile1Hash: h[:], Profile1Id: id(0xb1)}},
			// An id beside no hash, and an id of the wrong width, name nothing.
			{ClientHash: id(4), Stack: &policyv1.StackRecord{Profile1Hash: h[:], Profile2Id: id(0xc2), Profile1Id: []byte{1, 2}}},
		},
		Schedule: &policyv1.ScheduleRecord{
			Zone: "Asia/Tehran", BaseOffset: 12600, Grid: make([]byte, 336),
			Windows: []*policyv1.WindowRecord{{WindowId: id(5), Stack: &policyv1.StackRecord{Profile1Hash: h[:], Profile1Id: id(0xd1)}}},
		},
	}
	v, err := CompileEndpoint(rec, p)
	if err != nil {
		t.Fatal(err)
	}
	if got := v.Base.ProfileIDs; got[0] != [16]byte(id(0xa1)) || got[1] != [16]byte(id(0xa2)) {
		t.Fatalf("base ids %x", got)
	}
	if got := v.Clients[[16]byte(id(3))].ProfileIDs; got[0] != [16]byte(id(0xb1)) || got[1] != ([16]byte{}) {
		t.Fatalf("client ids %x", got)
	}
	if got := v.Clients[[16]byte(id(4))].ProfileIDs; got != ([2][16]byte{}) {
		t.Fatalf("malformed ids kept: %x", got)
	}
	if got := v.Windows[0].ProfileIDs; got[0] != [16]byte(id(0xd1)) {
		t.Fatalf("window ids %x", got)
	}

	// A record from before P5 has no ids: zero, and the same stack otherwise.
	rec.Base.Profile1Id, rec.Base.Profile2Id = nil, nil
	v, err = CompileEndpoint(rec, p)
	if err != nil || v.Base.ProfileIDs != ([2][16]byte{}) {
		t.Fatalf("%v %x", err, v.Base.ProfileIDs)
	}
}
