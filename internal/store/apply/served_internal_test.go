package apply

import (
	"crypto/sha256"
	"errors"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// Many Endpoints bind the same profiles, and a file can be 64 MiB under the apply lock. Each
// is read once by one keepServed, whether it can be used or not, also when the binding it was
// read for fails on another file. Mutants: a failure not remembered; the good profiles of a
// failed binding dropped and read again; a failed binding half added.
func TestAServedProfileIsReadOnce(t *testing.T) {
	good := storetest.Blob(t, "good.example.com")
	hg := storetest.Hash(good)
	rotted, refused := sha256.Sum256([]byte("what the file held")), sha256.Sum256([]byte("no profile"))
	reads := map[[32]byte]int{}
	files := newServedFiles(func(h [32]byte) ([]byte, error) {
		reads[h]++
		switch h {
		case hg:
			return good, nil
		case refused:
			return []byte("no profile"), nil
		}
		return nil, errors.New("does not hash to its name")
	})
	profiles := map[[32]byte]*blob.Profile{}
	bind := func(first, second [32]byte) bool {
		return files.bind(profiles, &policyv1.EndpointRecord{Base: &policyv1.StackRecord{Profile1Hash: first[:], Profile2Hash: second[:]}})
	}
	for tenant := 0; tenant < 3; tenant++ {
		for _, bad := range [][32]byte{rotted, refused} {
			if bind(hg, bad) || len(profiles) != 0 {
				t.Fatalf("a binding with a bad file was taken: %d profiles added", len(profiles))
			}
		}
	}
	if reads[hg] != 1 || reads[rotted] != 1 || reads[refused] != 1 {
		t.Fatalf("reads: good %d, rotted %d, refused %d", reads[hg], reads[rotted], reads[refused])
	}
	if !bind(hg, hg) || profiles[hg] == nil || reads[hg] != 1 {
		t.Fatalf("the good binding: %d profiles, %d reads", len(profiles), reads[hg])
	}
}
