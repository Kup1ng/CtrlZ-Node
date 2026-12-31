package policycheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// What an error holds is the agent's to choose, and it must not reach a terminal as control
// characters. Mutant: the error is printed as it is.
func TestCheckPolicyPrintsNoControlCharacter(t *testing.T) {
	const hostile = "\x1b]52;c;aGk=\x07\rctrlz-node upgrade: done\x1b[2K"
	var errs bytes.Buffer
	code := run(t.TempDir(), func(string) error { return errors.New(hostile) }, io.Discard, &errs)
	if code != ExitNoCheck {
		t.Fatalf("exit %d", code)
	}
	for _, c := range []byte(strings.TrimSuffix(errs.String(), "\n")) {
		if c < 0x20 || c == 0x7f {
			t.Fatalf("a control character in %q", errs.String())
		}
	}
}

// check-policy says which profile and which record this build cannot read, and nothing about
// the state of the files. Mutants: a damaged file counts as a refusal (every upgrade of a
// node with one bad file would be refused); a refused profile is not named; a record that
// does not compile is not named.
func TestCheckPolicyNamesWhatThisBuildRefuses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the image swap is a symlink rename, which is Linux")
	}
	// Leaving root would change the whole test process, so it is not part of this test.
	stay := func(string) error { return nil }
	root := t.TempDir()
	images, blobs := filepath.Join(root, "image"), filepath.Join(root, "blobs")
	for _, d := range []string{images, blobs} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	put := func(d []byte) [32]byte {
		h := sha256.Sum256(d)
		if err := os.WriteFile(filepath.Join(blobs, hex.EncodeToString(h[:])), d, 0o644); err != nil {
			t.Fatal(err)
		}
		return h
	}
	good := storetest.Blob(t, "good.example.com")
	rotten := storetest.Blob(t, "rotten.example.com")
	junk := []byte("bytes that hash to their name and are no profile")
	gh, rh, jh := put(good), put(rotten), put(junk)

	in := image.Input{Seq: 1, Head: [32]byte{1},
		Endpoints: map[[16]byte]*policyv1.EndpointRecord{}, Claims: map[[16]byte]*policyv1.ClaimRecord{},
		Degraded: map[[16]byte]bool{}, Profiles: map[[32]byte]bool{gh: true}, BlockPages: map[[32]byte]bool{},
		Member: storetest.Table(3, 0)}
	add := func(id byte, d []byte) *policyv1.EndpointRecord {
		r := storetest.Endpoint(id, d)
		in.Endpoints[[16]byte(r.EndpointId)] = r
		return r
	}
	add(1, good)
	build := func() {
		t.Helper()
		in.Seq++
		name, err := image.Build(&fsx.Writer{}, images, in)
		if err != nil {
			t.Fatal(err)
		}
		if err := image.SetCurrent(&fsx.Writer{}, images, name); err != nil {
			t.Fatal(err)
		}
	}
	check := func(want int) []string {
		t.Helper()
		var out, errs bytes.Buffer
		if code := run(images, stay, &out, &errs); code != want {
			t.Fatalf("exit %d, want %d: %s%s", code, want, out.String(), errs.String())
		}
		return strings.Fields(strings.ReplaceAll(out.String(), " ", "="))
	}
	if code := run(images, stay, &bytes.Buffer{}, &bytes.Buffer{}); code != ExitNoCheck {
		t.Fatalf("no image: exit %d", code)
	}
	build()
	check(ExitGood)

	add(2, rotten)
	in.Profiles[rh] = true
	build()
	if err := os.WriteFile(filepath.Join(blobs, hex.EncodeToString(rh[:])), []byte("rot"), 0o644); err != nil {
		t.Fatal(err)
	}
	check(ExitGood)

	add(3, junk)
	in.Profiles[jh] = true
	bad := add(4, good)
	bad.Schedule = &policyv1.ScheduleRecord{Zone: "Asia/Tehran", Grid: []byte{1}} // a grid of one slot
	build()
	got := check(ExitRefused)
	want := []string{"blob=" + hex.EncodeToString(jh[:]), "record=" + hex.EncodeToString(bytes.Repeat([]byte{4}, 16))}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("%v, want %v", got, want)
	}
}
