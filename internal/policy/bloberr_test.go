package policy

import (
	"crypto/sha256"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// heldLoader is a loader over one directory with a clock the test moves and no pause before
// the second read.
func heldLoader(dir string) (p *Profiles, load ProfileLoader, now *time.Time) {
	p = NewProfiles(4)
	t := time.Unix(1000, 0)
	now = &t
	p.SetClock(func() time.Time { return *now })
	p.wait = func(time.Duration) {}
	return p, p.Bind(func(x [32]byte) (string, bool) { return filepath.Join(dir, nameOf(x)), true }), now
}

func whyOf(t *testing.T, err error) *BlobError {
	t.Helper()
	var be *BlobError
	if !errors.As(err, &be) {
		t.Fatalf("not a *BlobError: %v", err)
	}
	return be
}

// One bad read cuts nothing: the second read finds the profile. Mutant: load reads once.
func TestOneBadReadIsNotBelieved(t *testing.T) {
	dir := t.TempDir()
	h := writeBlob(t, dir, &blob.Spec{Default: blob.ActBlock})
	good := mustRead(t, filepath.Join(dir, nameOf(h)))
	for name, first := range map[string]func() ([]byte, error){
		"unreadable": func() ([]byte, error) { return nil, &fs.PathError{Op: "open", Path: "x", Err: syscall.EMFILE} },
		"damaged":    func() ([]byte, error) { return good[:len(good)-1], nil },
	} {
		p, load, _ := heldLoader(dir)
		reads := 0
		p.read = func(f string) ([]byte, error) {
			if reads++; reads == 1 {
				return first()
			}
			return os.ReadFile(f)
		}
		if _, err := load.Profile(h); err != nil || reads != 2 {
			t.Fatalf("%s once: %v after %d reads", name, err, reads)
		}
	}
}

// A damaged file is remembered for HoldBad, so a hundred Endpoints on it make two reads and
// not two hundred; after the hold the repaired file is found. Another hash is not held.
// Mutants: no hold (more reads); a hold that never ends (the repair is not found); a hold that
// is not per hash (the other profile fails).
func TestABadFileIsHeldPerHash(t *testing.T) {
	dir := t.TempDir()
	h := writeBlob(t, dir, &blob.Spec{Default: blob.ActBlock})
	other := writeBlob(t, dir, &blob.Spec{Default: blob.ActBypass})
	good := mustRead(t, filepath.Join(dir, nameOf(h)))
	if err := os.WriteFile(filepath.Join(dir, nameOf(h)), good[:len(good)-1], 0o644); err != nil {
		t.Fatal(err)
	}
	p, load, now := heldLoader(dir)
	reads := 0
	p.read = func(f string) ([]byte, error) { reads++; return os.ReadFile(f) }
	for i := 0; i < 100; i++ {
		_, err := load.Profile(h)
		if be := whyOf(t, err); be.Why != BlobDamaged || be.Hash != h || !errors.Is(err, ErrBlobMissing) || !be.Until.Equal(now.Add(HoldBad)) {
			t.Fatalf("%+v", be)
		}
	}
	if reads != 2 {
		t.Fatalf("%d reads for a hundred queries of one bad file", reads)
	}
	if _, err := load.Profile(other); err != nil {
		t.Fatalf("a healthy profile: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, nameOf(h)), good, 0o644); err != nil {
		t.Fatal(err)
	}
	*now = now.Add(HoldBad - time.Millisecond)
	if _, err := load.Profile(h); err == nil {
		t.Fatal("the hold ended early")
	}
	*now = now.Add(time.Millisecond)
	if _, err := load.Profile(h); err != nil {
		t.Fatalf("a repaired file: %v", err)
	}
}

// Bytes that hash to their name and do not open are refused: no second read, and no later
// read by this process, with the decoder's code for the agent. Mutant: refused is taken for
// damaged and read again after the hold.
func TestARefusedBlobIsNotReadAgain(t *testing.T) {
	dir := t.TempDir()
	raw := []byte("these bytes are what the panel named and no profile")
	h := [32]byte(sha256.Sum256(raw))
	if err := os.WriteFile(filepath.Join(dir, nameOf(h)), raw, 0o644); err != nil {
		t.Fatal(err)
	}
	p, load, now := heldLoader(dir)
	reads := 0
	p.read = func(f string) ([]byte, error) { reads++; return os.ReadFile(f) }
	_, err := load.Profile(h)
	be := whyOf(t, err)
	if be.Why != BlobRefused || be.Code == "" || be.Code == reason.HashMismatch || !be.Until.IsZero() || reads != 1 {
		t.Fatalf("%+v after %d reads", be, reads)
	}
	*now = now.Add(24 * time.Hour)
	if _, err := load.Profile(h); whyOf(t, err).Why != BlobRefused || reads != 1 {
		t.Fatalf("a day later: %v after %d reads", err, reads)
	}
}

// A hold belongs to the file it was read from: an image that names another file for the hash
// reads its own.
func TestAHoldIsOfOneFile(t *testing.T) {
	d1, d2 := t.TempDir(), t.TempDir()
	h := writeBlob(t, d2, &blob.Spec{Default: blob.ActBlock})
	p, l1, _ := heldLoader(d1) // no file in d1
	if _, err := l1.Profile(h); whyOf(t, err).Why != BlobMissing {
		t.Fatal(err)
	}
	l2 := p.Bind(func(x [32]byte) (string, bool) { return filepath.Join(d2, nameOf(x)), true })
	if _, err := l2.Profile(h); err != nil {
		t.Fatalf("the other image's file: %v", err)
	}
}

// A hash the image does not list cannot turn up while that image lasts, and nothing is held
// for it.
func TestAnUnlistedHashHasNoEnd(t *testing.T) {
	_, err := NewProfiles(1).Bind(func([32]byte) (string, bool) { return "", false }).Profile([32]byte{7})
	if be := whyOf(t, err); be.Why != BlobMissing || !be.Until.IsZero() {
		t.Fatalf("%+v", be)
	}
}
