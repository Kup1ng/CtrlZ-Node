package rolehold_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/rolehold"
)

func ip(a, b, c, d byte) []byte { return []byte{a, b, c, d} }

func cfg(free bool) *hubv1.NodeConfig {
	c := &hubv1.NodeConfig{DnsBindIp: ip(10, 0, 0, 1), DnsAdvertisedIp: ip(203, 0, 113, 1)}
	if free {
		c.FreeBindIp, c.FreeAdvertisedIp = ip(10, 0, 0, 3), ip(203, 0, 113, 3)
	}
	return c
}

func clearFor(c *hubv1.NodeConfig) *hubv1.RoleHold {
	return &hubv1.RoleHold{Held: false, RoleAddrsSha256: wire.RoleAddrsDigest(c)}
}

// With nothing stored a node holds only when it has a third address (S-r1-5).
func TestNothingStoredHoldsOnlyWithAFreeBind(t *testing.T) {
	if rolehold.Held(nil, cfg(false)) {
		t.Fatal("a node with no free address held with nothing stored")
	}
	if !rolehold.Held(nil, cfg(true)) {
		t.Fatal("a node with a free address did not hold with nothing stored")
	}
	if rolehold.Held(nil, nil) {
		t.Fatal("the Plain-only fallback held")
	}
}

// A stored "not held" is only true for the config it was decided for (S-r2-4).
func TestAStoredClearBelongsToItsAddresses(t *testing.T) {
	a := cfg(true)
	rec, ok := rolehold.Clear(clearFor(a), a)
	if !ok || rolehold.Held(&rec, a) {
		t.Fatal("a clear for the applied config did not lift the hold")
	}
	b := cfg(true)
	b.FreeBindIp = ip(10, 0, 0, 4) // an address edit
	if !rolehold.Held(&rec, b) {
		t.Fatal("a stored clear stood for a config with another address")
	}
	// Only a changed role address matters: a version bump alone keeps the clear.
	same := cfg(true)
	same.Version = 99
	if rolehold.Held(&rec, same) {
		t.Fatal("a config change that moved no role address held the node")
	}
}

// A clear whose digest is another config's, a hold, and a missing config lift nothing.
func TestOnlyTheMatchingClearLiftsTheHold(t *testing.T) {
	a, b := cfg(true), cfg(true)
	b.DnsAdvertisedIp = ip(203, 0, 113, 9)
	if _, ok := rolehold.Clear(clearFor(b), a); ok {
		t.Fatal("a clear decided for other addresses applied")
	}
	if _, ok := rolehold.Clear(&hubv1.RoleHold{Held: true}, a); ok {
		t.Fatal("a hold cleared")
	}
	if _, ok := rolehold.Clear(clearFor(a), nil); ok {
		t.Fatal("a clear applied to no config")
	}
}

// OnApply holds the node itself when a role address changes, and never clears it.
func TestOnApplyHoldsOnAnAddressChangeAndNeverClears(t *testing.T) {
	a := cfg(true)
	clear, _ := rolehold.Clear(clearFor(a), a)

	moved := cfg(true)
	moved.FreeBindIp = ip(10, 0, 0, 4)
	rec, changed := rolehold.OnApply(&clear, a, moved)
	if !changed || !rec.Held || !bytes.Equal(rec.Digest, wire.RoleAddrsDigest(moved)) {
		t.Fatalf("an address edit: %+v changed %v", rec, changed)
	}
	// The edit that ADDS the third address.
	rec, changed = rolehold.OnApply(&clear, cfg(false), cfg(true))
	if !changed || !rec.Held {
		t.Fatalf("a third address: %+v changed %v", rec, changed)
	}
	// A config that moves no role address leaves a clear alone, and a hold stays.
	same := cfg(true)
	same.Version = 7
	if rec, changed = rolehold.OnApply(&clear, a, same); changed || rec.Held {
		t.Fatalf("an unrelated config: %+v changed %v", rec, changed)
	}
	held := rolehold.Hold(a)
	if rec, _ = rolehold.OnApply(&held, a, same); !rec.Held {
		t.Fatal("a config cleared a hold")
	}
}

// A node that has never heard a hold and has no free address on either side is not held by
// an address change: it has no second role to cross, and a hub of its version may not
// speak RoleHold at all. With a record, or a free address, it is.
func TestOnApplyOfANodeWithNoThirdAddress(t *testing.T) {
	a, b := cfg(false), cfg(false)
	b.DnsAdvertisedIp = ip(203, 0, 113, 2)
	if rec, _ := rolehold.OnApply(nil, a, b); rec.Held {
		t.Fatal("a node with no third address and no record was held")
	}
	if rec, _ := rolehold.OnApply(nil, nil, b); rec.Held {
		t.Fatal("the first config of a node with no third address held it")
	}
	if rec, _ := rolehold.OnApply(nil, nil, cfg(true)); !rec.Held {
		t.Fatal("the first config with a third address did not hold")
	}
	stored, _ := rolehold.Clear(clearFor(a), a)
	if rec, _ := rolehold.OnApply(&stored, a, b); !rec.Held {
		t.Fatal("a node that has heard the hub was not held by an address change")
	}
}

func TestSaveAndLoadBack(t *testing.T) {
	dir := t.TempDir()
	s := rolehold.New(dir, nil)
	if rec, err := s.Load(); rec != nil || err != nil {
		t.Fatalf("empty dir: %+v %v", rec, err)
	}
	a := cfg(true)
	want := rolehold.Hold(a)
	if err := s.Save(want); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil || got == nil || !got.Held || !bytes.Equal(got.Digest, want.Digest) {
		t.Fatalf("%+v %v", got, err)
	}
	if err := s.Save(rolehold.Record{Held: true}); err == nil {
		t.Fatal("a record with no digest was saved")
	}
}

// A file that does not read or parse is a hold with an error, never a free pass.
func TestACorruptRecordHolds(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "role-hold"), []byte("garbage"), 0o640); err != nil {
		t.Fatal(err)
	}
	rec, err := rolehold.New(dir, nil).Load()
	if err == nil || rec == nil || !rec.Held {
		t.Fatalf("%+v %v", rec, err)
	}
	if !rolehold.Held(rec, cfg(false)) {
		t.Fatal("a corrupt record did not hold")
	}
}

// N-r2-2: a stored hold stands even when the config cannot be read (the node is on the
// Plain-only fallback), so a record that did not read, or a hold the hub put, is not
// forgotten by a second fault.
func TestAStoredHoldStandsWithNoConfig(t *testing.T) {
	if !rolehold.Held(&rolehold.Record{Held: true}, nil) {
		t.Fatal("a stored hold was ignored for want of a config")
	}
	if rolehold.Held(&rolehold.Record{Held: false, Digest: make([]byte, 32)}, nil) {
		t.Fatal("a stored clear held a node with no config")
	}
}

// N-r2-3: Remove takes the record away, and a second Remove is not an error.
func TestRemoveForgetsTheRecord(t *testing.T) {
	s := rolehold.New(t.TempDir(), nil)
	c := cfg(true)
	if err := s.Save(rolehold.Hold(c)); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(); err != nil {
		t.Fatal(err)
	}
	if rec, err := s.Load(); rec != nil || err != nil {
		t.Fatalf("a removed record loaded: %+v %v", rec, err)
	}
	if err := s.Remove(); err != nil {
		t.Fatalf("removing nothing: %v", err)
	}
}
