package dnsrole

import (
	"os"
	"path/filepath"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/rolehold"
)

// dns starts from the stored hold and the config it serves, so no query is answered in the
// gap before the agent's first message (SC 5.2b, S-r2-4; N-r1-4). A refactor that drops
// the start-up line would reopen that gap with every other test still green.
func TestDNSStartsHeldFromTheDiskRecord(t *testing.T) {
	dir := t.TempDir()
	c := nodeConfig(t, "127.0.0.2")
	if startHeld(dir, c) {
		t.Fatal("held with no third address and nothing stored")
	}
	c.FreeBindIp, c.FreeAdvertisedIp = []byte{10, 0, 0, 7}, []byte{8, 8, 4, 4}
	if !startHeld(dir, c) {
		t.Fatal("not held with a third address and nothing stored")
	}
	st := rolehold.New(dir, nil)
	rec, ok := rolehold.Clear(clearFor(c), c)
	if !ok {
		t.Fatal("the clear for the config did not apply")
	}
	if err := st.Save(rec); err != nil {
		t.Fatal(err)
	}
	if startHeld(dir, c) {
		t.Fatal("held with a stored clear for this config")
	}
	moved := nodeConfig(t, "127.0.0.2")
	moved.FreeBindIp, moved.FreeAdvertisedIp = []byte{10, 0, 0, 8}, []byte{8, 8, 4, 4}
	if !startHeld(dir, moved) {
		t.Fatal("a stored clear stood for another free address")
	}
	if err := os.WriteFile(filepath.Join(dir, "role-hold"), []byte("junk"), 0o640); err != nil {
		t.Fatal(err)
	}
	if !startHeld(dir, c) {
		t.Fatal("a record that does not read did not hold")
	}
}

// A role_hold message from the agent sets and clears the flag the Handler reads.
func TestRoleHoldMessageSetsTheEnvFlag(t *testing.T) {
	e := newEnv()
	ex := limits.NewExemption()
	apply := func(held bool) {
		e.apply(&sock.Msg{Type: sock.TypeRoleHold, RoleHold: &sock.RoleHold{Held: held}}, t.TempDir(), func(string) {}, ex)
	}
	apply(true)
	if !e.Held() {
		t.Fatal("a hold did not set the flag")
	}
	apply(false)
	if e.Held() {
		t.Fatal("a clear did not end the hold")
	}
}

func clearFor(c *hubv1.NodeConfig) *hubv1.RoleHold {
	return &hubv1.RoleHold{Held: false, RoleAddrsSha256: wire.RoleAddrsDigest(c)}
}
