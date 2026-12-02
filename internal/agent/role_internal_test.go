package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/rolehold"
)

type nopAlerts struct{ n int }

func (a *nopAlerts) Alert(alert.Alert) { a.n++ }

func roleCfg(version uint64, free byte) *hubv1.NodeConfig {
	return &hubv1.NodeConfig{Version: version, DnsBindIp: []byte{10, 0, 0, 1}, DnsAdvertisedIp: []byte{203, 0, 113, 1},
		FreeBindIp: []byte{10, 0, 0, free}, FreeAdvertisedIp: []byte{203, 0, 113, free}}
}

func clearMsg(c *hubv1.NodeConfig) *hubv1.RoleHold {
	return &hubv1.RoleHold{Held: false, RoleAddrsSha256: wire.RoleAddrsDigest(c)}
}

// roleAgent is an Agent with only what the hold touches. With no agent socket, publish
// does nothing and role.told records what dns would have been told.
func roleAgent(dir string, applied *hubv1.NodeConfig, rec *rolehold.Record) *Agent {
	a := &Agent{lastPub: map[string]string{}, al: &nopAlerts{}}
	a.role.st = rolehold.New(dir, nil)
	a.role.rec = rec
	a.nodeCfg.Store(applied)
	return a
}

func (a *Agent) toldDNSHeld() bool {
	a.role.mu.Lock()
	defer a.role.mu.Unlock()
	return a.role.told
}

// N-r1-1, N-r1-6: a clear decided for the old addresses that is handled while the config
// of the new ones is being applied must neither lift the hold nor leave dns told "not
// held". The roleQ worker runs beside the config worker, so the clear is sent from another
// goroutine in the middle of the apply, where the old code had released the lock.
func TestAStaleClearDuringAnApplyLeavesDNSHeld(t *testing.T) {
	c1, c2 := roleCfg(1, 7), roleCfg(2, 8)
	cleared := rolehold.Record{Held: false, Digest: wire.RoleAddrsDigest(c1)}
	a := roleAgent(t.TempDir(), c1, &cleared)

	done := make(chan struct{})
	ok := a.applyWithRole(c2, func() bool {
		go func() {
			defer close(done)
			a.onRoleHold(context.Background(), clearMsg(c1))
		}()
		time.Sleep(150 * time.Millisecond) // the clear is waiting for the role lock
		// apply runs under the role lock, so reading told here is safe; had the lock been
		// released, the clear would have been handled by now and told dns "not held".
		if !a.role.told {
			t.Error("dns was told not held while the config was being applied")
		}
		a.nodeCfg.Store(c2)
		return true
	})
	if !ok {
		t.Fatal("the apply failed")
	}
	<-done
	a.role.mu.Lock()
	held := rolehold.Held(a.role.rec, a.nodeCfg.Load())
	a.role.mu.Unlock()
	if !held {
		t.Fatal("a clear for the old addresses lifted the hold of the new ones")
	}
	if !a.toldDNSHeld() {
		t.Fatalf("dns was left told not held")
	}
}

// N-r1-5: a hold that cannot be written is still a hold, for the agent and for dns. A
// clear that cannot be written is refused.
func TestAHoldThatCannotBeStoredStillHolds(t *testing.T) {
	// The config directory is a regular file, so every write below fails.
	bad := filepath.Join(t.TempDir(), "notadir")
	if err := os.WriteFile(bad, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	c1 := roleCfg(1, 7)
	cleared := rolehold.Record{Held: false, Digest: wire.RoleAddrsDigest(c1)}
	a := roleAgent(bad, c1, &cleared)
	// The node is clear for c1: dns was told so.
	a.publishRole()
	if a.toldDNSHeld() {
		t.Fatal("setup: the node should start clear")
	}
	a.onRoleHold(context.Background(), &hubv1.RoleHold{Held: true})
	if !a.roleHeldNow() || !a.toldDNSHeld() {
		t.Fatalf("a hold that failed to store did not hold (agent %v, dns %v)", a.roleHeldNow(), a.toldDNSHeld())
	}
	// A clear that cannot be stored is refused: the node stays held.
	a.onRoleHold(context.Background(), clearMsg(c1))
	if !a.roleHeldNow() || !a.toldDNSHeld() {
		t.Fatal("a clear that could not be stored lifted the hold")
	}
	if a.al.(*nopAlerts).n == 0 {
		t.Fatal("no alert for a hold that could not be stored")
	}
}

func (a *Agent) roleHeldNow() bool {
	a.role.mu.Lock()
	defer a.role.mu.Unlock()
	return rolehold.Held(a.role.rec, a.nodeCfg.Load())
}

// N-r2-3: a hold that cannot be written must not leave the old clear on disk, where the
// next start would read it as a clear for the same addresses.
func TestAHoldThatCannotBeWrittenRemovesTheOldClear(t *testing.T) {
	dir := t.TempDir()
	c1 := roleCfg(1, 7)
	cleared := rolehold.Record{Held: false, Digest: wire.RoleAddrsDigest(c1)}
	if err := rolehold.New(dir, nil).Save(cleared); err != nil {
		t.Fatal(err)
	}
	a := roleAgent(dir, c1, &cleared)
	a.role.st = rolehold.New(dir, &fsx.Writer{Hook: func(string, fsx.Step) error { return errors.New("disk full") }})
	a.onRoleHold(context.Background(), &hubv1.RoleHold{Held: true})
	if !a.roleHeldNow() {
		t.Fatal("the hold did not hold in memory")
	}
	rec, err := rolehold.New(dir, nil).Load()
	if err != nil {
		t.Fatal(err)
	}
	// After a restart the node reads what is on disk against the config it serves: it
	// must hold.
	if !rolehold.Held(rec, c1) {
		t.Fatalf("after a restart the old clear lifted the hold: %+v", rec)
	}
}

// restartAgent is a roleAgent that can run restartDNSIfDue: a root for the owed marker and
// a runner whose "systemctl restart" fails while *failing is true.
func restartAgent(t *testing.T, applied *hubv1.NodeConfig, rec *rolehold.Record, failing *bool) *Agent {
	t.Helper()
	root, err := store.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	a := roleAgent(t.TempDir(), applied, rec)
	a.root = root
	a.cfg.Runner = &fake.Runner{Reply: func(fake.Call) ([]byte, error) {
		if failing != nil && *failing {
			return nil, errors.New("polkit rule not loaded")
		}
		return nil, nil
	}}
	return a
}

// N-r2-5, N-r3-1: a clear is not taken while dns has still to be restarted onto the applied
// config, or is being restarted: the hub probed the old DNS_IP bind. The hub sends it once,
// so it is kept, and it lifts the hold when the restart has succeeded, with no second clear.
func TestAClearWaitsForTheOwedDNSRestartAndThenTakesEffect(t *testing.T) {
	c1 := roleCfg(1, 7)
	held := rolehold.Hold(c1)

	// Owed: the clear arrives, the restart is made, the hold lifts.
	a := restartAgent(t, c1, &held, nil)
	a.dnsRestart.Store(true)
	a.onRoleHold(context.Background(), clearMsg(c1))
	if !a.roleHeldNow() {
		t.Fatal("a clear lifted the hold while the dns restart was owed")
	}
	a.restartDNSIfDue(context.Background())
	if a.roleHeldNow() || a.toldDNSHeld() {
		t.Fatal("the clear was not applied once dns had been restarted")
	}

	// Under way: the clear arrives while systemctl runs; the restart's end applies it.
	b := restartAgent(t, c1, &held, nil)
	b.dnsRestarting.Store(true)
	b.onRoleHold(context.Background(), clearMsg(c1))
	if !b.roleHeldNow() {
		t.Fatal("a clear lifted the hold while dns was being restarted")
	}
	b.dnsRestarting.Store(false)
	b.replayPendingClear()
	if b.roleHeldNow() || b.toldDNSHeld() {
		t.Fatal("the clear was not applied when the restart ended")
	}
}

// N-r3-1: a restart that fails and later succeeds. The clear stays pending through the
// failure (the debt is owed again) and takes effect with the success.
func TestAClearSurvivesAFailedThenSuccessfulRestart(t *testing.T) {
	c1 := roleCfg(1, 7)
	held := rolehold.Hold(c1)
	failing := true
	a := restartAgent(t, c1, &held, &failing)
	a.dnsRestart.Store(true)
	a.onRoleHold(context.Background(), clearMsg(c1))
	a.restartDNSIfDue(context.Background())
	if !a.roleHeldNow() || !a.dnsRestart.Load() {
		t.Fatal("a failed restart lifted the hold, or did not stay owed")
	}
	failing = false
	a.restartDNSIfDue(context.Background())
	if a.roleHeldNow() || a.toldDNSHeld() {
		t.Fatal("the clear was lost across the failed restart")
	}
}

// N-r3-1, N-r3-2: a clear that wins the race against the config it was decided for takes
// effect when that config is applied, and a clear for another config never does.
func TestAClearBeforeItsConfigTakesEffectWithTheConfig(t *testing.T) {
	c1, c2 := roleCfg(1, 7), roleCfg(2, 8)
	cleared := rolehold.Record{Held: false, Digest: wire.RoleAddrsDigest(c1)}
	a := roleAgent(t.TempDir(), c1, &cleared)
	a.onRoleHold(context.Background(), clearMsg(c2)) // one clear, before the config
	if a.roleHeldNow() {
		t.Fatal("setup: the node is clear for c1")
	}
	if !a.applyWithRole(c2, func() bool { a.nodeCfg.Store(c2); return true }) {
		t.Fatal("the apply failed")
	}
	if a.roleHeldNow() || a.toldDNSHeld() {
		t.Fatal("the clear that came before its config did not lift the hold")
	}

	// A clear for neither config stays pending and lifts nothing, whatever is applied.
	c3 := roleCfg(3, 9)
	d := roleAgent(t.TempDir(), c1, &cleared)
	d.onRoleHold(context.Background(), clearMsg(roleCfg(9, 99)))
	if !d.applyWithRole(c3, func() bool { d.nodeCfg.Store(c3); return true }) {
		t.Fatal("the apply failed")
	}
	if !d.roleHeldNow() || !d.toldDNSHeld() {
		t.Fatal("a clear for other addresses lifted the hold")
	}
}

// N-r3-1: a hold from the hub and the end of the stream both forget the pending clear.
func TestAPendingClearEndsWithTheStreamOrAHold(t *testing.T) {
	c1 := roleCfg(1, 7)
	held := rolehold.Hold(c1)
	for _, how := range []string{"stream", "hold"} {
		a := restartAgent(t, c1, &held, nil)
		a.now = time.Now
		a.dnsRestart.Store(true)
		a.onRoleHold(context.Background(), clearMsg(c1))
		if how == "stream" {
			a.onStream(false)
		} else {
			a.onRoleHold(context.Background(), &hubv1.RoleHold{Held: true})
		}
		a.restartDNSIfDue(context.Background())
		if !a.roleHeldNow() {
			t.Fatalf("a clear from before the %s ended was applied", how)
		}
	}
}

// N-r2-5: an apply that moves DNS_IP owes the restart before the role lock is let go,
// so a clear handled right behind it is not applied until dns runs on the new bind
// (a bind-only swap whose clear came from probes of the old listeners).
func TestAClearBehindABindEditWaitsForTheRestart(t *testing.T) {
	c1 := roleCfg(1, 7)
	cleared := rolehold.Record{Held: false, Digest: wire.RoleAddrsDigest(c1)}
	a := restartAgent(t, c1, &cleared, nil)
	c2 := roleCfg(2, 7)
	c2.DnsBindIp = []byte{10, 0, 0, 9}
	if !a.applyWithRole(c2, func() bool {
		a.nodeCfg.Store(c2)
		a.dnsRestart.Store(true) // what the NodeConfig worker does inside the closure
		return true
	}) {
		t.Fatal("the apply failed")
	}
	a.onRoleHold(context.Background(), clearMsg(c2))
	if !a.roleHeldNow() {
		t.Fatal("a clear for a bind nobody probed lifted the hold")
	}
	a.restartDNSIfDue(context.Background())
	if a.roleHeldNow() {
		t.Fatal("the clear did not take effect after the restart")
	}
}

// N-r3-3: a hold from the hub while there is no config is stored, so the first config is
// held and only a clear for it lifts it.
func TestAHubHoldWithNoConfigHoldsTheFirstConfig(t *testing.T) {
	dir := t.TempDir()
	a := roleAgent(dir, nil, nil)
	a.onRoleHold(context.Background(), &hubv1.RoleHold{Held: true})
	if !a.roleHeldNow() || !a.toldDNSHeld() {
		t.Fatal("a hold with no config was ignored")
	}
	// On disk too: after a restart of the agent, still held with no config.
	rec, err := rolehold.New(dir, nil).Load()
	if err != nil || !rolehold.Held(rec, nil) {
		t.Fatalf("the hold was not stored: %+v %v", rec, err)
	}
	c1 := roleCfg(1, 7)
	if !a.applyWithRole(c1, func() bool { a.nodeCfg.Store(c1); return true }) {
		t.Fatal("the apply failed")
	}
	if !a.roleHeldNow() {
		t.Fatal("the first config lifted a hold of the hub's")
	}
	a.onRoleHold(context.Background(), clearMsg(c1))
	if a.roleHeldNow() {
		t.Fatal("a clear for the first config did not lift it")
	}
}
