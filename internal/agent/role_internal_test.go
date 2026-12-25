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
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/control"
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
	// New always makes the Faults set; onNodeConfig reaches it through applyRootChain, so an Agent built
	// without one panics on the first config handed to it (red-1).
	a := &Agent{cfg: Config{Faults: NewFaults()}, lastPub: map[string]string{}, al: &nopAlerts{}}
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

// N-r2-5, N-r1-3: a clear is not taken while dns has still to be restarted onto the applied
// config, or is being restarted: the hub probed the old DNS_IP bind. It is dropped, not kept,
// because a kept clear would lift the hold the moment the restart ended with nobody having
// probed the new bind. The node stays held, and a clear the hub says after the restart lifts it.
func TestAClearWhileTheDNSRestartIsOwedIsDroppedNotKept(t *testing.T) {
	c1 := roleCfg(1, 7)
	held := rolehold.Hold(c1)

	// Owed: the clear arrives, the restart is made, the node is still held.
	a := restartAgent(t, c1, &held, nil)
	a.dnsRestart.Store(true)
	a.onRoleHold(context.Background(), clearMsg(c1))
	a.restartDNSIfDue(context.Background())
	if !a.roleHeldNow() {
		t.Fatal("a clear that came while the dns restart was owed lifted the hold when the restart ended")
	}
	a.onRoleHold(context.Background(), clearMsg(c1)) // the hub's verdict after the restart
	if a.roleHeldNow() || a.toldDNSHeld() {
		t.Fatal("a clear received after the restart did not lift the hold")
	}

	// Under way: the same while systemctl runs.
	b := restartAgent(t, c1, &held, nil)
	b.dnsRestarting.Store(true)
	b.onRoleHold(context.Background(), clearMsg(c1))
	b.dnsRestarting.Store(false)
	if !b.roleHeldNow() {
		t.Fatal("a clear that came during the dns restart lifted the hold")
	}
}

// N-r1-3: a clear that wins the race against the config it was decided for is dropped, so
// applying that config leaves the node held, and a clear for it received afterwards (and
// only that one) lifts the hold. The hub's probes cannot tell a bind change apart, so the
// early clear says nothing about the new bind.
func TestAClearBeforeItsConfigIsDroppedAndTheNodeStaysHeld(t *testing.T) {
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
	if !a.roleHeldNow() || !a.toldDNSHeld() {
		t.Fatal("the clear that came before its config lifted the hold of the new addresses")
	}
	// A clear for another config lifts nothing, and the one for this config does.
	a.onRoleHold(context.Background(), clearMsg(roleCfg(9, 99)))
	if !a.roleHeldNow() {
		t.Fatal("a clear for other addresses lifted the hold")
	}
	a.onRoleHold(context.Background(), clearMsg(c2))
	if a.roleHeldNow() || a.toldDNSHeld() {
		t.Fatal("a clear received after its config did not lift the hold")
	}
}

// N-r1-1: a clear handled after the stream it came on has ended is judged like any other
// clear, against the config and dns as they are now, and leaves nothing behind that a later
// config or restart could replay. With the restart owed it lifts nothing.
func TestAClearHandledAfterTheStreamEndedLeavesNothingToReplay(t *testing.T) {
	c1 := roleCfg(1, 7)
	held := rolehold.Hold(c1)
	a := restartAgent(t, c1, &held, nil)
	a.now = time.Now
	a.dnsRestart.Store(true)
	a.onStream(false)
	a.onRoleHold(context.Background(), clearMsg(c1)) // the worker gets to it after the stream broke
	a.restartDNSIfDue(context.Background())
	if !a.roleHeldNow() {
		t.Fatal("a clear from a stream that ended was replayed after the restart")
	}
	// The next config applies and replays nothing either.
	c2 := roleCfg(2, 7)
	if !a.applyWithRole(c2, func() bool { a.nodeCfg.Store(c2); return true }) {
		t.Fatal("the apply failed")
	}
	if !a.roleHeldNow() {
		t.Fatal("a clear that was not applied came back with a config")
	}
}

// N-r2-5: an apply that moves DNS_IP owes the restart before the role lock is let go,
// so a clear handled right behind it is not applied (a bind-only swap whose clear came
// from probes of the old listeners), and it is not applied by the restart either.
func TestAClearBehindABindEditIsDroppedAndTheNodeStaysHeld(t *testing.T) {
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
	if !a.roleHeldNow() {
		t.Fatal("the restart applied a clear decided on the old bind")
	}
	a.onRoleHold(context.Background(), clearMsg(c2))
	if a.roleHeldNow() {
		t.Fatal("a clear received after the restart did not lift the hold")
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

// N-r2-1, N-r2-2: the version the Heartbeat reports is the one dns runs on. It stays behind
// the applied one while the restart is owed (or fails), and catches up when the restart is
// made, which is the hub's cue to judge the new bind and say its verdict again.
func TestTheReportedVersionFollowsTheDNSRestart(t *testing.T) {
	c1 := roleCfg(1, 7)
	held := rolehold.Hold(c1)
	failing := true
	a := restartAgent(t, c1, &held, &failing)
	a.lastApplied = 1
	a.servedVersion.Store(1)
	a.mu.Lock()
	a.lastApplied = 2 // a config with a new bind is applied
	a.dnsRestart.Store(true)
	a.syncServedLocked()
	a.mu.Unlock()
	if got := a.servedVersion.Load(); got != 1 {
		t.Fatalf("served = %d while the restart is owed, want the version dns runs on (1)", got)
	}
	a.restartDNSIfDue(context.Background()) // fails
	if got := a.servedVersion.Load(); got != 1 {
		t.Fatalf("served = %d after a failed restart, want 1", got)
	}
	failing = false
	a.restartDNSIfDue(context.Background())
	if got := a.servedVersion.Load(); got != 2 {
		t.Fatalf("served = %d after the restart, want 2", got)
	}
	// With nothing owed an apply moves it at once.
	a.mu.Lock()
	a.lastApplied = 3
	a.syncServedLocked()
	a.mu.Unlock()
	if got := a.servedVersion.Load(); got != 3 {
		t.Fatalf("served = %d after an apply that owes no restart, want 3", got)
	}
}

// N4-r1-6: a clear that came before the applied config on the wire is dropped by its receive
// number, however the two workers were scheduled; one that came after it lifts the hold.
func TestAClearReceivedBeforeTheAppliedConfigIsDroppedBySequence(t *testing.T) {
	c1 := roleCfg(1, 7)
	held := rolehold.Hold(c1)
	a := roleAgent(t.TempDir(), c1, &held)
	a.role.cfgSeq = 5 // the config was received fifth
	a.onRoleHold(control.WithSeq(context.Background(), 4), clearMsg(c1))
	if !a.roleHeldNow() {
		t.Fatal("a clear received before the applied config lifted the hold")
	}
	a.onRoleHold(control.WithSeq(context.Background(), 6), clearMsg(c1))
	if a.roleHeldNow() {
		t.Fatal("a clear received after the applied config did not lift the hold")
	}
}
