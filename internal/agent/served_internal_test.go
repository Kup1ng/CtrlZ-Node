package agent

import (
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
)

// N4-r2-1: the flag that says a restart is under way is already clear when owedMu is
// released, so a NodeConfig of the same bind that was waiting on owedMu syncs the version
// the Heartbeat reports instead of seeing "restarting" and leaving it behind.
func TestTheRestartTailClearsItsFlagBeforeItReleasesOwedMu(t *testing.T) {
	root, err := store.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	a := &Agent{root: root, lastApplied: 1}
	a.dnsRestarting.Store(true)

	a.mu.Lock() // holds the tail inside its owedMu section, after it took owedMu
	tailDone := make(chan struct{})
	go func() { defer close(tailDone); a.finishDNSRestart() }()
	waitFor(t, func() bool {
		if a.owedMu.TryLock() {
			a.owedMu.Unlock()
			return false
		}
		return true // the tail holds it
	})

	var wg sync.WaitGroup
	wg.Add(1)
	go func() { // the next NodeConfig: same bind, a newer version
		defer wg.Done()
		a.owedMu.Lock()
		defer a.owedMu.Unlock()
		a.mu.Lock()
		defer a.mu.Unlock()
		a.lastApplied = 2
		a.syncServedLocked()
	}()
	time.Sleep(50 * time.Millisecond) // let it queue on owedMu behind the tail
	a.mu.Unlock()
	<-tailDone
	wg.Wait()
	if got := a.servedVersion.Load(); got != 2 {
		t.Fatalf("the served version is %d, want 2 (the applied one)", got)
	}
	if a.dnsRestarting.Load() {
		t.Fatal("the restarting flag is still set")
	}
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 500; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("timed out")
}

// N4-r2-2: a panic while a NodeConfig is stored (the control queue recovers it) must not
// leave owedMu locked, or the restart tail and every later config would wait for good.
func TestAPanicWhileStoringAConfigLeavesOwedMuFree(t *testing.T) {
	c := roleCfg(1, 7)
	a := roleAgent(t.TempDir(), c, nil)
	a.cfg.NoSystem = true // no owed marker, so no root is needed
	// The store (a.ncs is nil) fails and its alert goes to a nil alerter, which panics inside the
	// apply, as a bug in a store or publish call would.
	a.al = nil
	func() {
		defer func() { _ = recover() }()
		a.storeNodeConfig(t.Context(), roleCfg(2, 8), roleCfg(2, 8), roleCfg(2, 8), bindVerdict{})
		t.Error("the apply did not panic, so the test checks nothing")
	}()
	if !a.owedMu.TryLock() {
		t.Fatal("owedMu is still held after a panic in the apply")
	}
	a.owedMu.Unlock()
}
