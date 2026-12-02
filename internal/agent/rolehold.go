package agent

import (
	"context"
	"sync"
	"sync/atomic"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/rolehold"
)

// The role-check hold (SC 5.2b, Role check; p4-nodes 7.9a). The hub probes the role of
// each public address and says the result with RoleHold. The node does not lean on that
// message for its own safety: a stored "not held" belongs to the four role addresses it
// was decided for (package rolehold), so a NodeConfig that changes any of them holds the
// node at once, on disk, before dns hears of the new address, and the hold ends only by
// a RoleHold{held:false} whose digest is the digest of the config the node has applied
// (S-r1-4, S-r2-4). With the control stream cut and the hub silent a node never opens
// a hold on its own.

// roleState is the agent's hold. mu orders every change of the record and the message
// to dns that follows it.
type roleState struct {
	mu  sync.Mutex
	st  *rolehold.Store
	rec *rolehold.Record // what is on disk, nil for nothing
	// pending is the newest clear that did not match the config the node had applied when
	// it arrived. A clear is decided for the addresses of a config the hub has already
	// put in a NodeConfig, and the two travel on separate queues, so the clear can win the
	// race by a few milliseconds; it is tried again when the config is applied. It is
	// dropped when the stream ends and when any hold arrives, so it never outlives the
	// stream it came on. It is an atomic so the receive loop can drop it without waiting
	// for a disk write.
	pending atomic.Pointer[hubv1.RoleHold]
}

// loadRoleHold reads the record at start. A record that does not read is a hold, with
// an alert: the node says it cannot tell what it was told and stays closed until the hub
// speaks.
func (a *Agent) loadRoleHold() {
	a.role.st = rolehold.New(a.root.Path(store.DirConfig), a.fsw)
	rec, err := a.role.st.Load()
	if err != nil {
		a.al.Alert(alert.Alert{Code: alert.ConfigFallback, Detail: "the role hold on disk did not read: the node holds until the hub speaks"})
	}
	a.role.rec = rec
}

// roleHeld is whether the node holds its Plain listeners now. The caller holds role.mu.
func (a *Agent) roleHeldLocked() bool { return rolehold.Held(a.role.rec, a.nodeCfg.Load()) }

// roleHeld is roleHeldLocked for a caller that holds nothing.
func (a *Agent) roleHeld() bool {
	a.role.mu.Lock()
	defer a.role.mu.Unlock()
	return a.roleHeldLocked()
}

// publishRoleLocked tells dns the hold. The caller holds role.mu, so two changes reach
// dns in the order they were written.
func (a *Agent) publishRoleLocked() {
	a.publish("role_hold", &sock.Msg{Type: sock.TypeRoleHold, RoleHold: &sock.RoleHold{Held: a.roleHeldLocked()}})
}

func (a *Agent) publishRole() {
	a.role.mu.Lock()
	defer a.role.mu.Unlock()
	a.publishRoleLocked()
}

// saveRoleLocked writes rec and keeps it. A record that cannot be written is not kept:
// the caller must not go on as if the node held.
func (a *Agent) saveRoleLocked(rec rolehold.Record) bool {
	if err := a.role.st.Save(rec); err != nil {
		a.al.Alert(alert.Alert{Code: alert.ConfigFallback, Detail: "the role hold could not be stored"})
		return false
	}
	a.role.rec = &rec
	return true
}

// roleBeforeConfig runs before a NodeConfig is stored and handed to dns. It writes the
// hold the new config calls for and tells dns, so by the time dns sees an address it may
// open, the hold is already in force. It reports false when the hold could not be
// stored, and then the config is not applied: a node must not take an address it cannot
// hold.
func (a *Agent) roleBeforeConfig(next *hubv1.NodeConfig) bool {
	a.role.mu.Lock()
	defer a.role.mu.Unlock()
	prev := a.nodeCfg.Load()
	rec, changed := rolehold.OnApply(a.role.rec, prev, next)
	if changed && !a.saveRoleLocked(rec) {
		return false
	}
	a.publishRoleLocked()
	return true
}

// roleAfterConfig tries the clear that arrived before the config it was decided for.
func (a *Agent) roleAfterConfig() {
	a.role.mu.Lock()
	defer a.role.mu.Unlock()
	if m := a.role.pending.Load(); m != nil {
		a.tryClearLocked(m)
	}
}

// tryClearLocked applies a clear when its digest is the applied config's. It keeps the
// message as pending when it is not, and reports whether the hold changed.
func (a *Agent) tryClearLocked(m *hubv1.RoleHold) {
	cfg := a.nodeCfg.Load()
	rec, ok := rolehold.Clear(m, cfg)
	if !ok {
		a.role.pending.Store(m)
		return
	}
	a.role.pending.Store(nil)
	if a.role.rec != nil && !a.role.rec.Held && string(a.role.rec.Digest) == string(rec.Digest) {
		return // already clear for this config
	}
	if a.saveRoleLocked(rec) {
		a.publishRoleLocked()
	}
}

// onRoleHold takes the hub's RoleHold. A hold applies at once to the applied config. A
// clear applies only when its digest is that config's; otherwise it waits for the
// config it names (roleState.pending).
func (a *Agent) onRoleHold(_ context.Context, m *hubv1.RoleHold) {
	a.role.mu.Lock()
	defer a.role.mu.Unlock()
	cfg := a.nodeCfg.Load()
	if m.GetHeld() {
		a.role.pending.Store(nil)
		if cfg == nil {
			return // no config, no second role: the first config decides (rolehold.Held)
		}
		rec := rolehold.Hold(cfg)
		if a.role.rec != nil && a.role.rec.Held && string(a.role.rec.Digest) == string(rec.Digest) {
			return
		}
		if a.saveRoleLocked(rec) {
			a.publishRoleLocked()
		}
		return
	}
	a.tryClearLocked(m)
}

// roleStreamEnded drops a clear that was waiting: it belongs to a stream that is gone.
func (a *Agent) roleStreamEnded() { a.role.pending.Store(nil) }
