package agent

import (
	"bytes"
	"context"
	"sync"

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
	// told is the hold last handed to dns. Only tests read it: it is how they see that dns
	// and the agent agree after a race.
	told bool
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

// publishRoleFor tells dns whether the node holds while it serves cfg. The caller holds
// role.mu, so two changes reach dns in the order they were written. cfg is explicit
// because the hold of a config that is about to be applied must reach dns before the
// config does, while a.nodeCfg still names the old one: reading a.nodeCfg there told dns
// "not held" for a first config (red-1, red-2).
func (a *Agent) publishRoleFor(cfg *hubv1.NodeConfig) {
	held := rolehold.Held(a.role.rec, cfg)
	a.role.told = held
	a.publish("role_hold", &sock.Msg{Type: sock.TypeRoleHold, RoleHold: &sock.RoleHold{Held: held}})
}

// publishRoleLocked is publishRoleFor the applied config.
func (a *Agent) publishRoleLocked() { a.publishRoleFor(a.nodeCfg.Load()) }

func (a *Agent) publishRole() {
	a.role.mu.Lock()
	defer a.role.mu.Unlock()
	a.publishRoleLocked()
}

// saveRoleLocked writes rec and keeps it. The two directions fail differently. A hold
// that cannot be written is still kept in memory and still published: a failed hold
// must hold, and after a restart the disk gives a hold anyway (nothing stored, or a
// "not held" whose digest is not the config's; rolehold.Held). That holds for the apply
// path, where the digest is the new config's. For a hold of the config already applied
// the old "not held" record on disk would be read as a clear after a restart, so it is
// removed (best effort; a directory that cannot be written cannot be cleaned either,
// and the hub says the hold again on the next stream). A clear that cannot be written
// is refused, so the node stays held (N-r1-5, N-r2-3).
func (a *Agent) saveRoleLocked(rec rolehold.Record) bool {
	if err := a.role.st.Save(rec); err != nil {
		a.al.Alert(alert.Alert{Code: alert.ConfigFallback, Detail: "the role hold could not be stored"})
		if !rec.Held {
			return false
		}
		if old := a.role.rec; old != nil && !old.Held && bytes.Equal(old.Digest, rec.Digest) {
			_ = a.role.st.Remove()
		}
	}
	a.role.rec = &rec
	return true
}

// applyWithRole runs apply, which stores a NodeConfig and hands it to dns, inside the
// hold the new addresses call for. The hold is written and told to dns first, so by the
// time dns sees an address it may open, the hold is already in force; role.mu is kept
// through apply, so a RoleHold that is handled meanwhile (the roleQ worker runs beside
// the config worker) sees either the old config with the old record or the new config
// with the new one, never a mix that would lift the hold dns was just given
// (N-r1-1, N-r1-6). The hold is told to dns again after apply, from the config now
// applied, so what dns holds is always what the agent holds. It reports whether apply
// ran and succeeded.
func (a *Agent) applyWithRole(next *hubv1.NodeConfig, apply func() bool) bool {
	a.role.mu.Lock()
	defer a.role.mu.Unlock()
	rec, changed := rolehold.OnApply(a.role.rec, a.nodeCfg.Load(), next)
	if changed {
		a.saveRoleLocked(rec) // a hold that cannot be written is kept in memory
	}
	a.publishRoleFor(next)
	if !apply() {
		// The config was not taken: dns is told the hold for the config still applied.
		a.publishRoleLocked()
		return false
	}
	a.publishRoleLocked()
	return true
}

// dnsRestartOwed says whether dns still has to be restarted onto the applied config, or
// is being restarted now. Until it has been, dns listens on the old DNS_IP bind, which
// is what the hub probed, so a clear for the new bind describes nothing dns serves
// (N-r2-5).
func (a *Agent) dnsRestartOwed() bool { return a.dnsRestart.Load() || a.dnsRestarting.Load() }

// tryClearLocked applies a clear when its digest is the applied config's and dns runs
// on that config's binds. A clear that does not match is dropped, never kept for later:
// the hub says its verdict again on every stream and whenever it changes, and a clear
// replayed after a config or a restart would lift the hold for listeners nobody probed.
func (a *Agent) tryClearLocked(m *hubv1.RoleHold) {
	if a.dnsRestartOwed() {
		return
	}
	cfg := a.nodeCfg.Load()
	rec, ok := rolehold.Clear(m, cfg)
	if !ok {
		return
	}
	if a.role.rec != nil && !a.role.rec.Held && string(a.role.rec.Digest) == string(rec.Digest) {
		return // already clear for this config
	}
	if a.saveRoleLocked(rec) {
		a.publishRoleLocked()
	}
}

// onRoleHold takes the hub's RoleHold. A hold applies at once to the applied config. A
// clear applies only when its digest is that config's and dns runs on it; otherwise it
// is dropped (tryClearLocked).
func (a *Agent) onRoleHold(_ context.Context, m *hubv1.RoleHold) {
	a.role.mu.Lock()
	defer a.role.mu.Unlock()
	cfg := a.nodeCfg.Load()
	if m.GetHeld() {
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
