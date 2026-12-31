package agent

import (
	"bytes"
	"context"
	"sync"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/control"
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
	// cfgSeq is the receive number (control.SeqOf) of the NodeConfig applied last, 0 when it
	// is not known (the stored one at start, a test). A clear numbered below it was received
	// before that config on the wire and was decided for older addresses (N4-r1-6).
	cfgSeq uint64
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

// dnsRestartOwed says whether dns still has to be restarted onto the applied config, is
// moving to a new bind address (9.1), or
// is being restarted now. Until it has been, dns listens on the old DNS_IP bind, which
// is what the hub probed, so a clear for the new bind describes nothing dns serves
// (N-r2-5).
func (a *Agent) dnsRestartOwed() bool {
	return a.dnsRestart.Load() || a.dnsRestarting.Load() || a.bindRun.dnsMoving.Load()
}

// tryClearLocked lifts the hold only when the clear's digest is the applied config's and
// dns runs on that config's binds. Any other clear is thrown away and never kept for a
// later replay: the probes the hub judged it on reached the listeners dns had then, and a
// probe cannot tell bind addresses apart (it sees the advertised ones). A clear that comes
// before its config, or while a dns restart is owed or under way, was decided on the old
// bind addresses. Replayed after the apply, it would lift the hold the node set on itself
// for the new bind with nobody having looked at that bind, and with the provider's mapping
// crossed tenant devices would get free answers or free users would be identified
// (N-r1-3). SC 5.2b counts a clear only when it is received on a stream after its config
// was applied, so the node stays held until the hub says a verdict again for that config
// (the Panel half is in the round's notes).
func (a *Agent) tryClearLocked(m *hubv1.RoleHold, seq uint64) {
	if a.dnsRestartOwed() {
		return
	}
	// The two workers run beside each other, so the clear can be handled after a config that
	// came after it on the wire. The receive numbers say which came first, however the
	// workers were scheduled (the bounded waits in the receive loop are only for promptness).
	if seq < a.role.cfgSeq {
		return
	}
	rec, ok := rolehold.Clear(m, a.nodeCfg.Load())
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

// onRoleHold takes the hub's RoleHold. A hold applies at once. A clear applies when its
// digest is the applied config's and dns runs on it, and is dropped otherwise
// (tryClearLocked).
func (a *Agent) onRoleHold(ctx context.Context, m *hubv1.RoleHold) {
	a.role.mu.Lock()
	defer a.role.mu.Unlock()
	if m.GetHeld() {
		// With no config dns serves the Plain-only fallback, but the crossing the hub found
		// is on the provider's side and the fallback runs the whole handler, so the hold is
		// stored with an all-zero digest: Held honours it with no config, the first config
		// keeps it (OnApply), and only a clear for that config lifts it (N-r3-3).
		rec := rolehold.Record{Held: true, Digest: make([]byte, 32)}
		if cfg := a.nodeCfg.Load(); cfg != nil {
			rec = rolehold.Hold(cfg)
		}
		if a.role.rec != nil && a.role.rec.Held && bytes.Equal(a.role.rec.Digest, rec.Digest) {
			return
		}
		if a.saveRoleLocked(rec) {
			a.publishRoleLocked()
		}
		return
	}
	a.tryClearLocked(m, control.SeqOf(ctx))
}
