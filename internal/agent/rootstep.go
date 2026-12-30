package agent

import (
	"path/filepath"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hubconn"
	"github.com/Kup1ng/CtrlZ-Node/internal/labroot"
	"github.com/Kup1ng/CtrlZ-Node/internal/rootchain"
	"github.com/Kup1ng/CtrlZ-Node/internal/verify"
)

// applyRootChain is the agent's side of a root rotation (p6-ops 4.2 step 3). NodeConfig.root_chain
// carries the newest 16 envelopes of the chain; the agent moves its own root, keys/root.json,
// forward through every one above the version it holds, each proven by manifest.VerifyRoot against
// the root held at that point and by the lab deny list, and keeps each as keys/roots/<n>.json. It
// is the one body that `ctrlz-verify root` runs on the root-owned file (package rootchain), so the
// agent and the upgrade cannot disagree on what a chain may do.
//
// A refused envelope changes nothing from there on (the steps before it stay, each is complete in
// itself) and raises the fault `root_refused`. The agent's own root decides what the agent accepts
// from the hub (heads, pushes, bundles); the root the upgrade trusts is the root-owned one, which
// `ctrlz-node upgrade` moves forward from the same files before it verifies a manifest, so a hub
// that serves a chain the agent accepted cannot make root install anything the root-owned root
// does not vouch for.
//
// It runs on every applied NodeConfig and on the resend of the stored one, because a node that was
// off while the chain grew sees it only then. An item at or below the held version costs nothing.
func (a *Agent) applyRootChain(c *hubv1.NodeConfig) {
	if len(c.GetRootChain()) == 0 {
		// Nothing is offered, so nothing is refused: a hub that stops sending the chain once every
		// envelope is at or below the held version must not leave an old refusal standing.
		a.clearRootRefused()
		return
	}
	items, err := rootchain.DecodeWire(c.RootChain)
	if err != nil {
		a.rootRefused("a root_chain did not decode")
		return
	}
	cur, err := a.cfg.TrustRoot()
	if err != nil {
		// No root to move forward from: the agent runs as it did before, refusing every head.
		a.rootRefused("no root to apply the chain to")
		return
	}
	next, steps, err := rootchain.Apply(cur, items, labroot.Check)
	if len(steps) > 0 {
		keys := filepath.Join(a.cfg.Root, "keys")
		if werr := verify.WriteRoot(filepath.Join(keys, hubconn.RootFile), next, steps); werr != nil {
			a.rootRefused("the new root could not be written")
			return
		}
		if a.cfg.RootChanged != nil {
			a.cfg.RootChanged()
		}
	}
	if err != nil {
		a.rootRefused("a root_chain envelope was refused; the root stays at the last good one")
		return
	}
	a.clearRootRefused()
}

func (a *Agent) clearRootRefused() {
	a.cfg.Faults.Set(hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED, false)
	alert.Clear(a.al, alert.RootRefused)
}

func (a *Agent) rootRefused(detail string) {
	a.cfg.Faults.Set(hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED, true)
	a.al.Alert(alert.Alert{Code: alert.RootRefused, Detail: detail})
}

// rootVersion is the version of the root the agent holds now, for the Heartbeat; 0 when it has none.
func (a *Agent) rootVersion() uint64 {
	r, err := a.cfg.TrustRoot()
	if err != nil || r == nil {
		return 0
	}
	return r.Version
}
