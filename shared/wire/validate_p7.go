package wire

import (
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// MaxUpgradeError bounds NodeUpgrade.error in bytes of printable ASCII (p7-admin-ops 10.3). The text goes to a page
// and into nodes.version_info, so it is short and carries nothing a reader must escape.
const MaxUpgradeError = 64

// KnownNodeUpgradeState says whether this shared defines s for a NodeUpgrade. A state above REFUSED passes
// ValidateHeartbeat, and the hub counts and skips that report, the way it skips a fault or bundle state it does not
// know (G-XG-32): a node on a later shared must not cost the hub its whole Heartbeat, with applied_seq and health.
func KnownNodeUpgradeState(s hubv1.NodeUpgradeState) bool {
	return s >= hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE && s <= hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REFUSED
}

// validateNodeConfigP7 bounds node_target_version. 0 is "no target". The bound is the one of every bundle version:
// the hub keeps the number in a bigint column and in JSON, both exact up to 2^53.
func validateNodeConfigP7(c *hubv1.NodeConfig) error {
	if c.NodeTargetVersion > MaxBundleVersion {
		return bad(reason.BadEnum, "node_config", "node_target_version %d out of range", c.NodeTargetVersion)
	}
	return nil
}

// validateHeartbeatP7 checks node_upgrade. Nil is what a node of an earlier build sends. A present report must name
// a state: UNSPECIFIED and the negative numbers are a broken node, while a positive number this shared does not
// define is a later shared's and passes (see KnownNodeUpgradeState).
func validateHeartbeatP7(h *hubv1.Heartbeat) error {
	const w = "heartbeat"
	u := h.NodeUpgrade
	if u == nil {
		return nil
	}
	if u.State < hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE {
		return bad(reason.BadEnum, w, "node_upgrade state %d", u.State)
	}
	if u.Target > MaxBundleVersion {
		return bad(reason.BadEnum, w, "node_upgrade target %d out of range", u.Target)
	}
	if !printableASCII(u.Error, MaxUpgradeError) {
		return bad(reason.BadSection, w, "node_upgrade error is not printable ASCII of at most %d bytes", MaxUpgradeError)
	}
	return nil
}
