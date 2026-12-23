package wire

import (
	"strings"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// The field numbers are the contract: a node and a hub on different shared releases meet only through them
// (p7-admin-ops 10.3), so a renumbering must fail here and not in the field.
func TestNodeUpgradeFieldNumbers(t *testing.T) {
	cfg := (&hubv1.NodeConfig{}).ProtoReflect().Descriptor().Fields().ByName("node_target_version")
	if cfg == nil || cfg.Number() != 22 {
		t.Errorf("NodeConfig.node_target_version = %v, want number 22", cfg)
	}
	hb := (&hubv1.Heartbeat{}).ProtoReflect().Descriptor().Fields().ByName("node_upgrade")
	if hb == nil || hb.Number() != 28 {
		t.Errorf("Heartbeat.node_upgrade = %v, want number 28", hb)
	}
	nu := (&hubv1.NodeUpgrade{}).ProtoReflect().Descriptor().Fields()
	for name, n := range map[string]int32{"target": 1, "state": 2, "error": 3} {
		if f := nu.ByName(protoreflect.Name(name)); f == nil || int32(f.Number()) != n {
			t.Errorf("NodeUpgrade.%s = %v, want number %d", name, f, n)
		}
	}
}

// A report survives the wire: the bytes of field 28 decode to the same state and target. (That an older hub keeps
// such a Heartbeat as one with an unknown field is protobuf behaviour, which the contract record of 1.15.0 states.)
func TestNodeUpgradeSurvivesTheWire(t *testing.T) {
	h := goodHeartbeat()
	h.NodeUpgrade = &hubv1.NodeUpgrade{Target: 5, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_OK}
	raw, err := proto.Marshal(h)
	if err != nil {
		t.Fatal(err)
	}
	var back hubv1.Heartbeat
	if err := proto.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.NodeUpgrade.GetTarget() != 5 || back.NodeUpgrade.GetState() != hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_OK {
		t.Errorf("round trip lost the report: %v", back.NodeUpgrade)
	}
}

func TestHeartbeatNodeUpgrade(t *testing.T) {
	with := func(u *hubv1.NodeUpgrade) *hubv1.Heartbeat {
		h := goodHeartbeat()
		h.NodeUpgrade = u
		return h
	}
	for name, u := range map[string]*hubv1.NodeUpgrade{
		"idle":             {State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE},
		"requested":        {Target: 7, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED},
		"ok":               {Target: 7, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_OK},
		"rolled back":      {Target: 7, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_ROLLED_BACK, Error: "dns_failed"},
		"failed":           {Target: 7, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, Error: "soa"},
		"refused":          {Target: 7, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REFUSED, Error: "below_floor"},
		"error at the cap": {State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, Error: strings.Repeat("a", MaxUpgradeError)},
		"target at 2^53":   {Target: MaxBundleVersion, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED},
		// G-XG-32: a state a later shared adds reaches the hub's validator before any node sends it.
		"a later state": {Target: 1, State: 99},
	} {
		if err := ValidateHeartbeat(with(u)); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := ValidateHeartbeat(with(nil)); err != nil {
		t.Errorf("a node with no report: %v", err)
	}
	for name, u := range map[string]*hubv1.NodeUpgrade{
		"unspecified state": {Target: 1},
		"negative state":    {State: -1},
		"target past 2^53":  {Target: MaxBundleVersion + 1, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED},
		"error too long":    {State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, Error: strings.Repeat("a", MaxUpgradeError+1)},
		"error with a tab":  {State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, Error: "a\tb"},
		"error with a byte": {State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, Error: "caf\xc3\xa9"},
		"error with a NUL":  {State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, Error: "a\x00"},
	} {
		if ValidateHeartbeat(with(u)) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestKnownNodeUpgradeState(t *testing.T) {
	for s := hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE; s <= hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REFUSED; s++ {
		if !KnownNodeUpgradeState(s) {
			t.Errorf("state %d is defined and reads as unknown", s)
		}
	}
	for _, s := range []hubv1.NodeUpgradeState{hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_UNSPECIFIED, -1, 7, 99} {
		if KnownNodeUpgradeState(s) {
			t.Errorf("state %d reads as known", s)
		}
	}
}

func TestNodeConfigTargetVersion(t *testing.T) {
	for _, v := range []uint64{0, 1, 202612160100, MaxBundleVersion} {
		c := goodNodeConfig()
		c.NodeTargetVersion = v
		if err := ValidateNodeConfig(c); err != nil {
			t.Errorf("target %d: %v", v, err)
		}
	}
	c := goodNodeConfig()
	c.NodeTargetVersion = MaxBundleVersion + 1
	if ValidateNodeConfig(c) == nil {
		t.Error("a target past 2^53 accepted")
	}
}
