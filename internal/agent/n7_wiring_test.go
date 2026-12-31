package agent_test

import (
	"os"
	"path/filepath"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// The node upgrade part is a part of a real Agent (INTN7-r1-1): an applied NodeConfig that carries
// node_target_version reaches it, and the Heartbeat that survives validation holds its node_upgrade.
// The running version is put in the test's own versions directory, so the same test also shows that
// the part reads the agent's VersionsDir and not the host's /etc/ctrlz/versions (INTN7-r1-2): the
// target is the running version, which the part reports as OK, and a part that read the host's files
// would report idle.
func TestNodeUpgradePartIsWiredIntoTheAgent(t *testing.T) {
	l, _ := rcLab(t)
	if err := os.MkdirAll(l.cfg.VersionsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(l.cfg.VersionsDir, "node.running"), []byte("7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	nc := testNodeConfig(1)
	nc.NodeTargetVersion = 7
	_ = s.Send(configMsg(nc))
	eventually(t, "node_upgrade OK for the running target in the Heartbeat", func() bool {
		u := lastHB(s).GetNodeUpgrade()
		return u.GetTarget() == 7 && u.GetState() == hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_OK
	})
}
