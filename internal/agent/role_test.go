package agent_test

// The role-check hold of SC 5.2b at the agent: it is tied to the four role addresses it
// was decided for, so a NodeConfig that changes one of them holds the node with the
// stream cut and the hub silent, and only a RoleHold{false} for the new addresses lifts it.

import (
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// freeNodeConfig is testNodeConfig with a third address: bind 10.0.0.<bind>, advertised 8.8.4.4.
func freeNodeConfig(version uint64, bind byte) *hubv1.NodeConfig {
	c := testNodeConfig(version)
	c.FreeBindIp, c.FreeAdvertisedIp = []byte{10, 0, 0, bind}, []byte{8, 8, 4, 4}
	return c
}

func configMsg(c *hubv1.NodeConfig) *hubv1.HubMessage {
	return &hubv1.HubMessage{Body: &hubv1.HubMessage_NodeConfig{NodeConfig: c}}
}

func roleMsg(held bool, c *hubv1.NodeConfig) *hubv1.HubMessage {
	m := &hubv1.RoleHold{Held: held}
	if !held {
		m.RoleAddrsSha256 = wire.RoleAddrsDigest(c)
	}
	return &hubv1.HubMessage{Body: &hubv1.HubMessage_RoleHold{RoleHold: m}}
}

func (l *lab) heldAtDNS() (held, ok bool) {
	m := l.lastDNS(sock.TypeRoleHold)
	if m == nil {
		return false, false
	}
	return m.RoleHold.Held, true
}

func (l *lab) waitHeld(what string, want bool) {
	l.t.Helper()
	l.waitDNS(what, func() bool { h, ok := l.heldAtDNS(); return ok && h == want })
}

func (l *lab) waitConfigVersion(v uint64) {
	l.t.Helper()
	l.waitDNS("the NodeConfig of version at dns", func() bool {
		m := l.lastDNS(sock.TypeConfig)
		var nc hubv1.NodeConfig
		return m != nil && proto.Unmarshal(m.Config.NodeConfig, &nc) == nil && nc.Version == v
	})
}

// indexOf is the position of the first message of dns's record that satisfies f.
func (l *lab) indexOf(f func(*sock.Msg) bool) int {
	l.dnsMu.Lock()
	defer l.dnsMu.Unlock()
	for i, m := range l.dnsMsgs {
		if f(m) {
			return i
		}
	}
	return -1
}

// S-r2-4: a stored "not held" belongs to the addresses it was decided for. The edit holds
// the node before dns hears of the new address, and the hold survives the stream being cut
// and the agent restarting while the hub says nothing; a clear for the old addresses lifts
// nothing, and only the clear for the new ones does.
func TestRoleHoldFollowsTheAddressesAndSurvivesASilentHub(t *testing.T) {
	l := newLab(t)
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())

	// The first config with a third address starts held (nothing is stored yet).
	c1 := freeNodeConfig(1, 7)
	_ = s.Send(configMsg(c1))
	l.waitConfigVersion(1)
	l.waitHeld("held with a third address and nothing stored", true)

	// A clear for its digest lifts the hold, once dns runs on the config's binds.
	l.sendClear(s, c1, "cleared by the matching digest")

	// A clear whose digest is another config's lifts nothing (and a held node stays held).
	other := freeNodeConfig(1, 9)
	c2 := freeNodeConfig(2, 8) // the address edit: another free bind
	_ = s.Send(configMsg(c2))
	l.waitConfigVersion(2)
	l.waitHeld("held again by the address edit", true)
	// The hold reached dns before the config that moves the address.
	cfg2 := l.indexOf(func(m *sock.Msg) bool {
		var nc hubv1.NodeConfig
		return m.Type == sock.TypeConfig && proto.Unmarshal(m.Config.NodeConfig, &nc) == nil && nc.Version == 2
	})
	if last := l.lastHoldBefore(cfg2); !last {
		t.Fatalf("dns was handed the config of the new address (index %d) before a hold", cfg2)
	}

	// The stream is cut and the hub is silent: the agent restarts and dns reconnects, and
	// nothing arrives. The node is still held.
	l.restart()
	l.attachDNS()
	s2 := l.session()
	l.waitHeld("held after a restart with a silent hub", true)

	// A stale clear, decided for the first addresses, lifts nothing.
	_ = s2.Send(roleMsg(false, c1))
	_ = s2.Send(roleMsg(false, other))
	_ = s2.Send(serverTime())
	time.Sleep(300 * time.Millisecond) // the agent has handled both clears by now
	if h, _ := l.heldAtDNS(); !h {
		t.Fatal("a clear for other addresses lifted the hold")
	}

	// The clear for the applied config does, on a stream after the config was applied.
	l.sendClear(s2, c2, "cleared by the digest of the applied config")

	// The clear is stored with its config: it survives another restart.
	l.restart()
	l.attachDNS()
	_ = l.session()
	l.waitHeld("still clear after a restart", false)
}

// lastHoldBefore says whether the newest RoleHold dns got before index i was a hold.
func (l *lab) lastHoldBefore(i int) bool {
	l.dnsMu.Lock()
	defer l.dnsMu.Unlock()
	for j := i - 1; j >= 0; j-- {
		if l.dnsMsgs[j].Type == sock.TypeRoleHold {
			return l.dnsMsgs[j].RoleHold.Held
		}
	}
	return false
}

// sendClear sends the clear for c once, the way the hub does (it says a verdict once per
// stream and on each change), and waits for dns to be told the node is not held.
func (l *lab) sendClear(s *fakehub.Session, c *hubv1.NodeConfig, what string) {
	l.t.Helper()
	_ = s.Send(roleMsg(false, c))
	l.waitHeld(what, false)
}

// A clear that wins the race against the NodeConfig it was decided for is dropped, and the
// node stays held for the new addresses (N-r1-3). The hub judged that clear on the listeners
// dns had before the config, and its probes cannot tell a changed bind address apart, so
// lifting the hold with the config would open a bind nobody looked at. Only a clear that is
// received after the config is applied lifts it, and the hold the new addresses call for
// reaches dns before the config does.
func TestAClearThatArrivesBeforeItsConfigIsDropped(t *testing.T) {
	l := newLab(t)
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	c1 := freeNodeConfig(1, 7)
	_ = s.Send(configMsg(c1))
	l.waitConfigVersion(1)
	l.waitHeld("held at the start", true)

	l.sendClear(s, c1, "the first clear")
	c2 := freeNodeConfig(2, 9)
	_ = s.Send(roleMsg(false, c2)) // before c2 reaches the agent
	_ = s.Send(configMsg(c2))
	l.waitConfigVersion(2)
	time.Sleep(300 * time.Millisecond)
	if h, _ := l.heldAtDNS(); !h {
		t.Fatal("a clear received before its config lifted the hold of the new addresses")
	}
	cfg2 := l.indexOf(func(m *sock.Msg) bool {
		var nc hubv1.NodeConfig
		return m.Type == sock.TypeConfig && proto.Unmarshal(m.Config.NodeConfig, &nc) == nil && nc.Version == 2
	})
	if !l.lastHoldBefore(cfg2) {
		t.Fatalf("dns was handed the config of the new address (index %d) before a hold", cfg2)
	}

	// The hub says the verdict again once c2 is applied: that clear lifts the hold.
	l.sendClear(s, c2, "the clear received after the config")

	// A hub hold ends it again, and a clear for the old addresses is refused.
	_ = s.Send(roleMsg(true, nil))
	l.waitHeld("held by the hub", true)
	_ = s.Send(roleMsg(false, c1))
	_ = s.Send(serverTime())
	time.Sleep(300 * time.Millisecond)
	if h, _ := l.heldAtDNS(); !h {
		t.Fatal("a stale clear lifted a hub hold")
	}
}
