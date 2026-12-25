package agent

import (
	"net/netip"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/conf"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/telem"
)

const freeFault = hubv1.NodeFault_NODE_FAULT_FREE_BIND_FAILED

// freeBindAgent is an Agent with the parts of Config that noteFreeBind and the
// Heartbeat read; free is the agent.conf FREE_IP, invalid for a node with none.
func freeBindAgent(free netip.Addr) (*Agent, *alert.Memory) {
	al := &alert.Memory{}
	ac := conf.Agent{DNSBindIP: netip.MustParseAddr("203.0.114.9")}
	if free.IsValid() {
		ac.FreeBindIP, ac.FreeAdvertisedIP = free, free
	}
	// act is set because the dns Stats handler (P5 B1) hands the agent's drop count to
	// it on every Stats message; New always builds it, so a bare Agent must too.
	return &Agent{cfg: Config{Conf: ac, Faults: NewFaults()}, al: al, act: telem.NewActivity(nil, time.Now, nil)}, al
}

func heartbeatHas(a *Agent) bool {
	for _, f := range a.partsHeartbeat(&hubv1.Heartbeat{NodeTime: 5, NodeVersion: "vtest", BlobMajorMax: 1}).Faults {
		if f == freeFault {
			return true
		}
	}
	return false
}

// D83 choice 2: the fault is set while dns says the FREE_IP bind fails, repeats on
// every message, and is gone with the first message that says the bind works.
func TestFreeBindFaultSetAndCleared(t *testing.T) {
	a, al := freeBindAgent(netip.MustParseAddr("203.0.116.4"))
	if heartbeatHas(a) {
		t.Fatal("the fault is set before dns said anything")
	}
	a.noteFreeBind(true)
	a.noteFreeBind(true) // dns repeats its state every 5 s
	if !heartbeatHas(a) {
		t.Fatal("the Heartbeat lacks the fault while the bind fails")
	}
	if n := al.Count(alert.FreeBindFailed); n != 1 {
		t.Errorf("the alert was raised %d times for one condition", n)
	}
	a.noteFreeBind(false)
	if heartbeatHas(a) {
		t.Fatal("the fault stays after the listeners opened")
	}
	if n := al.Cleared(alert.FreeBindFailed); n != 1 {
		t.Errorf("the alert was ended %d times", n)
	}
}

// A restarted agent starts with an empty fault set, so the fault survives a restart
// only because dns repeats "failed" while the condition holds; a node whose bind
// works after the restart never reports it.
func TestFreeBindFaultAfterAnAgentRestart(t *testing.T) {
	free := netip.MustParseAddr("203.0.116.4")
	before, _ := freeBindAgent(free)
	before.noteFreeBind(true)

	after, _ := freeBindAgent(free) // the new process
	if heartbeatHas(after) {
		t.Fatal("a new agent reports the fault before dns said anything")
	}
	after.noteFreeBind(true) // the bind still fails: the next stats message of dns
	if !heartbeatHas(after) {
		t.Fatal("the fault is missing after the restart while the bind still fails")
	}

	fixed, _ := freeBindAgent(free)
	fixed.noteFreeBind(false) // the address was bound meanwhile
	if heartbeatHas(fixed) {
		t.Fatal("the fault came back although the bind works")
	}
}

// A node with no FREE_IP has nothing to bind: even a "failed" from dns (a stale
// message while the address is removed) never reaches the Heartbeat.
func TestFreeBindFaultNeverOnANodeWithoutFreeIP(t *testing.T) {
	a, al := freeBindAgent(netip.Addr{})
	a.noteFreeBind(true)
	if heartbeatHas(a) || a.cfg.Faults.Has(freeFault) {
		t.Fatal("the fault is set on a node with no FREE_IP")
	}
	if n := al.Count(alert.FreeBindFailed); n != 0 {
		t.Errorf("an alert for a node with no FREE_IP: %d", n)
	}
}

// The NodeConfig wins over agent.conf: an admin who removes the free address ends the
// fault by the next message even when dns has not yet reconciled its listeners.
func TestFreeBindFaultEndsWhenTheConfigRemovesFreeIP(t *testing.T) {
	a, _ := freeBindAgent(netip.MustParseAddr("203.0.116.4"))
	a.noteFreeBind(true)
	if !heartbeatHas(a) {
		t.Fatal("the fault is not set")
	}
	a.nodeCfg.Store(&hubv1.NodeConfig{DnsBindIp: netip.MustParseAddr("203.0.114.9").AsSlice()})
	a.noteFreeBind(true) // dns still says failed, for one more round
	if heartbeatHas(a) {
		t.Fatal("the fault stays for an address the config no longer holds")
	}
}

// dns gone means nothing reports the bind any more: the last "failed" must not stay
// in the Heartbeat (D3N-r1-1). A reconnect that is not the last connection (dns
// replaced by a newer one) never calls Connected(false), so only the end is tested.
func TestFreeBindFaultEndsWhenDNSDisconnectsUnit(t *testing.T) {
	a, al := freeBindAgent(netip.MustParseAddr("203.0.116.4"))
	a.now = time.Now
	h := a.sockHandlers()
	h.Stats(sock.Stats{FreeBindFailed: true})
	if !heartbeatHas(a) {
		t.Fatal("the fault is not set")
	}
	h.Connected(true)
	if !heartbeatHas(a) {
		t.Fatal("a connection coming up cleared the fault")
	}
	h.Connected(false)
	if heartbeatHas(a) {
		t.Fatal("the fault stays after dns disconnected")
	}
	if n := al.Cleared(alert.FreeBindFailed); n != 1 {
		t.Errorf("the alert was ended %d times", n)
	}
}
