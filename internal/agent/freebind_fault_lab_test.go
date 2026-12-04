package agent_test

import (
	"net/netip"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

func hasFreeFault(hb *hubv1.Heartbeat) bool {
	for _, f := range hb.Faults {
		if f == hubv1.NodeFault_NODE_FAULT_FREE_BIND_FAILED {
			return true
		}
	}
	return false
}

// The path dns to agent.sock to the Heartbeat the hub reads (D83 choice 2).
func TestFreeBindFaultReachesTheHeartbeat(t *testing.T) {
	free := netip.MustParseAddr("10.0.0.6")
	l := newLab(t, func(l *lab) { l.cfg.Conf.FreeBindIP, l.cfg.Conf.FreeAdvertisedIP = free, free })
	l.start()
	l.attachDNS()
	s := l.session()
	l.dnsCl.Send(&sock.Msg{Type: sock.TypeStats, Stats: &sock.Stats{QPS: 1, FreeBindFailed: true}})
	eventually(t, "free_bind_failed in the Heartbeat", func() bool { return hasFreeFault(lastHB(s)) })
	l.dnsCl.Send(&sock.Msg{Type: sock.TypeStats, Stats: &sock.Stats{QPS: 2}})
	eventually(t, "free_bind_failed gone from the Heartbeat", func() bool { return !hasFreeFault(lastHB(s)) })
}

// The last "failed" must not outlive the dns process that said it (D3N-r1-1).
func TestFreeBindFaultEndsWhenDNSDisconnects(t *testing.T) {
	free := netip.MustParseAddr("10.0.0.6")
	l := newLab(t, func(l *lab) { l.cfg.Conf.FreeBindIP, l.cfg.Conf.FreeAdvertisedIP = free, free })
	l.start()
	l.attachDNS()
	s := l.session()
	l.dnsCl.Send(&sock.Msg{Type: sock.TypeStats, Stats: &sock.Stats{QPS: 1, FreeBindFailed: true}})
	eventually(t, "free_bind_failed in the Heartbeat", func() bool { return hasFreeFault(lastHB(s)) })
	l.dnsStop()
	eventually(t, "free_bind_failed gone after dns disconnected", func() bool { return !hasFreeFault(lastHB(s)) })
}
