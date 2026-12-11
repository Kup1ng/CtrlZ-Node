package agent_test

// P4b B10, 9.1: the bind change. A new address that is on this host moves dns without a
// restart; one that is not is left out, with bind_error, until it is.

import (
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

func lastNftScript(l *lab) string {
	var script string
	for _, c := range l.runner.Calls() {
		if c.Name == "nft" && len(c.Args) == 2 && c.Args[0] == "-f" {
			script = string(c.Stdin)
		}
	}
	return script
}

func (l *lab) proxyState(bind string, listening bool) {
	l.t.Helper()
	if !l.dnsCl.Send(&sock.Msg{Type: sock.TypeProxyState, ProxyState: &sock.ProxyState{DNSBind: bind, Listening: listening}}) {
		l.t.Fatal("proxy_state not sent")
	}
}

// dns is not restarted for a moved bind address. The table holds both addresses meanwhile,
// the Heartbeat keeps saying the version dns runs on until dns reports the new address,
// and the old address leaves the table after the grace.
func TestABindMoveRestartsNothingAndWaitsForDNS(t *testing.T) {
	l := systemLab(t)
	l.cfg.BindEvery = 20 * time.Millisecond
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	restarts := func() int { return strings.Count(lines(l), "systemctl restart ctrlz-dns.service") }
	_ = s.Send(nodeConfigMsg(1))
	eventually(t, "dns restarted onto the first NodeConfig", func() bool { return restarts() == 1 })
	eventually(t, "config 1 served", func() bool { return lastHB(s).NodeConfigVersion == 1 })

	c := testNodeConfig(2)
	c.DnsBindIp = []byte{10, 0, 0, 6}
	_ = s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_NodeConfig{NodeConfig: c}})
	eventually(t, "the table holds both addresses", func() bool {
		sc := lastNftScript(l)
		return strings.Contains(sc, "ip daddr 10.0.0.6 udp dport 53 notrack") && strings.Contains(sc, "ip daddr 10.0.0.5 udp dport 53 notrack")
	})
	time.Sleep(300 * time.Millisecond)
	if restarts() != 1 {
		t.Fatalf("dns was restarted for a moved bind address: %d restarts", restarts())
	}
	if v := lastHB(s).NodeConfigVersion; v != 1 {
		t.Fatalf("the Heartbeat reported version %d before dns served the new address", v)
	}
	// dns still serves the old address: the move is not done.
	l.proxyState("10.0.0.5", true)
	time.Sleep(200 * time.Millisecond)
	if v := lastHB(s).NodeConfigVersion; v != 1 {
		t.Fatalf("the Heartbeat reported version %d while dns served the old address", v)
	}
	// dns reports the new address: the version moves up.
	l.proxyState("10.0.0.6", true)
	eventually(t, "the version dns runs on", func() bool { return lastHB(s).NodeConfigVersion == 2 })
	if hb := lastHB(s); hb.BindError != hubv1.BindError_BIND_ERROR_UNSPECIFIED {
		t.Fatalf("bind_error %v after a move that is done", hb.BindError)
	}
}

// 9.1: dns that does not serve the new address after the judge time is dns_failed; the
// old address is still the one in use.
func TestABindMoveThatDNSDoesNotMakeIsDNSFailed(t *testing.T) {
	l := systemLab(t)
	l.cfg.BindEvery, l.cfg.BindJudge = 20*time.Millisecond, 200*time.Millisecond
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(nodeConfigMsg(1))
	eventually(t, "config 1 served", func() bool { return lastHB(s).NodeConfigVersion == 1 })
	c := testNodeConfig(2)
	c.DnsBindIp = []byte{10, 0, 0, 6}
	_ = s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_NodeConfig{NodeConfig: c}})
	l.waitConfigVersion(2)
	l.proxyState("10.0.0.5", true) // dns keeps the old one: its new bind fails
	eventually(t, "dns_failed", func() bool { return lastHB(s).BindError == hubv1.BindError_BIND_ERROR_DNS_FAILED })
	l.proxyState("10.0.0.6", true) // a later try works
	eventually(t, "the error ends", func() bool {
		return lastHB(s).BindError == hubv1.BindError_BIND_ERROR_UNSPECIFIED && lastHB(s).NodeConfigVersion == 2
	})
}

// 9.1: an address that is not on a local interface is applied as the old one, in use and
// on disk; bind_error says which; the retry applies it once the address is there.
func TestAnAddressThatIsNotLocalIsLeftOutAndRetried(t *testing.T) {
	var present atomic.Bool
	l := systemLab(t)
	l.cfg.BindEvery, l.cfg.BindRetry = 20*time.Millisecond, 60*time.Millisecond
	l.cfg.LocalAddrs = func() ([]netip.Addr, error) {
		out := []netip.Addr{netip.MustParseAddr("10.0.0.5")}
		if present.Load() {
			out = append(out, netip.MustParseAddr("10.0.0.6"))
		}
		return out, nil
	}
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(nodeConfigMsg(1))
	eventually(t, "config 1 served", func() bool { return lastHB(s).NodeConfigVersion == 1 })

	c := testNodeConfig(2)
	c.DnsBindIp = []byte{10, 0, 0, 6}
	c.Zones = []string{"dns.example.net", "second.example.net"} // the rest of the config goes in
	_ = s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_NodeConfig{NodeConfig: c}})
	l.waitConfigVersion(2)
	eventually(t, "dns_not_local", func() bool { return lastHB(s).BindError == hubv1.BindError_BIND_ERROR_DNS_NOT_LOCAL })
	// B10N-r1-5: the Heartbeat keeps the version served before the stand-in. When the address
	// is applied under the same version, the version then moves up, and the hub, which says
	// its role verdict again only when that version changes, judges the new address.
	if v := lastHB(s).NodeConfigVersion; v != 1 {
		t.Fatalf("the Heartbeat reports version %d while the hub's address is held back", v)
	}
	// In use and on disk: dns is handed the old address, with the rest of the config.
	m := l.lastDNS(sock.TypeConfig)
	var nc hubv1.NodeConfig
	if err := proto.Unmarshal(m.Config.NodeConfig, &nc); err != nil {
		t.Fatal(err)
	}
	if nc.Version != 2 || len(nc.Zones) != 2 || string(nc.DnsBindIp) != string([]byte{10, 0, 0, 5}) {
		t.Fatalf("dns got version %d, %d zones, bind %v", nc.Version, len(nc.Zones), nc.DnsBindIp)
	}
	if strings.Contains(lastNftScript(l), "10.0.0.6") {
		t.Fatal("the table names an address that is not on the host")
	}

	present.Store(true) // the provider's address appears
	eventually(t, "the address is applied", func() bool {
		m := l.lastDNS(sock.TypeConfig)
		var nc hubv1.NodeConfig
		return proto.Unmarshal(m.Config.NodeConfig, &nc) == nil && string(nc.DnsBindIp) == string([]byte{10, 0, 0, 6})
	})
	l.proxyState("10.0.0.6", true)
	eventually(t, "the error ends", func() bool {
		return lastHB(s).BindError == hubv1.BindError_BIND_ERROR_UNSPECIFIED && lastHB(s).NodeConfigVersion == 2
	})
}
