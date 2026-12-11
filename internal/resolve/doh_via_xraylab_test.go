//go:build ctrlz_xraylab

package resolve

// T-030 (p4b-proxy 8.3 and 15.6): a DoH upstream reached through a location, over the real path. The
// manager of internal/xray runs a real Xray, the location's config is a real `socks` outbound to a lab exit,
// dns.Via dials the config's SOCKS inbound of that Xray, and the upstream is the real DoH client of this
// package. The target the exit is asked for must be bootstrap_ip and the upstream's port, never the name; the
// TLS name is still checked; a replaced config moves the traffic to the new exit once its old address leaves
// the list; a removed config makes the location unavailable; and every other kind stays refused.
// Without CTRLZ_XRAY_BIN it skips, and the xray-lab job fails on a skip.

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	nodedns "github.com/Kup1ng/CtrlZ-Node/internal/dns"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

func TestXrayLabDoHThroughALocation(t *testing.T) {
	lab := xraylab.New(t, nil)
	cert, pool := testCert(t)
	cs := startConnServer(t, cert, 0)

	// What the exit is asked for: the bootstrap address and the upstream's port, which the exit
	// connects to the real DoH server in place of the (documentation) address.
	const target = "192.0.2.9:8443"
	e1, e2 := xraylab.NewExit(t, "exit1"), xraylab.NewExit(t, "exit2")
	e1.Route(target, cs.addr.String())
	e2.Route(target, cs.addr.String())

	via := nodedns.NewVia()
	lab.Pub.OnPublish(func(m *sock.Msg) { via.OnAgent(m) })
	lab.Start()
	const loc = 7
	f1, f2 := e1.Fragment(), e2.Fragment()
	lab.Config(xraylab.XC(1, loc, 1, f1))
	lab.WaitApplied(1, f1)
	lab.WaitHealthy(1)

	cfg := Config{Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOH, Address: "named.invalid:8443",
		BootstrapIP: netip.MustParseAddr("192.0.2.9"), TLSName: testHost, RootCAs: pool,
		Timeout: 5 * time.Second, ViaLocation: loc, Via: via.Dial}
	u, err := NewUpstream(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	exchanges := func(u *Upstream) bool {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		resp, err := u.Exchange(ctx, query("example.com"))
		return err == nil && len(resp.Answer) == 1
	}

	// The path works, and the exit saw the address, not the name.
	lab.Eventually("an exchange through exit 1", func() bool { return exchanges(u) && e1.Saw(target) })
	if e1.SawContaining("named.invalid") || e1.SawContaining("example.com") {
		t.Fatalf("a name reached the exit: %v", e1.Seen())
	}

	// The certificate name is still the client's: a wrong name fails through a location that works.
	bad := cfg
	bad.TLSName = "wrong.resolve.test"
	ub, err := NewUpstream(bad)
	if err != nil {
		t.Fatal(err)
	}
	defer ub.Close()
	before := len(e1.Seen())
	if exchanges(ub) {
		t.Fatal("a certificate for another name was accepted through a location")
	}
	if len(e1.Seen()) == before {
		t.Fatal("the wrong-name upstream never reached the exit, so the refusal proves nothing about TLS")
	}

	// Replaced: the config's fragment now names exit 2. Its new generation has a new port; the old
	// address is draining until the drain ends, and the DoH connection on it ends with it, so the
	// next exchange dials the new generation, which goes to exit 2.
	lab.Config(xraylab.XC(1, loc, 1, f2))
	lab.WaitApplied(1, f2)
	lab.Eventually("an exchange through exit 2 after the replacement", func() bool { return exchanges(u) && e2.Saw(target) })
	if e2.SawContaining("named.invalid") {
		t.Fatalf("a name reached exit 2: %v", e2.Seen())
	}
	n1 := len(e1.Seen())
	for range 3 {
		if !exchanges(u) {
			t.Fatal("an exchange failed on the replaced config")
		}
	}
	if len(e1.Seen()) != n1 {
		t.Fatal("exit 1 was asked for another target after its config was replaced and drained")
	}

	// Removed: no config of the location is left, so dns.Via refuses with the removed error, the connection
	// is ended, and the exchange fails (the Router fails over to the next member).
	lab.Config()
	lab.Eventually("the location is gone for dns.Via", func() bool {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, err := via.Dial(ctx, loc, netip.MustParseAddrPort(target))
		return errors.Is(err, nodedns.ErrViaRemoved) && via.Open() == 0
	})
	if exchanges(u) {
		t.Fatal("an exchange answered with the location removed")
	}
}

// Every other kind stays refused over the same dialer, with or without a location.
func TestXrayLabOtherKindsStayRefused(t *testing.T) {
	lab := xraylab.New(t, nil)
	via := nodedns.NewVia()
	lab.Pub.OnPublish(func(m *sock.Msg) { via.OnAgent(m) })
	lab.Start()
	e1 := xraylab.NewExit(t, "exit1")
	lab.Config(xraylab.XC(1, 3, 1, e1.Fragment()))
	lab.WaitHealthy(1)
	for _, k := range []commonv1.UpstreamKind{commonv1.UpstreamKind_UPSTREAM_KIND_UDP, commonv1.UpstreamKind_UPSTREAM_KIND_DOT, commonv1.UpstreamKind_UPSTREAM_KIND_DOQ} {
		_, err := ConfigFromWire(&hubv1.Upstream{Kind: k, Address: "192.0.2.9:853", BootstrapIp: []byte{192, 0, 2, 9}, TimeoutMs: 1500, ViaLocation: 3}, via.Dial)
		if !errors.Is(err, ErrViaLocation) {
			t.Fatalf("kind %v: %v", k, err)
		}
		_, err = NewUpstream(Config{Kind: k, Address: "192.0.2.9:853", BootstrapIP: netip.MustParseAddr("192.0.2.9"),
			Timeout: time.Second, ViaLocation: 3, Via: via.Dial})
		if !errors.Is(err, ErrViaLocation) {
			t.Fatalf("NewUpstream kind %v: %v", k, err)
		}
	}
	// And nothing was dialled through the location by those refusals.
	if via.Open() != 0 || len(e1.Seen()) > 0 && !onlyProbes(e1.Seen()) {
		t.Fatalf("a refused kind opened a connection: open %d, exit saw %v", via.Open(), e1.Seen())
	}
}

// onlyProbes is true when every target is a probe name of the manager.
func onlyProbes(seen []string) bool {
	for _, s := range seen {
		h, _, err := net.SplitHostPort(s)
		if err != nil || h != "probe.lab" {
			return false
		}
	}
	return true
}
