package xray

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hostcheck"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// Mutations caught: the port of a later outbound of a chain left out, a WireGuard peer or a hop
// range not read, one of them or Hysteria's server counted as more than UDP, and a running exit
// forgotten while no NodeConfig has come (the panel away).
func TestCalledPortsAreTheExitsServersAndHops(t *testing.T) {
	m := &Manager{wanted: map[string]*cfgRec{"a": {Fragment: []byte(`{"outbounds":[
		{"tag":"0","protocol":"hysteria","settings":{"version":2,"address":"h.example.test","port":8443},
		 "streamSettings":{"finalmask":{"udp":[{"type":"salamander","settings":{}},
		  {"type":"udphop","settings":{"remotePorts":"3000-3010"}}]}}},
		{"tag":"1","protocol":"wireguard","settings":{"address":["10.0.0.2/32"],"peers":[{"endpoint":"192.0.2.9:2408"}]}}]}`)}}}
	m.st.Running = []runRec{{Frag: []byte(`{"outbounds":[{"tag":"0","protocol":"vless",
		"settings":{"vnext":[{"address":"v.example.test","port":2053}]}}]}`)}}
	if both, udp := m.CalledPorts(); both != nil || udp != nil {
		t.Fatal("ports before the loop read any config")
	}
	m.notePorts()
	wantBoth := []hostcheck.PortRange{{Lo: 2053, Hi: 2053}}
	wantUDP := []hostcheck.PortRange{{Lo: 8443, Hi: 8443}, {Lo: 3000, Hi: 3010}, {Lo: 2408, Hi: 2408}}
	if both, udp := m.CalledPorts(); !slices.Equal(both, wantBoth) || !slices.Equal(udp, wantUDP) {
		t.Errorf("got %v and udp %v, want %v and %v", both, udp, wantBoth, wantUDP)
	}
}

// The ports are told at every tick. Mutations caught: a fragment parsed again each time; what an
// earlier fragment dialled kept after it is gone.
func TestCalledPortsParseAFragmentOnce(t *testing.T) {
	m := &Manager{wanted: map[string]*cfgRec{"a": {Fragment: []byte(vlessOn(2001))}}}
	m.notePorts()
	// The list and its slice; a parse of the fragment alone is many times that.
	if n := testing.AllocsPerRun(20, m.notePorts); n > 5 {
		t.Errorf("a pass over a fragment that was read allocates %v times", n)
	}
	m.wanted["a"] = &cfgRec{Fragment: []byte(vlessOn(2002))}
	m.notePorts()
	if len(m.dials) != 1 || calledOn(m, 2001) || !calledOn(m, 2002) {
		both, _ := m.CalledPorts()
		t.Errorf("after the fragment changed: %d kept, told %v", len(m.dials), both)
	}
}

// An outbound that dials through a proxy reaches its server inside that proxy's connection.
// Mutations caught: its port or its hop range counted; the port of the proxy it names lost with
// it; and freedom taken for a tunnel, which would lose a port that is on the wire.
func TestCalledPortsLeaveOutWhatTravelsInATunnel(t *testing.T) {
	d := dialsOf([]byte(`{"outbounds":[
		{"tag":"0","protocol":"hysteria","settings":{"address":"h.example.test","port":1000},
		 "streamSettings":{"sockopt":{"dialerProxy":"1"},"finalmask":{"udp":[{"type":"udphop","settings":{"remotePorts":"3000-3010"}}]}}},
		{"tag":"1","protocol":"vless","settings":{"address":"a.example.test","port":2000},"streamSettings":{"sockopt":{"dialerProxy":"2"}}},
		{"tag":"2","protocol":"socks","settings":{"servers":[{"address":"b.example.test","port":2001}]}}]}`))
	if !slices.Equal(d.both, []hostcheck.PortRange{{Lo: 2001, Hi: 2001}}) || d.udp != nil {
		t.Errorf("a chain of proxies: got %v and udp %v, want 2001 alone", d.both, d.udp)
	}
	d = dialsOf([]byte(`{"outbounds":[
		{"tag":"0","protocol":"vless","settings":{"address":"a.example.test","port":2000},"streamSettings":{"sockopt":{"dialerProxy":"1"}}},
		{"tag":"1","protocol":"freedom","settings":{"fragment":{"packets":"TLSHello"}}}]}`))
	if !slices.Equal(d.both, []hostcheck.PortRange{{Lo: 2000, Hi: 2000}}) || d.udp != nil {
		t.Errorf("through freedom: got %v and udp %v, want 2000", d.both, d.udp)
	}
}

// Mutations caught: an exit given as an address not told (the flat form, a WireGuard peer, an
// IPv6 one), a name told as one, or the address of an outbound behind a proxy told.
func TestCalledPortsTellTheExitsAddresses(t *testing.T) {
	m := &Manager{wanted: map[string]*cfgRec{"a": {Fragment: []byte(`{"outbounds":[
		{"tag":"0","protocol":"vless","settings":{"address":"192.0.2.7","port":2000},"streamSettings":{"sockopt":{"dialerProxy":"1"}}},
		{"tag":"1","protocol":"wireguard","settings":{"peers":[{"endpoint":"168.63.129.16:2408"}]}}]}`)},
		"b": {Fragment: []byte(vless("2001:db8::7"))}, "c": {Fragment: []byte(vless("e.example.test"))}}}
	m.notePorts()
	got := m.CalledAddrs()
	slices.SortFunc(got, netip.Addr.Compare)
	want := []netip.Addr{netip.MustParseAddr("168.63.129.16"), netip.MustParseAddr("2001:db8::7")}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// vlessOn is a fragment with its server on a port of its own.
func vlessOn(port int) string {
	return strings.Replace(vless("e.example.test"), `"port":443`, `"port":`+strconv.Itoa(port), 1)
}

func calledOn(m *Manager, port uint32) bool {
	both, _ := m.CalledPorts()
	return slices.Contains(both, hostcheck.PortRange{Lo: port, Hi: port})
}

// The ports follow the loop: a new exit is told before the pass that dials it, which can take
// minutes, and what a pass takes out is gone after it. Mutations caught: the call in step before
// the pass left out, or the deferred one.
func TestCalledPortsFollowThePassOfTheLoop(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.m, context.Background()
	m.loadState()
	m.guardOn = true
	m.guardNow.Store(true)
	m.checkSockets(ctx, m.opt.Now())
	var during []bool
	r.ctl.onCall = func(sock.CtlRun) error { during = append(during, calledOn(m, 2001)); return nil }

	r.config(xc(1, 1, 1, vlessOn(2001)))
	m.step(ctx)
	if len(during) == 0 || !during[0] {
		t.Fatalf("the port was not told before the first call to Xray: %v", during)
	}
	if !calledOn(m, 2001) || m.running(idHex(cid(1))) == nil {
		t.Fatal("the exit does not run with its port told")
	}
	r.config(xc(2, 1, 1, vlessOn(2002)))
	m.step(ctx)
	if calledOn(m, 2001) || !calledOn(m, 2002) {
		both, _ := m.CalledPorts()
		t.Fatalf("after the first exit was removed: %v", both)
	}
}

// An agent started while the panel is away. Mutations caught: the call in step left out for a
// loop that has no NodeConfig, or what runs not read.
func TestCalledPortsOfWhatRunsBeforeThePanelIsHeard(t *testing.T) {
	m := &Manager{}
	m.st.Running = []runRec{{Frag: []byte(vlessOn(2001))}}
	m.step(context.Background())
	if !calledOn(m, 2001) {
		t.Fatal("the port of a running exit was not told")
	}
}

// heldGuard is a guard that never settles, so Run stays before its first pass.
type heldGuard struct {
	*fakeGuard
	held chan struct{}
}

func (g heldGuard) Settled() <-chan struct{} { return g.held }

// The first host filter check comes right after the start. Mutation caught: the ports of the
// saved state told only after the wait for the guard and the first pass.
func TestCalledPortsAreToldAtTheStartOfRun(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.GuardSettle = time.Hour })
	r.opts.Guard = heldGuard{fakeGuard: r.guard, held: make(chan struct{})}
	r.m = r.newManager()
	r.m.st.Running = []runRec{{ID: "a", Frag: []byte(vlessOn(2001))}}
	if err := r.m.saveState(); err != nil {
		t.Fatal(err)
	}
	r.m = r.newManager()
	r.start()
	r.eventually("the port of the saved exit", func() bool { return calledOn(r.m, 2001) })
}

// An exit that was switched away from is dialled until its drain ends. Mutations caught: the
// draining slot or the retired generations left out, or their ports kept after they ended.
func TestCalledPortsKeepADrainUntilItEnds(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.m, context.Background()
	m.loadState()
	m.st.Drain = &drainRec{Slot: "b", Running: []runRec{{ID: "a", Frag: []byte(vlessOn(2001))}}}
	m.st.Retired = []retiredRec{{Rec: runRec{ID: "c", Frag: []byte(vlessOn(2002))}}}
	m.notePorts()
	if !calledOn(m, 2001) || !calledOn(m, 2002) {
		t.Fatal("a draining exit's port was not told")
	}
	m.endDrain(ctx, "the test")
	if calledOn(m, 2001) {
		t.Error("the port of an ended drain is still told")
	}
	m.expireRetired(ctx, m.opt.Now())
	if calledOn(m, 2002) {
		t.Error("the port of an expired generation is still told")
	}
}
