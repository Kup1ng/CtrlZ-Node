package xray

import (
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hostcheck"
)

// Mutations caught: the port of a later outbound of a chain left out, a WireGuard peer or a hop
// range not read, and a running exit forgotten while no NodeConfig has come (the panel away).
func TestCalledPortsAreTheExitsServersAndHops(t *testing.T) {
	m := &Manager{wanted: map[string]*cfgRec{"a": {Fragment: []byte(`{"outbounds":[
		{"tag":"0","protocol":"hysteria","settings":{"version":2,"address":"h.example.test","port":8443},
		 "streamSettings":{"finalmask":{"udp":[{"type":"salamander","settings":{}},
		  {"type":"udphop","settings":{"remotePorts":"3000-3010"}}]}}},
		{"tag":"1","protocol":"wireguard","settings":{"address":["10.0.0.2/32"],"peers":[{"endpoint":"192.0.2.9:2408"}]}}]}`)}}}
	m.st.Running = []runRec{{Frag: []byte(`{"outbounds":[{"tag":"0","protocol":"vless",
		"settings":{"vnext":[{"address":"v.example.test","port":2053}]}}]}`)}}
	if m.CalledPorts() != nil {
		t.Fatal("ports before the loop read any config")
	}
	m.notePorts()
	want := []hostcheck.PortRange{{Lo: 8443, Hi: 8443}, {Lo: 3000, Hi: 3010}, {Lo: 2408, Hi: 2408}, {Lo: 2053, Hi: 2053}}
	if got := m.CalledPorts(); !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
