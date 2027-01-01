package hostcheck

import (
	"net/netip"
	"slices"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

// What the node is, as far as a rule of the host can be held against it. A destination proves
// that a rule cannot touch the node only when it names no address and no port that a packet of
// the node's traffic can carry, and the listeners are the smaller part of those: the replies to
// what the node sends, and at the output hook the answers to clients, go to ports that no
// process of the node listens on.

// Node is what the host and agent.conf give the judgement.
type Node struct {
	// Addrs are the destinations a packet to this node can carry: every address of the host
	// (recursion, the hub link and the exits come back to the default one, the free Unbound's
	// replies to its outgoing one), the loopback net, and the addresses the node serves on.
	// With none, no destination match proves anything.
	Addrs []netip.Prefix
	// Groups are the multicast groups the host listens on beside Addrs; empty for a host that
	// uses no IPv6. A drop of them alone is left out behind an accept of neighbour discovery
	// (nd.go). Without Addrs they are not read.
	Groups []netip.Prefix
	// Ephemeral is the ip_local_port_range the host runs with; zero when it was not read.
	// The range the install sets counts either way.
	Ephemeral PortRange
	// HubPort is the port of the hub link; 0 for none.
	HubPort uint32
	// Called are the ports the node dials on other hosts as its NodeConfig names them: those of
	// the upstreams and of the exits, hop ranges included. An admin may pick any port there.
	Called []PortRange
	// CalledUDP are those dialled over UDP alone (hop ranges, Hysteria and WireGuard
	// servers): a rule about TCP takes nothing from them, however wide their range is.
	CalledUDP []PortRange
	// Dialled are the addresses of other hosts the node calls, as far as they are known: the
	// panel, the upstreams and the exits. A rule of output about a cloud's own address is left
	// out only when none of them is inside it (scope.go).
	Dialled []netip.Addr
	// Resolvers are the servers of the host's own resolver, given when the node needs it, which
	// is when the hub is configured by name. UDP 53 to them is the node's traffic (dns.go).
	Resolvers []netip.Addr
}

const (
	// The ephemeral range the install sets (packaging/sysctl/60-ctrlz.conf); a test ties the two.
	ephemeralLo, ephemeralHi = 10240, 39999
	// The node's clock is set from the panel over NTP and NTS-KE (p4-nodes 7.10).
	ntpPort, ntsKEPort = 123, 4460
)

// inbound are the ports a packet to the node can be addressed to: the listeners, and the ports
// that replies come back to, those of the agent's and Xray's own connections and those the two
// Unbounds send from. A limit on the latter starves every lookup while each listener answers.
func (n Node) inbound() []PortRange {
	out := append(slices.Clone(ProductPorts),
		PortRange{ephemeralLo, ephemeralHi},
		PortRange{unbound.FreePortLo, unbound.FreePortHi},
		PortRange{unbound.IdentifiedPortLo, unbound.IdentifiedPortHi})
	if n.Ephemeral.Hi != 0 {
		out = append(out, n.Ephemeral)
	}
	return out
}

// outbound are the ports a packet from the node can be addressed to. An answer goes to whatever
// port the client, or the NAT before it, picked: everything from the node's own ephemeral floor
// up counts, since a rule over such a range meters answers. Below it a client port is possible
// and rare, and the rules that name ports there (mail, mDNS, SSH) are about something else.
// The rest is what the node itself calls: the product ports hold the sites and the servers it
// recurses to, the clock and the hub have their own, and Called has the configured ones.
func (n Node) outbound() []PortRange {
	return append(n.dials(), PortRange{ephemeralLo, 65535})
}

// dials are the ports the node itself opens a connection to, beside CalledUDP: outbound without
// the clients' ports, which only answers are sent to.
func (n Node) dials() []PortRange {
	out := append(slices.Clone(ProductPorts), PortRange{ntpPort, ntpPort}, PortRange{ntsKEPort, ntsKEPort})
	out = append(out, n.Called...)
	if n.HubPort != 0 {
		out = append(out, PortRange{n.HubPort, n.HubPort})
	}
	return out
}
