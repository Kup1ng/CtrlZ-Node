//go:build linux && ctrlz_xraylab

package proxylab

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/rules"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// The Endpoints of the lab. An Endpoint's account is its own unless the table says otherwise,
// because the share rule of 5.4 is per account and the cases count on it.
const (
	nAccounts  = 800  // 0 to 799: one account each
	tenantEP   = 900  // the normal tenant
	oneFirst   = 1000 // the oneCount Endpoints of one account, for onetenant
	oneAccount = 1000
	sharedA    = 1100 // two accounts that hold every entry together
	sharedB    = 1101
	sharedC    = 1102 // a third account that must not notice them
	nLocations = 4
	panelHost  = "panel.example.net"
	blockEpoch = "LABEPOCH"
	// blockAccounts are the accounts 0 to 63, which have a block page intermediate.
	blockAccounts = 64
	pageLogoSize  = 256 << 10 // the largest logo wire takes (MaxBlockLogo)
)

// endpointIDs are every Endpoint of the lab's policy.
func endpointIDs() []int {
	var out []int
	for i := range nAccounts {
		out = append(out, i)
	}
	out = append(out, tenantEP)
	for i := range oneCount {
		out = append(out, oneFirst+i)
	}
	return append(out, sharedA, sharedB, sharedC)
}

func accountOf(ep int) int {
	if ep >= oneFirst && ep < oneFirst+oneCount {
		return oneAccount
	}
	return ep
}

// rid is the resolver id of Endpoint i: 26 characters of the alphabet of identity, the DNS label a
// client proves its Endpoint with.
func rid(i int) string {
	b := []byte("labaaaaaaaaaaaaaaaaaaaaaaa")
	for p := len(b) - 1; i > 0; p-- {
		b[p] = byte('a' + i%26)
		i /= 26
	}
	return string(b)
}

func id16(kind byte, i int) []byte {
	b := make([]byte, 16)
	b[0] = kind
	binary.BigEndian.PutUint32(b[12:], uint32(i))
	return b
}

// logoPNG is a logo of the largest size: the header wire checks (a PNG of 1024 by 1024) and zeros.
func logoPNG() []byte {
	b := make([]byte, pageLogoSize)
	copy(b, "\x89PNG\r\n\x1a\n")
	binary.BigEndian.PutUint32(b[8:], 13)
	copy(b[12:], "IHDR")
	binary.BigEndian.PutUint32(b[16:], 1024)
	binary.BigEndian.PutUint32(b[20:], 1024)
	b[24], b[25] = 8, 6
	return b
}

// blockPageBlob is the stored block page every profile of the lab names.
func blockPageBlob(t testing.TB) []byte {
	t.Helper()
	logo := logoPNG()
	sum := sha256.Sum256(logo)
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(&policyv1.BlockPage{Title: "Lab block", Message: "blocked in the lab",
		Logo: logo, LogoHash: sum[:], UnblockMode: policyv1.UnblockMode_UNBLOCK_MODE_NONE, ProfileId: id16(0x9a, 1)})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// profileBlob redirects *.l<n>.site.lab to location n and blocks *.blocked.lab with the branded
// page. Every Endpoint of the lab uses it: what differs between tenants here is who they are, never
// what they set.
func profileBlob(t testing.TB, page []byte) []byte {
	t.Helper()
	spec := &blob.Spec{Default: blob.ActBypass, Options: blob.Options{Present: blob.OptBlockResponse,
		BlockResponse: blob.BlockBranded, BlockPageHash: storetest.Hash(page)}}
	add := func(pattern string, act blob.Action, target *blob.TargetSpec) {
		p, err := rules.Parse(pattern)
		if err != nil {
			t.Fatal(err)
		}
		spec.Rules = append(spec.Rules, blob.RuleSpec{ID: [16]byte{byte(len(spec.Rules) + 1)}, Pattern: p, Action: act, Target: target})
	}
	for l := 1; l <= nLocations; l++ {
		add(fmt.Sprintf("*.l%d.site.lab", l), blob.ActRedirect, &blob.TargetSpec{Kind: blob.TargetLocation, Location: uint16(l)})
	}
	add("*.blocked.lab", blob.ActBlock, nil)
	d, err := blob.Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func endpointRecord(ep int, profile []byte) *policyv1.EndpointRecord {
	rh := identity.RIDHash(rid(ep))
	th := identity.TokenHash(rid(ep) + "tokenx")
	ph := storetest.Hash(profile)
	return &policyv1.EndpointRecord{
		EndpointId: id16(0xe0, ep), RidHash: rh[:], DohTokenHash: th[:], AccountHash: id16(0xac, accountOf(ep)),
		PairId: make([]byte, 16), AdminState: commonv1.AdminState_ADMIN_STATE_ENABLED,
		AnalyticsLevel: commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME, ClientCap: 4,
		Base: &policyv1.StackRecord{Profile1Hash: ph[:]},
	}
}

// labPeer is the other entry of the pair table. No case but those of the part uids dials it, so for
// the others it only fills the table.
var labPeer = struct{ dns, proxy, free string }{dns: "11.95.0.1", proxy: "11.95.0.2"}

// labSelf are the addresses agent.conf and the Endpoint Table give the node itself: DNS_IP and
// PROXY_IP, as an install writes them. The case bind sets spares here before the lab is made, so
// that a NodeConfig is the only thing that names the addresses it serves on; an empty confProxy
// leaves agent.conf without its proxy lines.
var labSelf = struct{ confDNS, confProxy, tableDNS, tableProxy string }{dnsIP, proxyIP, dnsIP, proxyIP}

// pairTable is the node alone in its pair: with no fallback there is no peer, so nothing is
// forwarded and no answer waits for another node. The second entry only fills the table.
func pairTable(version uint64) *policyv1.PairTable {
	pt := storetest.Table(2, version)
	pt.Nodes[0].DnsIp, pt.Nodes[0].ProxyIp = ip4(labSelf.tableDNS), ip4(labSelf.tableProxy)
	pt.Nodes[1].DnsIp, pt.Nodes[1].ProxyIp = ip4(labPeer.dns), ip4(labPeer.proxy)
	if labPeer.free != "" {
		pt.Nodes[1].FreeIp = ip4(labPeer.free)
	}
	pt.Pairs[0].Fallback = nil
	var bits byte
	for l := 1; l <= nLocations; l++ {
		bits |= 1 << l
	}
	pt.Pairs[0].LocationBitmap = []byte{bits}
	return pt
}

// ---- the NodeConfig

const probeURL = "http://probe.lab/generate_204"

// socksFragment is an outbound to the lab's SOCKS exit on this port; each port is one config.
func socksFragment(port int) string {
	return fmt.Sprintf(`{"outbounds":[{"protocol":"socks","settings":{"address":"%s","port":%d}}]}`, exitIP, port)
}

func xrayConfig(n int, location, priority uint32, fragment string) *hubv1.XrayConfig {
	return &hubv1.XrayConfig{Id: id16(0x7c, n), Location: location, Tag: fmt.Sprintf("c%d", n), Priority: priority, Enabled: true,
		FragmentJson: []byte(fragment)}
}

// configSet gives n SOCKS configs spread over the four locations, the first of each location the
// preferred one. n is 4 for every case but configs.
func configSet(n int) []*hubv1.XrayConfig {
	var out []*hubv1.XrayConfig
	for k := range n {
		out = append(out, xrayConfig(k+1, uint32(1+k%nLocations), uint32(1+k/nLocations), socksFragment(exitFirstPort+k)))
	}
	return out
}

// withExits is configSet(4) with the config of each location in over replaced by its fragment: the
// cases that need another kind of exit redirect that location's names to it and leave the rest,
// location 1 and so the normal tenant among them, as they are.
func withExits(over map[int]string) []*hubv1.XrayConfig {
	out := configSet(nLocations)
	for l, fragment := range over {
		out[l-1] = xrayConfig(90+l, uint32(l), 1, fragment)
	}
	return out
}

// socksAt is an outbound to a SOCKS exit of the lab at ip.
func socksAt(ip string) string {
	return fmt.Sprintf(`{"outbounds":[{"protocol":"socks","settings":{"address":"%s","port":%d}}]}`, ip, exitFirstPort)
}

func nodeConfig(cfgs []*hubv1.XrayConfig) *hubv1.NodeConfig {
	return &hubv1.NodeConfig{
		DnsBindIp: ip4(dnsIP), DnsAdvertisedIp: ip4(dnsIP), ProxyBindIp: ip4(proxyIP), ProxyAdvertisedIp: ip4(proxyIP),
		Zones: []string{zoneName}, PanelHostnames: []string{panelHost}, BlockRootEpoch: []byte(blockEpoch),
		Mode: commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM,
		Upstreams: []*hubv1.Upstream{{Id: id16(0x0a, 1), Kind: commonv1.UpstreamKind_UPSTREAM_KIND_UDP,
			Address: resolverIP + ":53", TimeoutMs: 2000}},
		XrayConfigs: cfgs, ProbeUrls: []string{probeURL},
	}
}

// slowConfig adds a DoH upstream that is reached through location 1 and takes every name under
// slow.lab; all other names stay on the plain upstream. Rules apply in hybrid mode only, and the
// plain upstream of the final rule is preferred over the local Unbound while it is healthy.
func slowConfig() *hubv1.NodeConfig {
	c := nodeConfig(configSet(nLocations))
	c.Mode = commonv1.ResolveMode_RESOLVE_MODE_HYBRID
	c.Upstreams = append(c.Upstreams, &hubv1.Upstream{Id: id16(0x0a, 2), Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOH,
		Address: dohName + "/dns-query", BootstrapIp: ip4(dohIP), TlsName: dohName, TimeoutMs: 10_000, ViaLocation: 1})
	c.Groups = []*hubv1.UpstreamGroup{{Name: "main", UpstreamIds: [][]byte{id16(0x0a, 1)}}, {Name: "slow", UpstreamIds: [][]byte{id16(0x0a, 2)}}}
	c.Rules = []*hubv1.ResolverRule{{Order: 1, MatchType: "suffix", MatchValue: "slow.lab", Group: "slow"},
		{Order: 2, FinalDefault: true, Group: "main"}}
	return c
}

// healthyWanted is each config of c by its id, with the hash of the fragment it is wanted with.
func healthyWanted(c *hubv1.NodeConfig) map[string][sha256.Size]byte {
	m := map[string][sha256.Size]byte{}
	for _, x := range c.XrayConfigs {
		m[string(x.Id)] = sha256.Sum256(x.FragmentJson)
	}
	return m
}

// ip4 is the four bytes a message carries for an address of the lab.
func ip4(s string) []byte { return net.ParseIP(s).To4() }
