package querypath

import (
	"testing"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/dnsrole"
)

func cfgWith(version uint64, mode commonv1.ResolveMode, addr string) *hubv1.NodeConfig {
	return &hubv1.NodeConfig{
		Version: version, Zones: []string{"dns.example.net"}, PanelHostnames: []string{"panel.example.net"},
		Mode:      mode,
		Upstreams: []*hubv1.Upstream{{Id: make([]byte, 16), Kind: commonv1.UpstreamKind_UPSTREAM_KIND_UDP, Address: addr, TimeoutMs: 3000, HealthIntervalS: 1}},
		Rules:     []*hubv1.ResolverRule{{Order: 1, MatchValue: "example.com", Group: "g"}},
	}
}

// p4n-MB-r1-1: a NodeConfig that arrives again, or with only a version, a zone
// or a hostname changed, must not rebuild the Router (which purges the cache and
// resets every upstream's health); a change in what the Router is built from must.
func TestResolveKeyIgnoresWhatTheRouterDoesNotUse(t *testing.T) {
	base := cfgWith(1, commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, "192.0.2.1:53")
	same := cfgWith(2, commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, "192.0.2.1:53")
	same.PanelHostnames = []string{"other.example.net"}
	same.Zones = nil
	if resolveKey(base) != resolveKey(same) {
		t.Fatal("a version, zone or hostname change alone changed the resolve key")
	}
	if resolveKey(base) != resolveKey(cfgWith(1, commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, "192.0.2.1:53")) {
		t.Fatal("equal configs gave different keys")
	}
	for name, c := range map[string]*hubv1.NodeConfig{
		"mode":     cfgWith(1, commonv1.ResolveMode_RESOLVE_MODE_HYBRID, "192.0.2.1:53"),
		"upstream": cfgWith(1, commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, "192.0.2.2:53"),
	} {
		if resolveKey(base) == resolveKey(c) {
			t.Errorf("a change of the %s did not change the resolve key", name)
		}
	}
	ruled := cfgWith(1, commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, "192.0.2.1:53")
	ruled.Rules[0].MatchValue = "example.org"
	if resolveKey(base) == resolveKey(ruled) {
		t.Error("a change of a rule did not change the resolve key")
	}
	// The Plain-only fallback is rebuilt from nothing each call: it must be stable.
	nilA := &hubv1.NodeConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE}
	nilB := &hubv1.NodeConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE}
	if resolveKey(nilA) != resolveKey(nilB) {
		t.Error("the fallback config has no stable key")
	}
}

// N-r2-8: an upstream at the node's own free address, bind or advertised, is a loop like
// one at its dns_ip: the Router never sees it.
func TestLoopSetHoldsTheFreeAddresses(t *testing.T) {
	j := &Join{env: &dnsrole.Env{}}
	cfg := &hubv1.NodeConfig{
		DnsBindIp: []byte{10, 0, 0, 1}, DnsAdvertisedIp: []byte{203, 0, 113, 1},
		FreeBindIp: []byte{10, 0, 0, 3}, FreeAdvertisedIp: []byte{203, 0, 113, 3},
		Upstreams: []*hubv1.Upstream{
			{Id: bytes16(1), Address: "203.0.113.3:53"},          // the advertised free address
			{Id: bytes16(2), Address: "10.0.0.3"},                // the free bind
			{Id: bytes16(3), Address: "203.0.113.1:53"},          // dns_ip, as before
			{Id: bytes16(4), Address: "198.51.100.9:53"},         // elsewhere
			{Id: bytes16(5), Address: "[::ffff:203.0.113.3]:53"}, // the embedded form
		},
	}
	loops := j.loopSet(cfg)
	for id, want := range map[byte]bool{1: true, 2: true, 3: true, 4: false, 5: true} {
		var k [16]byte
		k[0] = id
		if loops[k] != want {
			t.Errorf("upstream %d: loop=%v, want %v", id, loops[k], want)
		}
	}
}

func bytes16(first byte) []byte {
	b := make([]byte, 16)
	b[0] = first
	return b
}
