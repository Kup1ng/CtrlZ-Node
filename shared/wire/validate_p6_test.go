package wire

import (
	"bytes"
	"strings"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"google.golang.org/protobuf/reflect/protoreflect"
)

func TestP6FieldNumbers(t *testing.T) {
	// The numbers are the contract of p6-ops 7.4 and P7 10.3: 22 of NodeConfig and 28 of
	// Heartbeat are P7's, and 20 and 21 of NodeConfig are D82's free addresses.
	nc := (&hubv1.NodeConfig{}).ProtoReflect().Descriptor().Fields()
	for name, n := range map[string]int32{"root_chain": 23, "wanted_bundles": 24, "free_bind_ip": 20, "free_advertised_ip": 21} {
		if f := nc.ByName(protoreflect.Name(name)); f == nil || int32(f.Number()) != n {
			t.Errorf("NodeConfig.%s is not field %d", name, n)
		}
	}
	hb := (&hubv1.Heartbeat{}).ProtoReflect().Descriptor().Fields()
	for name, n := range map[string]int32{"bundles": 23, "root_version": 24, "root_zone": 25, "reboot_required": 26, "os_version": 27} {
		if f := hb.ByName(protoreflect.Name(name)); f == nil || int32(f.Number()) != n {
			t.Errorf("Heartbeat.%s is not field %d", name, n)
		}
	}
	for f, n := range map[hubv1.NodeFault]int32{
		hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED: 6, hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED: 7,
		hubv1.NodeFault_NODE_FAULT_ROOT_STALE_ISOLATED: 8, hubv1.NodeFault_NODE_FAULT_HOST_FILTER: 9,
	} {
		if int32(f) != n {
			t.Errorf("%v is %d, want %d", f, f, n)
		}
	}
}

func TestNodeConfigRootChainAndWantedBundles(t *testing.T) {
	ok := goodNodeConfig()
	ok.RootChain = make([][]byte, MaxRootChain)
	for i := range ok.RootChain {
		ok.RootChain[i] = bytes.Repeat([]byte{1}, MaxRootEnvelope)
	}
	ok.WantedBundles = []*hubv1.WantedBundle{
		{Kind: signv1.Kind_KIND_GEOIP, Version: 202612041200}, {Kind: signv1.Kind_KIND_DNSROOT, Version: 1},
		{Kind: signv1.Kind_KIND_NODE, Version: 2}, {Kind: signv1.Kind_KIND_XRAY, Version: 3},
		{Kind: signv1.Kind_KIND_UNBOUND, Version: 4}, {Kind: signv1.Kind_KIND_OS_DEBS, Version: MaxBundleVersion},
	}
	if err := ValidateNodeConfig(ok); err != nil {
		t.Fatalf("the limits themselves: %v", err)
	}
	for name, mut := range map[string]func(*hubv1.NodeConfig){
		"17 root_chain items":       func(c *hubv1.NodeConfig) { c.RootChain = append(c.RootChain, []byte{1}) },
		"a root_chain item too big": func(c *hubv1.NodeConfig) { c.RootChain[3] = make([]byte, MaxRootEnvelope+1) },
		"an empty root_chain item":  func(c *hubv1.NodeConfig) { c.RootChain[3] = nil },
		"9 wanted bundles": func(c *hubv1.NodeConfig) {
			c.WantedBundles = append(c.WantedBundles, &hubv1.WantedBundle{Kind: signv1.Kind_KIND_GEOIP, Version: 1}, &hubv1.WantedBundle{Kind: signv1.Kind_KIND_GEOIP, Version: 1}, &hubv1.WantedBundle{Kind: signv1.Kind_KIND_GEOIP, Version: 1})
		},
		"a kind twice":     func(c *hubv1.NodeConfig) { c.WantedBundles[1].Kind = signv1.Kind_KIND_GEOIP },
		"services":         func(c *hubv1.NodeConfig) { c.WantedBundles[0].Kind = signv1.Kind_KIND_SERVICES },
		"filters":          func(c *hubv1.NodeConfig) { c.WantedBundles[0].Kind = signv1.Kind_KIND_FILTERS },
		"certs":            func(c *hubv1.NodeConfig) { c.WantedBundles[0].Kind = signv1.Kind_KIND_CERTS },
		"images":           func(c *hubv1.NodeConfig) { c.WantedBundles[0].Kind = signv1.Kind_KIND_IMAGES },
		"panel":            func(c *hubv1.NodeConfig) { c.WantedBundles[0].Kind = signv1.Kind_KIND_PANEL },
		"unspecified kind": func(c *hubv1.NodeConfig) { c.WantedBundles[0].Kind = signv1.Kind_KIND_UNSPECIFIED },
		"a negative kind":  func(c *hubv1.NodeConfig) { c.WantedBundles[0].Kind = -1 },
		"an unknown kind with version 0": func(c *hubv1.NodeConfig) {
			c.WantedBundles[0].Kind, c.WantedBundles[0].Version = 99, 0
		},
		"version 0":         func(c *hubv1.NodeConfig) { c.WantedBundles[0].Version = 0 },
		"version past 2^53": func(c *hubv1.NodeConfig) { c.WantedBundles[0].Version = MaxBundleVersion + 1 },
		"a nil wanted item": func(c *hubv1.NodeConfig) { c.WantedBundles[0] = nil },
	} {
		c := cloneNodeConfig(ok)
		mut(c)
		if ValidateNodeConfig(c) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestNodeConfigKindFromAhead: a kind number that no shared of this version defines is a later shared's kind. The node
// ignores it (KnownBundleKind) and keeps the rest of the config, and it is not counted against "no kind twice"
// (SH14-r1-3, r1-4). Before 1.14.0's fix the whole NodeConfig was refused and the node stopped applying config.
func TestNodeConfigKindFromAhead(t *testing.T) {
	c := goodNodeConfig()
	c.WantedBundles = []*hubv1.WantedBundle{
		{Kind: signv1.Kind_KIND_GEOIP, Version: 1}, {Kind: 99, Version: 2}, {Kind: 99, Version: 3},
	}
	if err := ValidateNodeConfig(c); err != nil {
		t.Fatalf("a kind from a later shared refused the whole config: %v", err)
	}
	if KnownBundleKind(99) || KnownBundleKind(signv1.Kind_KIND_SERVICES) || !KnownBundleKind(signv1.Kind_KIND_GEOIP) {
		t.Error("KnownBundleKind disagrees with the fetchable kinds")
	}
	// The list is still bounded, so a hub cannot hand a node an unbounded list of kinds it does not know.
	for i := 0; i < MaxBundleItems; i++ {
		c.WantedBundles = append(c.WantedBundles, &hubv1.WantedBundle{Kind: 99, Version: 1})
	}
	if ValidateNodeConfig(c) == nil {
		t.Error("an over-long list of unknown kinds accepted")
	}
}

func cloneNodeConfig(c *hubv1.NodeConfig) *hubv1.NodeConfig {
	out := goodNodeConfig()
	out.RootChain = append([][]byte(nil), c.RootChain...)
	for _, w := range c.WantedBundles {
		if w == nil {
			out.WantedBundles = append(out.WantedBundles, nil)
			continue
		}
		out.WantedBundles = append(out.WantedBundles, &hubv1.WantedBundle{Kind: w.Kind, Version: w.Version})
	}
	return out
}

func TestHeartbeatP6(t *testing.T) {
	good := func() *hubv1.Heartbeat {
		h := goodHeartbeat()
		h.Bundles = []*hubv1.BundleReport{
			{Kind: signv1.Kind_KIND_GEOIP, Version: 5, State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY, InstalledVersion: 5},
			{Kind: signv1.Kind_KIND_DNSROOT, Version: 6, State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_FAILED, Code: "hash_mismatch"},
			{Kind: signv1.Kind_KIND_XRAY, Version: 7, State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_FETCHING},
		}
		h.RootVersion = 3
		h.RootZone = &hubv1.RootZoneReport{State: hubv1.RootZoneState_ROOT_ZONE_STATE_FRESH, Serial: 1 << 31, ExpiresAt: 1_800_000_000}
		h.RebootRequired = true
		h.OsVersion = strings.Repeat("a", MaxOSVersion)
		h.Faults = []hubv1.NodeFault{hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED, hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED, hubv1.NodeFault_NODE_FAULT_ROOT_STALE_ISOLATED, hubv1.NodeFault_NODE_FAULT_HOST_FILTER}
		return h
	}
	if err := ValidateHeartbeat(good()); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*hubv1.Heartbeat){
		"9 bundle reports": func(h *hubv1.Heartbeat) {
			for i := 0; i < 6; i++ {
				h.Bundles = append(h.Bundles, &hubv1.BundleReport{Kind: signv1.Kind_KIND_NODE, Version: 1, State: 1})
			}
		},
		"a kind twice":           func(h *hubv1.Heartbeat) { h.Bundles[1].Kind = signv1.Kind_KIND_GEOIP },
		"services":               func(h *hubv1.Heartbeat) { h.Bundles[1].Kind = signv1.Kind_KIND_SERVICES },
		"state 0":                func(h *hubv1.Heartbeat) { h.Bundles[0].State = 0 },
		"state -1":               func(h *hubv1.Heartbeat) { h.Bundles[0].State = -1 },
		"a negative kind":        func(h *hubv1.Heartbeat) { h.Bundles[0].Kind = -1 },
		"a code of 33 bytes":     func(h *hubv1.Heartbeat) { h.Bundles[1].Code = strings.Repeat("c", MaxBundleCode+1) },
		"a code with a newline":  func(h *hubv1.Heartbeat) { h.Bundles[1].Code = "a\nb" },
		"a code outside ASCII":   func(h *hubv1.Heartbeat) { h.Bundles[1].Code = "\u00e9" },
		"version past 2^53":      func(h *hubv1.Heartbeat) { h.Bundles[0].Version = MaxBundleVersion + 1 },
		"installed past 2^53":    func(h *hubv1.Heartbeat) { h.Bundles[0].InstalledVersion = MaxBundleVersion + 1 },
		"a nil report":           func(h *hubv1.Heartbeat) { h.Bundles[0] = nil },
		"root_version past 2^53": func(h *hubv1.Heartbeat) { h.RootVersion = MaxBundleVersion + 1 },
		"root zone state 0":      func(h *hubv1.Heartbeat) { h.RootZone.State = 0 },
		"root zone state -1":     func(h *hubv1.Heartbeat) { h.RootZone.State = -1 },
		"root zone expiry < 0":   func(h *hubv1.Heartbeat) { h.RootZone.ExpiresAt = -1 },
		"os_version of 65 bytes": func(h *hubv1.Heartbeat) { h.OsVersion = strings.Repeat("a", MaxOSVersion+1) },
		"os_version with a tab":  func(h *hubv1.Heartbeat) { h.OsVersion = "24.04\t" },
		"a fault twice":          func(h *hubv1.Heartbeat) { h.Faults = append(h.Faults, hubv1.NodeFault_NODE_FAULT_HOST_FILTER) },
	} {
		h := good()
		mut(h)
		if ValidateHeartbeat(h) == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

// TestHeartbeatP6FromAhead: a node on a later shared reports a bundle kind, a bundle state or a root zone state this
// shared does not define. The Heartbeat is kept, so the node keeps its applied_seq, health and role-hold state at a
// hub one release behind, and the Known* tests tell the hub which entries to skip and count (SH14-r1-3, r1-4: the
// same trap G-XG-32 closed for faults).
func TestHeartbeatP6FromAhead(t *testing.T) {
	h := goodHeartbeat()
	h.Bundles = []*hubv1.BundleReport{
		{Kind: signv1.Kind_KIND_GEOIP, Version: 5, State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY},
		{Kind: 99, Version: 1, State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY},
		{Kind: 99, Version: 2, State: 1},
		{Kind: signv1.Kind_KIND_XRAY, Version: 7, State: 4},
	}
	h.RootZone = &hubv1.RootZoneReport{State: 5, ExpiresAt: 1}
	if err := ValidateHeartbeat(h); err != nil {
		t.Fatalf("a newer peer lost its whole Heartbeat: %v", err)
	}
	if KnownBundleKind(h.Bundles[1].Kind) || KnownBundleState(h.Bundles[3].State) || KnownRootZoneState(h.RootZone.State) {
		t.Error("a Known* test accepts a value this shared does not define")
	}
	if !KnownBundleKind(h.Bundles[0].Kind) || !KnownBundleState(h.Bundles[0].State) || !KnownRootZoneState(hubv1.RootZoneState_ROOT_ZONE_STATE_FRESH) {
		t.Error("a Known* test refuses a value this shared defines")
	}
	// A defined kind that may not be fetched is a broken peer, not a newer one.
	h.Bundles[1].Kind = signv1.Kind_KIND_SERVICES
	if ValidateHeartbeat(h) == nil {
		t.Error("services accepted as a bundle kind")
	}
}
