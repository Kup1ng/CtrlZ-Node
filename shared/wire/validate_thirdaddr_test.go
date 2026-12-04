package wire

import (
	"net/netip"
	"strings"
	"testing"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	enrollv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/enroll/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

func ip4(a, b2, c, d byte) []byte { return []byte{a, b2, c, d} }

func mappedOf(a, b2, c, d byte) []byte {
	return append([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff}, a, b2, c, d)
}

// goodFreeConfig is a valid NodeConfig with a third address, the base of the
// D82 cases below.
func goodFreeConfig() *hubv1.NodeConfig {
	return &hubv1.NodeConfig{
		DnsBindIp: ip4(10, 0, 0, 1), DnsAdvertisedIp: ip4(198, 51, 100, 1),
		ProxyBindIp: ip4(10, 0, 0, 2), ProxyAdvertisedIp: ip4(198, 51, 100, 2),
		FreeBindIp: ip4(10, 0, 0, 3), FreeAdvertisedIp: ip4(198, 51, 100, 3),
		Zones: []string{"dns.example.com"}, Mode: commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE,
	}
}

func TestNodeConfigFreeAddresses(t *testing.T) {
	if err := ValidateNodeConfig(goodFreeConfig()); err != nil {
		t.Fatalf("good config: %v", err)
	}
	// A node with no third address stays valid, and so does a free bind that
	// equals its free advertised address (no NAT).
	c := goodFreeConfig()
	c.FreeBindIp, c.FreeAdvertisedIp = nil, nil
	if err := ValidateNodeConfig(c); err != nil {
		t.Errorf("no free address: %v", err)
	}
	c = goodFreeConfig()
	c.FreeBindIp = c.FreeAdvertisedIp
	if err := ValidateNodeConfig(c); err != nil {
		t.Errorf("free bind equal to free advertised: %v", err)
	}
	v6 := make([]byte, 16)
	v6[0], v6[1], v6[15] = 0x2a, 0x00, 1
	c = goodFreeConfig()
	c.FreeBindIp, c.FreeAdvertisedIp = v6, v6
	if err := ValidateNodeConfig(c); err != nil {
		t.Errorf("IPv6 free address: %v", err)
	}
	mut := map[string]func(*hubv1.NodeConfig){
		"bind only":                     func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = nil },
		"advertised only":               func(c *hubv1.NodeConfig) { c.FreeBindIp = nil },
		"3 byte bind":                   func(c *hubv1.NodeConfig) { c.FreeBindIp = []byte{1, 2, 3} },
		"5 byte advertised":             func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = []byte{1, 2, 3, 4, 5} },
		"bind equals dns bind":          func(c *hubv1.NodeConfig) { c.FreeBindIp = c.DnsBindIp },
		"bind equals proxy bind":        func(c *hubv1.NodeConfig) { c.FreeBindIp = c.ProxyBindIp },
		"bind equals mapped dns bind":   func(c *hubv1.NodeConfig) { c.DnsBindIp = mappedOf(10, 0, 0, 3) },
		"bind equals mapped proxy bind": func(c *hubv1.NodeConfig) { c.ProxyBindIp = mappedOf(10, 0, 0, 3) },
		"advertised equals dns":         func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = c.DnsAdvertisedIp },
		"advertised equals proxy":       func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = c.ProxyAdvertisedIp },
		"advertised equals mapped dns":  func(c *hubv1.NodeConfig) { c.DnsAdvertisedIp = mappedOf(198, 51, 100, 3) },
		"mapped free bind":              func(c *hubv1.NodeConfig) { c.FreeBindIp = mappedOf(10, 0, 0, 9) },
		"mapped free advertised":        func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = mappedOf(198, 51, 100, 9) },
		"NAT64 free advertised": func(c *hubv1.NodeConfig) {
			c.FreeAdvertisedIp = netip.MustParseAddr("64:ff9b::c633:6409").AsSlice()
		},
		"6to4 free bind": func(c *hubv1.NodeConfig) { c.FreeBindIp = netip.MustParseAddr("2002:a00:9::1").AsSlice() },
		// S-r1-1, S-r1-8: a wildcard or non-unicast free address would overlap
		// DNS_IP and PROXY_IP, or never be reachable.
		"unspecified free bind":         func(c *hubv1.NodeConfig) { c.FreeBindIp = ip4(0, 0, 0, 0) },
		"unspecified free advertised":   func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = ip4(0, 0, 0, 0) },
		"unspecified v6 free bind":      func(c *hubv1.NodeConfig) { c.FreeBindIp = make([]byte, 16) },
		"multicast free bind":           func(c *hubv1.NodeConfig) { c.FreeBindIp = ip4(224, 0, 0, 1) },
		"multicast free advertised":     func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = ip4(239, 1, 1, 1) },
		"v6 multicast free bind":        func(c *hubv1.NodeConfig) { c.FreeBindIp = netip.MustParseAddr("ff02::1").AsSlice() },
		"broadcast free bind":           func(c *hubv1.NodeConfig) { c.FreeBindIp = ip4(255, 255, 255, 255) },
		"broadcast free advertised":     func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = ip4(255, 255, 255, 255) },
		"loopback free advertised":      func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = ip4(127, 0, 0, 1) },
		"link-local free advertised":    func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = ip4(169, 254, 1, 1) },
		"v6 loopback free advertised":   func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = netip.MustParseAddr("::1").AsSlice() },
		"v6 link-local free advertised": func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = netip.MustParseAddr("fe80::1").AsSlice() },
		// S-r1-5: the local-use NAT64 prefix (RFC 8215) hides its IPv4 address in a layout that cannot be decoded, so
		// a free address in it, or a dns or proxy address while a free address is set, is refused as a whole.
		"local-use NAT64 free advertised": func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = netip.MustParseAddr("64:ff9b:1::c0a8:101").AsSlice() },
		"local-use NAT64 free bind":       func(c *hubv1.NodeConfig) { c.FreeBindIp = netip.MustParseAddr("64:ff9b:1::a00:9").AsSlice() },
		"local-use NAT64 dns advertised":  func(c *hubv1.NodeConfig) { c.DnsAdvertisedIp = netip.MustParseAddr("64:ff9b:1::c633:6403").AsSlice() },
		"local-use NAT64 proxy bind":      func(c *hubv1.NodeConfig) { c.ProxyBindIp = netip.MustParseAddr("64:ff9b:1::a00:3").AsSlice() },
	}
	for name, f := range mut {
		c := goodFreeConfig()
		f(c)
		if ValidateNodeConfig(c) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestEnrollFreeAddresses(t *testing.T) {
	good := func() *enrollv1.EnrollRequest {
		return &enrollv1.EnrollRequest{
			DnsBindIp: ip4(10, 0, 0, 1), DnsAdvertisedIp: ip4(198, 51, 100, 1),
			ProxyBindIp: ip4(10, 0, 0, 2), ProxyAdvertisedIp: ip4(198, 51, 100, 2),
			FreeBindIp: ip4(10, 0, 0, 3), FreeAdvertisedIp: ip4(198, 51, 100, 3),
		}
	}
	if err := ValidateEnrollFreeAddrs(good()); err != nil {
		t.Fatalf("good: %v", err)
	}
	r := good()
	r.FreeBindIp, r.FreeAdvertisedIp = nil, nil
	if err := ValidateEnrollFreeAddrs(r); err != nil {
		t.Errorf("neither: %v", err)
	}
	for name, f := range map[string]func(*enrollv1.EnrollRequest){
		"bind only":       func(r *enrollv1.EnrollRequest) { r.FreeAdvertisedIp = nil },
		"advertised only": func(r *enrollv1.EnrollRequest) { r.FreeBindIp = nil },
		"bind is dns":     func(r *enrollv1.EnrollRequest) { r.FreeBindIp = r.DnsBindIp },
		"bind is proxy":   func(r *enrollv1.EnrollRequest) { r.FreeBindIp = r.ProxyBindIp },
		"adv is dns":      func(r *enrollv1.EnrollRequest) { r.FreeAdvertisedIp = r.DnsAdvertisedIp },
		"adv is proxy":    func(r *enrollv1.EnrollRequest) { r.FreeAdvertisedIp = r.ProxyAdvertisedIp },
		"mapped":          func(r *enrollv1.EnrollRequest) { r.FreeAdvertisedIp = mappedOf(198, 51, 100, 9) },
		"unspecified":     func(r *enrollv1.EnrollRequest) { r.FreeBindIp = ip4(0, 0, 0, 0) },
		"multicast":       func(r *enrollv1.EnrollRequest) { r.FreeAdvertisedIp = ip4(224, 0, 0, 1) },
		"broadcast":       func(r *enrollv1.EnrollRequest) { r.FreeBindIp = ip4(255, 255, 255, 255) },
	} {
		r := good()
		f(r)
		if ValidateEnrollFreeAddrs(r) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if ValidateEnrollFreeAddrs(nil) == nil {
		t.Error("nil accepted")
	}
}

func TestRoleHoldNeedsAMessage(t *testing.T) {
	for _, held := range []bool{true, false} {
		if err := ValidateRoleHold(&hubv1.RoleHold{Held: held, RoleAddrsSha256: make([]byte, 32)}); err != nil {
			t.Errorf("held=%v: %v", held, err)
		}
	}
	if ValidateRoleHold(nil) == nil {
		t.Error("nil accepted")
	}
}

func TestNodeVersionAtLeast(t *testing.T) {
	for v, want := range map[string]bool{
		"1.11.0": true, "v1.11.0": true, "1.11.1": true, "1.12.0": true, "2.0.0": true, "1.11.0+build5": true,
		// A pre-release is below its release (S-r1-2, S-r1-7); of a later release it is above.
		"1.11.0-rc1": false, "1.11.0-dev.abc123": false, "1.11.0-rc1+b": false, "v1.11.0-pre": false, "1.11.1-rc1": true, "1.12.0-dev": true, "1.10.9-rc1": false, "1.11.0-": false, "1.11.0+x-y": true,
		"1.10.9": false, "0.99.99": false, "": false, "dev": false, "1.11": false, "1.11.0.1": false, "1.x.0": false,
		"1.-1.0": false, "1.+11.0": false, "99999999999.0.0": false, "1.11.": false,
	} {
		if got := NodeVersionAtLeast(v, MinFreeIPNodeVersion); got != want {
			t.Errorf("NodeVersionAtLeast(%q) = %v, want %v", v, got, want)
		}
	}
	if NodeVersionAtLeast("1.11.0", "bad") {
		t.Error("an unparsable minimum was met")
	}
	// A pre-release minimum is met by a pre-release of the same triple.
	if !NodeVersionAtLeast("1.11.0-rc2", "1.11.0-rc1") || NodeVersionAtLeast("1.10.0-rc2", "1.11.0-rc1") {
		t.Error("pre-release minimum compared wrongly")
	}
}

// FuzzValidateFreeAddrs: the six byte strings of a node's addresses never panic
// the check, and an accepted set never has one free address without the other.
func FuzzValidateFreeAddrs(f *testing.F) {
	f.Add(ip4(10, 0, 0, 3), ip4(198, 51, 100, 3), ip4(10, 0, 0, 1), ip4(198, 51, 100, 1), ip4(10, 0, 0, 2), ip4(198, 51, 100, 2))
	f.Add([]byte{}, []byte{}, []byte{}, []byte{}, []byte{}, []byte{})
	f.Add(ip4(10, 0, 0, 3), []byte{}, ip4(10, 0, 0, 3), []byte{}, []byte{}, []byte{})
	f.Add(mappedOf(10, 0, 0, 3), mappedOf(198, 51, 100, 3), ip4(10, 0, 0, 3), ip4(198, 51, 100, 3), []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, fb, fa, db, da, pb, pa []byte) {
		if ValidateFreeAddrs("x", fb, fa, db, da, pb, pa) == nil && (len(fb) == 0) != (len(fa) == 0) {
			t.Fatalf("one free address accepted alone: %x %x", fb, fa)
		}
	})
}

// S-r2-2: each refusal is named for the rule that fires. "::" and an advertised
// "::1" are class refusals; a bind of "::1" is a documented embedding refusal
// because ::/96 is an embedding prefix.
func TestFreeAddrRefusalReason(t *testing.T) {
	for name, tc := range map[string]struct {
		f    func(*hubv1.NodeConfig)
		want string
	}{
		"unspecified v6 bind":         {func(c *hubv1.NodeConfig) { c.FreeBindIp = make([]byte, 16) }, "free address class"},
		"v6 loopback advertised":      {func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = netip.MustParseAddr("::1").AsSlice() }, "free address class"},
		"v6 loopback bind":            {func(c *hubv1.NodeConfig) { c.FreeBindIp = netip.MustParseAddr("::1").AsSlice() }, "IPv4-embedding"},
		"v4 loopback bind (lab host)": {func(c *hubv1.NodeConfig) { c.FreeBindIp = ip4(127, 0, 0, 1) }, ""},
	} {
		c := goodFreeConfig()
		tc.f(c)
		err := ValidateNodeConfig(c)
		switch {
		case tc.want == "" && err != nil:
			t.Errorf("%s: %v", name, err)
		case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
			t.Errorf("%s: error %v, want text %q", name, err, tc.want)
		}
	}
}

// S-r2-6: a NAT64, 6to4 or Teredo spelling of a node's own dns or proxy address
// is that address on a translating network, so a free address equal to the
// IPv4 it embeds is a second role on one address, in either direction.
func TestFreeAddrAliasesEmbeddedForms(t *testing.T) {
	nat64 := func(s string) []byte { return netip.MustParseAddr(s).AsSlice() }
	for name, f := range map[string]func(*hubv1.NodeConfig){
		"dns advertised NAT64 of free advertised": func(c *hubv1.NodeConfig) {
			c.DnsAdvertisedIp = nat64("64:ff9b::c633:6403") // 198.51.100.3
		},
		"proxy advertised 6to4 of free advertised": func(c *hubv1.NodeConfig) {
			c.ProxyAdvertisedIp = nat64("2002:c633:6403::1")
		},
		"dns bind NAT64 of free bind": func(c *hubv1.NodeConfig) {
			c.DnsBindIp = nat64("64:ff9b::a00:3") // 10.0.0.3
		},
	} {
		c := goodFreeConfig()
		f(c)
		if ValidateNodeConfig(c) == nil {
			t.Errorf("%s was accepted", name)
		}
	}
}

func TestRoleAddrsChanged(t *testing.T) {
	a, b := goodFreeConfig(), goodFreeConfig()
	if RoleAddrsChanged(a, b) {
		t.Error("equal configs reported as changed")
	}
	b.Zones = []string{"other.example.com"}
	b.ProxyBindIp = ip4(10, 0, 0, 9)
	if RoleAddrsChanged(a, b) {
		t.Error("a change outside the four role addresses reported as changed")
	}
	for name, f := range map[string]func(*hubv1.NodeConfig){
		"dns bind":       func(c *hubv1.NodeConfig) { c.DnsBindIp = ip4(10, 0, 0, 9) },
		"dns advertised": func(c *hubv1.NodeConfig) { c.DnsAdvertisedIp = ip4(198, 51, 100, 9) },
		"free bind":      func(c *hubv1.NodeConfig) { c.FreeBindIp = ip4(10, 0, 0, 9) },
		"free advert.":   func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = ip4(198, 51, 100, 9) },
		"free removed":   func(c *hubv1.NodeConfig) { c.FreeBindIp, c.FreeAdvertisedIp = nil, nil },
		"spelling":       func(c *hubv1.NodeConfig) { c.DnsBindIp = mappedOf(10, 0, 0, 1) },
	} {
		n := goodFreeConfig()
		f(n)
		if !RoleAddrsChanged(goodFreeConfig(), n) {
			t.Errorf("%s change not reported", name)
		}
	}
	if !RoleAddrsChanged(nil, goodFreeConfig()) || !RoleAddrsChanged(goodFreeConfig(), nil) {
		t.Error("a missing config must count as changed")
	}
}

// S-r1-4: a clear is tied to the four addresses it was decided for, so one decided before an address edit lifts nothing.
func TestRoleHoldDigest(t *testing.T) {
	cfg := goodFreeConfig()
	d := RoleAddrsDigest(cfg)
	if len(d) != 32 {
		t.Fatalf("digest is %d bytes", len(d))
	}
	if RoleAddrsDigest(nil) != nil {
		t.Error("a nil config has a digest")
	}
	// Anything outside the four addresses leaves the digest alone, anything inside changes it.
	same := goodFreeConfig()
	same.Zones, same.ProxyBindIp = []string{"other.example.com"}, ip4(10, 0, 0, 9)
	if string(RoleAddrsDigest(same)) != string(d) {
		t.Error("a change outside the four addresses moved the digest")
	}
	for name, f := range map[string]func(*hubv1.NodeConfig){
		"dns bind":       func(c *hubv1.NodeConfig) { c.DnsBindIp = ip4(10, 0, 0, 9) },
		"dns advertised": func(c *hubv1.NodeConfig) { c.DnsAdvertisedIp = ip4(198, 51, 100, 9) },
		"free bind":      func(c *hubv1.NodeConfig) { c.FreeBindIp = ip4(10, 0, 0, 9) },
		"free advert.":   func(c *hubv1.NodeConfig) { c.FreeAdvertisedIp = ip4(198, 51, 100, 9) },
		"spelling":       func(c *hubv1.NodeConfig) { c.DnsBindIp = mappedOf(10, 0, 0, 1) },
		// The crossed mapping the role check exists to catch: the same two addresses in each other's place.
		"swapped": func(c *hubv1.NodeConfig) {
			c.DnsBindIp, c.FreeBindIp = c.FreeBindIp, c.DnsBindIp
			c.DnsAdvertisedIp, c.FreeAdvertisedIp = c.FreeAdvertisedIp, c.DnsAdvertisedIp
		},
	} {
		n := goodFreeConfig()
		f(n)
		if string(RoleAddrsDigest(n)) == string(d) {
			t.Errorf("%s did not move the digest", name)
		}
	}
	// Validation: a clear needs the digest, a hold may leave it out, a digest of another length is refused.
	for name, c := range map[string]struct {
		m  *hubv1.RoleHold
		ok bool
	}{
		"clear with digest":     {&hubv1.RoleHold{Held: false, RoleAddrsSha256: d}, true},
		"clear with none":       {&hubv1.RoleHold{Held: false}, false},
		"clear with short one":  {&hubv1.RoleHold{Held: false, RoleAddrsSha256: d[:31]}, false},
		"hold with none":        {&hubv1.RoleHold{Held: true}, true},
		"hold with digest":      {&hubv1.RoleHold{Held: true, RoleAddrsSha256: d}, true},
		"hold with long digest": {&hubv1.RoleHold{Held: true, RoleAddrsSha256: append(append([]byte{}, d...), 0)}, false},
	} {
		if err := ValidateRoleHold(c.m); (err == nil) != c.ok {
			t.Errorf("%s: error %v, want accepted=%v", name, err, c.ok)
		}
	}
	// The node's decision: only a clear for the addresses it applied.
	edited := goodFreeConfig()
	edited.FreeBindIp, edited.FreeAdvertisedIp = ip4(10, 0, 0, 9), ip4(198, 51, 100, 9)
	for name, c := range map[string]struct {
		m       *hubv1.RoleHold
		applied *hubv1.NodeConfig
		want    bool
	}{
		"clear for the applied addresses": {&hubv1.RoleHold{RoleAddrsSha256: d}, cfg, true},
		"stale clear after an edit":       {&hubv1.RoleHold{RoleAddrsSha256: d}, edited, false},
		"clear with no digest":            {&hubv1.RoleHold{}, cfg, false},
		"a hold":                          {&hubv1.RoleHold{Held: true, RoleAddrsSha256: d}, cfg, false},
		"no applied config":               {&hubv1.RoleHold{RoleAddrsSha256: d}, nil, false},
		"no message":                      {nil, cfg, false},
	} {
		if got := RoleClearApplies(c.m, c.applied); got != c.want {
			t.Errorf("%s: RoleClearApplies = %v, want %v", name, got, c.want)
		}
	}
}

// S-r2-1: the hub decides from address columns (netip.Addr), a node judges a NodeConfig; the two must reach one digest,
// whatever spelling the column was read in, and an unset free address must digest as nothing.
func TestRoleAddrsDigestAddrsMatchesTheConfigForm(t *testing.T) {
	cfg := goodFreeConfig()
	a := netip.MustParseAddr
	want := RoleAddrsDigest(cfg)
	got := RoleAddrsDigestAddrs(a("10.0.0.1"), a("198.51.100.1"), a("10.0.0.3"), a("198.51.100.3"))
	if string(got) != string(want) {
		t.Error("the digest of the four columns is not the digest of the config built from them")
	}
	// A 4-in-6 spelling of a column (a driver may hand one back) is the same address and the same digest.
	mapped := RoleAddrsDigestAddrs(a("::ffff:10.0.0.1"), a("198.51.100.1"), a("10.0.0.3"), a("198.51.100.3"))
	if string(mapped) != string(want) {
		t.Error("a 4-in-6 column spelling moved the digest")
	}
	// Four-byte and sixteen-byte forms of one address are different raw digests, which is why the hub must not feed
	// As16() bytes to RoleAddrsDigestOf.
	b16 := a("10.0.0.1").As16()
	if string(RoleAddrsDigestOf(b16[:], cfg.DnsAdvertisedIp, cfg.FreeBindIp, cfg.FreeAdvertisedIp)) == string(want) {
		t.Error("a 16-byte spelling of an IPv4 address matched the 4-byte digest")
	}
	// A node with no third address: both free columns unset, both free fields empty.
	none := goodFreeConfig()
	none.FreeBindIp, none.FreeAdvertisedIp = nil, nil
	if string(RoleAddrsDigestAddrs(a("10.0.0.1"), a("198.51.100.1"), netip.Addr{}, netip.Addr{})) != string(RoleAddrsDigest(none)) {
		t.Error("unset free columns do not digest as an absent free address")
	}
	// The clear a hub builds from columns is the one the node accepts.
	hold := &hubv1.RoleHold{Held: false, RoleAddrsSha256: got}
	if !RoleClearApplies(hold, cfg) {
		t.Error("a clear digested from the columns does not apply to the config")
	}
}
