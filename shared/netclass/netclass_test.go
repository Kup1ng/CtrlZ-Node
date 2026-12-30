package netclass

import (
	"net/netip"
	"testing"
)

func TestClassOf(t *testing.T) {
	cases := map[string]Class{
		"93.184.216.34": Public, "8.8.8.8": Public, "2606:2800:220:1::1": Public, "64:ff9b::808:808": Public,
		// Embedded IPv4 decides the class: NAT64, IPv4-compatible, 6to4, Teredo.
		"64:ff9b::c0a8:101": Private, "64:ff9b::a00:1": Private, "64:ff9b::7f00:1": Loopback, "64:ff9b::6440:1": CGNAT,
		"::192.168.1.1": Private, "::8.8.8.8": Public, "2002:c0a8:101::1": Private, "2002:808:808::1": Public,
		"2001:0:c0a8:101::1": Private, "2001:0:808:808:0:0:3f57:fefe": Private, "2001:0:808:808:0:0:f7f7:f7f7": Public,
		"10.1.2.3": Private, "172.16.0.1": Private, "172.31.255.255": Private, "172.32.0.1": Public, "192.168.1.1": Private, "fd00::1": Private,
		"10.10.34.5": Injected, "10.10.35.5": Private,
		"127.0.0.1": Loopback, "::1": Loopback, "169.254.1.1": LinkLocal, "fe80::1": LinkLocal,
		"100.64.0.1": CGNAT, "100.127.255.255": CGNAT, "100.128.0.1": Public,
		"224.0.0.1": Multicast, "ff02::1": Multicast,
		"0.0.0.0": Reserved, "240.0.0.1": Reserved, "255.255.255.255": Reserved, "192.0.2.1": Reserved, "2001:db8::1": Reserved, "::": Reserved,
		"::ffff:10.0.0.1": Private, "::ffff:8.8.8.8": Public,
		// L1-F13: the rest of ::/96, site-local and the 6to4 relay block.
		"::7f00:1": Loopback, "::a00:1": Private, "::c0a8:101": Private, "::a9fe:1": LinkLocal, "::808:808": Public, "::2": Reserved,
		"fec0::1": Private, "feff::1": Private, "febf::1": LinkLocal,
		"192.88.99.1": Reserved, "192.88.99.255": Reserved, "192.88.98.255": Public, "192.88.100.0": Public,
	}
	for in, want := range cases {
		if got := ClassOf(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: got %v want %v", in, got, want)
		}
	}
	if ClassOf(netip.Addr{}) != Reserved {
		t.Error("invalid address")
	}
}

// G-PG1-20: netip.Prefix.Contains is false for a zoned address, so the table was skipped and
// every zoned address was Public. The zone is set aside for the class, and a zoned address is
// never Public.
func TestClassOfZonedAddress(t *testing.T) {
	for in, want := range map[string]Class{
		"fe80::1%eth0":      LinkLocal,
		"fe80::1%x":         LinkLocal,
		"febf::1%1":         LinkLocal,
		"fec0::1%x":         Private,
		"fd00::1%x":         Private,
		"::1%lo":            Loopback,
		"ff02::1%eth0":      Multicast,
		"2001:db8::1%x":     Reserved,
		"::%x":              Reserved,
		"2606:4700::1111%x": Reserved, // public without the zone: refused, never Public
		"::c0a8:101%x":      Private,  // IPv4-compatible form, by its embedded address
		"64:ff9b::7f00:1%x": Loopback,
		"64:ff9b:1::1%x":    Reserved, // local-use NAT64
	} {
		a := netip.MustParseAddr(in)
		if got := ClassOf(a); got != want {
			t.Errorf("%s: got %v want %v", in, got, want)
		}
		if a.Zone() != "" && (IsPublic(a) || !RebindPrivate(a)) {
			t.Errorf("%s: a zoned address passed as public", in)
		}
	}
	// The zone changes nothing else: the same address without it keeps its class.
	for _, in := range []string{"fe80::1", "fd00::1", "::1", "2606:4700::1111"} {
		a := netip.MustParseAddr(in)
		z := a.WithZone("x")
		if ClassOf(z) == Public {
			t.Errorf("%s with a zone is public", in)
		}
		if got, want := ClassOf(a), ClassOf(z); got != want && !(got == Public && want == Reserved) {
			t.Errorf("%s: %v without the zone, %v with it", in, got, want)
		}
	}
	if !InLocalNAT64(netip.MustParseAddr("64:ff9b:1::1%x")) || len(EmbeddedV4(netip.MustParseAddr("::c0a8:101%x"))) != 1 {
		t.Error("a zone hid an embedded IPv4 form")
	}
}

func TestEmbedsIPv4(t *testing.T) {
	for s, want := range map[string]bool{
		"5.160.0.3": false, "2a00:1450::1": false, "2001:db8::1": false,
		"::ffff:5.160.0.3": true, "64:ff9b::5a0:3": true, "::5a0:3": true,
		"2002:5a0:3::1": true, "2001:0:5a0:3::fa5f:fffb": true, "::1": true, // ::/96 is an embedding prefix
	} {
		if got := EmbedsIPv4(netip.MustParseAddr(s)); got != want {
			t.Errorf("EmbedsIPv4(%s) = %v, want %v", s, got, want)
		}
	}
}

func TestEmbeddedV4(t *testing.T) {
	for s, want := range map[string][]string{
		"5.160.0.3": nil, "2a00:1450::1": nil,
		"::ffff:5.160.0.3": {"5.160.0.3"}, "64:ff9b::5a0:3": {"5.160.0.3"}, "2002:5a0:3::1": {"5.160.0.3"},
		"2001:0:5a0:3::fa5f:fffb": {"5.160.0.3", "5.160.0.4"},
	} {
		got := EmbeddedV4(netip.MustParseAddr(s))
		if len(got) != len(want) {
			t.Errorf("EmbeddedV4(%s) = %v, want %v", s, got, want)
			continue
		}
		for i := range got {
			if got[i] != netip.MustParseAddr(want[i]) {
				t.Errorf("EmbeddedV4(%s)[%d] = %v, want %v", s, i, got[i], want[i])
			}
		}
	}
}

// S-r1-5: the local-use NAT64 prefix of RFC 8215 is not globally reachable and its IPv4 address cannot be decoded, so it
// is a reserved class and counts as an embedding form for every check that refuses those.
func TestLocalUseNAT64(t *testing.T) {
	for _, s := range []string{"64:ff9b:1::", "64:ff9b:1::c0a8:101", "64:ff9b:1:ffff:ffff:ffff:ffff:ffff", "64:ff9b:1:0:0:5a0:3:0"} {
		a := netip.MustParseAddr(s)
		if got := ClassOf(a); got != Reserved {
			t.Errorf("ClassOf(%s) = %v, want reserved", s, got)
		}
		if !EmbedsIPv4(a) || !InLocalNAT64(a) || !RebindPrivate(a) {
			t.Errorf("%s: EmbedsIPv4 %v, InLocalNAT64 %v, RebindPrivate %v", s, EmbedsIPv4(a), InLocalNAT64(a), RebindPrivate(a))
		}
	}
	// The neighbours stay as they were: the well-known /96 and the next /48.
	for s, want := range map[string]Class{"64:ff9b::808:808": Public, "64:ff9b:2::1": Public, "64:ff9a:1::1": Public} {
		a := netip.MustParseAddr(s)
		if got := ClassOf(a); got != want {
			t.Errorf("ClassOf(%s) = %v, want %v", s, got, want)
		}
		if InLocalNAT64(a) {
			t.Errorf("%s is outside the local-use prefix", s)
		}
	}
}
