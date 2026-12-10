package xray

import (
	"net/netip"
	"strings"
	"testing"
)

// The xray lab found that the pinned release refuses a config whose finalRules hold ::ffff:0.0.0.0/104: its
// parser reduces a mapped address to IPv4 and then checks the prefix length against 32. Every rule written by
// the node must therefore pass the same check, and the IPv4 form of each mapped range must still be there.
func TestFinalRulesHoldNoMappedPrefixXrayRefuses(t *testing.T) {
	node := netip.MustParseAddr("9.9.9.9")
	blocked := blockedRanges([]netip.Addr{node})
	rules := finalRules(blocked)
	cidrs, _ := rules[0].(map[string]any)["ip"].([]string)
	if len(cidrs) == 0 {
		t.Fatal("no block rule")
	}
	seen := map[string]bool{}
	for _, c := range cidrs {
		if seen[c] {
			t.Errorf("%s is written twice", c)
		}
		seen[c] = true
		p, err := netip.ParsePrefix(c)
		if err != nil {
			t.Fatalf("%q: %v", c, err)
		}
		// Xray's check: an address that reduces to IPv4 has a prefix of at most 32.
		if p.Addr().Is4In6() || strings.HasPrefix(c, "::ffff:") {
			t.Errorf("%s is an IPv4-mapped prefix, which Xray refuses over 32 bits", c)
		}
	}
	for _, want := range []string{"0.0.0.0/8", "127.0.0.0/8", "9.9.9.9/32"} {
		if !seen[want] {
			t.Errorf("finalRules lack %s", want)
		}
	}
	// The conversion keeps the other embedded forms (NAT64, 6to4, compatible) as they were.
	if got := xrayCIDR(netip.MustParsePrefix("64:ff9b::7f00:0/104")); got != "64:ff9b::7f00:0/104" {
		t.Errorf("a NAT64 prefix changed to %s", got)
	}
	if got := xrayCIDR(netip.MustParsePrefix("::ffff:127.0.0.0/104")); got != "127.0.0.0/8" {
		t.Errorf("a mapped prefix became %s", got)
	}
}
