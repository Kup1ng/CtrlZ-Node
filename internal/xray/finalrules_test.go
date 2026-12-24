package xray

import (
	"encoding/json"
	"net/netip"
	"slices"
	"strings"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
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

// Xray on a node has no IPv6 egress: the list is the IPv4 prefixes and the whole IPv6 family, written once.
// IPv6 node and panel addresses add nothing, because ::/0 covers them, so the node needs no source for them.
func TestBlockedRangesAreIPv4PlusAllOfIPv6(t *testing.T) {
	v6 := func(ps []netip.Prefix) []string {
		var out []string
		for _, p := range ps {
			if !p.Addr().Is4() {
				out = append(out, xrayCIDR(p))
			}
		}
		return out
	}
	for name, addrs := range map[string][]netip.Addr{
		"no addresses": nil,
		"ipv4 and ipv6 node and panel addresses": {
			netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("2001:db8:1::5"),
			netip.MustParseAddr("2a01:4f8::1"), netip.MustParseAddr("::ffff:9.9.9.10"),
		},
	} {
		got := blockedRanges(addrs)
		if f := v6(got); len(f) != 1 || f[0] != "::/0" {
			t.Errorf("%s: the IPv6 entries are %v, want exactly ::/0", name, f)
		}
		hold := map[string]bool{}
		for _, p := range got {
			hold[p.String()] = true
		}
		// The IPv4 non-public ranges are all still listed.
		for _, want := range []string{"0.0.0.0/8", "10.0.0.0/8", "127.0.0.0/8", "169.254.0.0/16", "224.0.0.0/4"} {
			if !hold[want] {
				t.Errorf("%s: the list lacks %s", name, want)
			}
		}
	}
	if !slices.Contains(cidrsOf(blockedRanges([]netip.Addr{netip.MustParseAddr("9.9.9.9"), netip.MustParseAddr("::ffff:9.9.9.10")})), "9.9.9.10/32") {
		t.Error("an IPv4-mapped node address is not listed as its IPv4 address")
	}
}

func cidrsOf(blocked []netip.Prefix) []string {
	rules := finalRules(blocked)
	c, _ := rules[0].(map[string]any)["ip"].([]string)
	return c
}

// Fail closed: the rule that blocks IPv6 is in finalRules with no address source at all.
func TestFinalRulesBlockIPv6WithNoAddressSource(t *testing.T) {
	c := cidrsOf(blockedRanges(nil))
	n := 0
	for _, s := range c {
		if s == "::/0" {
			n++
		}
		if strings.Contains(s, ":") && s != "::/0" {
			t.Errorf("%s: a second IPv6 entry beside ::/0", s)
		}
	}
	if n != 1 {
		t.Errorf("::/0 is in the rule %d times: %v", n, c)
	}
}

// An IPv6 node address that comes or goes changes nothing in the base, so it never rebuilds the idle
// slot (7.5 step 5); an IPv4 one still does.
func TestBaseDoesNotChangeWithAnIPv6NodeAddress(t *testing.T) {
	sig := func(addrs ...string) string {
		var as []netip.Addr
		for _, a := range addrs {
			as = append(as, netip.MustParseAddr(a))
		}
		var b strings.Builder
		for _, p := range blockedRanges(as) {
			b.WriteString(p.String() + ",")
		}
		return b.String()
	}
	base := sig("9.9.9.9")
	if got := sig("9.9.9.9", "2001:db8:1::5", "2a01:4f8::1"); got != base {
		t.Error("an IPv6 node address changed the list")
	}
	if got := sig("9.9.9.9", "9.9.9.10"); got == base {
		t.Error("an IPv4 node address did not change the list")
	}
}

// V6D-r1-1/2: a free address (a public one: the documentation ranges are in the non-public list already) that the hub sets by NodeConfig, and that agent.conf does not
// hold, reaches finalRules as it reaches nftables (nodeAddrList): the NodeConfig is the one
// source of the manager's base, and a base change rebuilds the idle slot with the address.
func TestFreeAddressesOfTheNodeConfigReachFinalRules(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.eventually("healthy", func() bool { return r.healthyConfigs() == 1 })
	r.configWith(func(nc *hubv1.NodeConfig) {
		nc.FreeBindIp = netip.MustParseAddr("9.9.9.50").AsSlice()
		nc.FreeAdvertisedIp = netip.MustParseAddr("9.9.9.51").AsSlice()
	}, xc(1, 7, 1, vless("198.51.100.7")))
	r.eventually("the idle slot is rendered with both free addresses", func() bool {
		j := r.slotJSON("b")
		return strings.Contains(j, `"9.9.9.50/32"`) && strings.Contains(j, `"9.9.9.51/32"`)
	})
}

// A refused target is closed at once (p4b-proxy 7.4): without `delay` Xray holds it for 30 to 90 s after it
// has answered the CONNECT with success, and a plain request on port 80 waits all that time. This reads the
// texts that reach Xray: the slot's file, with `direct` and the freedom hop of a fragment, and the outbounds
// of a live add. An allow rule must not carry the key: Xray refuses the whole config for it.
//
// Mutations: `delay` left out; a delay above 0; `delay` on the allow rule.
func TestARefusedTargetIsClosedAtOnce(t *testing.T) {
	b := baseInput{Slot: "a", APISock: "/run/x/api.sock", Unbound: "127.0.0.10:5300", Blocked: blockedRanges(nil)}
	rec := runRec{ID: strings.Repeat("0a", 16), Gen: 1, Port: FirstPort, Outs: 2,
		Frag: []byte(`{"outbounds":[{"protocol":"vless","streamSettings":{"sockopt":{"dialerProxy":"1"}}},{"protocol":"freedom"}]}`)}
	slot, err := slotConfig(b, []runRec{rec})
	if err != nil {
		t.Fatal(err)
	}
	ado, _, _, err := addCalls(b, rec)
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		text    []byte
		freedom int
	}{"the slot's file": {slot, 2}, "a live add": {ado, 1}} {
		var cfg struct {
			Outbounds []struct {
				Protocol string `json:"protocol"`
				Settings struct {
					FinalRules []map[string]any `json:"finalRules"`
				} `json:"settings"`
			} `json:"outbounds"`
		}
		if err := json.Unmarshal(c.text, &cfg); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		n := 0
		for _, o := range cfg.Outbounds {
			if o.Protocol != "freedom" {
				continue
			}
			n++
			rules := o.Settings.FinalRules
			if len(rules) != 2 || rules[0]["action"] != "block" || rules[1]["action"] != "allow" {
				t.Fatalf("%s: rules %v", name, rules)
			}
			if d, ok := rules[0]["delay"]; !ok || d != float64(0) {
				t.Errorf("%s: the block rule's delay is %v (present %v), want 0", name, d, ok)
			}
			if _, ok := rules[1]["delay"]; ok {
				t.Errorf("%s: the allow rule carries a delay", name)
			}
		}
		if n != c.freedom {
			t.Fatalf("%s: %d freedom outbounds, want %d", name, n, c.freedom)
		}
	}
}
