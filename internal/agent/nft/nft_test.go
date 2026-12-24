package nft

import (
	"context"
	"errors"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
)

func params() Params {
	return Params{
		DNSIP:      netip.MustParseAddr("203.0.114.9"),
		PanelAddrs: []netip.Addr{netip.MustParseAddr("198.51.100.20")},
		FreePortLo: 40000, FreePortHi: 40999,
	}
}

// ipOptionsRule is the one rule of p4-nodes 7.11, in the exact form the spec gives.
const ipOptionsRule = "ip protocol tcp ip hdrlength != 5 drop"

// 7.11: a prerouting chain at priority -300 drops IPv4 TCP with IP options on every interface. The rule
// names no interface (a local connect to 127.0.0.1 arrives with iif lo), no rate, meter, quota or source,
// and it is the only rule of its chain, so no packet without options can meet it.
func TestIPOptionsChain(t *testing.T) {
	for _, p := range []Params{params(), {DNSIP: netip.MustParseAddr("2001:db8::53"), PanelAddrs: []netip.Addr{netip.MustParseAddr("2001:db8::1")}, FreePortLo: 40000, FreePortHi: 40999}} {
		s, err := Render(p)
		if err != nil {
			t.Fatal(err)
		}
		i := strings.Index(s, "chain ipopts {")
		if i < 0 {
			t.Fatalf("no ipopts chain\n%s", s)
		}
		body := s[i : i+strings.Index(s[i:], "\n\t}")]
		if !strings.Contains(body, "type filter hook prerouting priority -300; policy accept;") {
			t.Errorf("the chain is not a prerouting base chain at -300 with policy accept:\n%s", body)
		}
		var rules []string
		for _, l := range strings.Split(body, "\n")[1:] {
			if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "type ") && !strings.HasPrefix(l, "#") {
				rules = append(rules, l)
			}
		}
		if len(rules) != 1 || rules[0] != ipOptionsRule {
			t.Fatalf("the chain holds %q, want exactly %q", rules, ipOptionsRule)
		}
		for _, banned := range []string{"iif", "saddr", "daddr", "limit", "meter", "quota"} {
			if strings.Contains(rules[0], banned) {
				t.Errorf("the rule holds %q", banned)
			}
		}
	}
}

func TestRenderNotrackRules(t *testing.T) {
	s, err := Render(params())
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"ip daddr 203.0.114.9 udp dport 53 notrack",
		"ip daddr 203.0.114.9 tcp dport 53 notrack",
		"ip saddr 203.0.114.9 udp sport 53 notrack",
		"ip saddr 203.0.114.9 tcp sport 53 notrack",
		"udp sport 53 udp dport 40000-40999 notrack",
		"udp sport 40000-40999 udp dport 53 notrack",
		"udp dport 123 ip daddr != { 198.51.100.20 } drop",
		"tcp dport 4460 ip daddr != { 198.51.100.20 } drop",
		"delete table inet ctrlz_agent",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("missing %q\n%s", want, s)
		}
	}
	// no panel address of a family: that family's NTP is closed entirely
	if !strings.Contains(s, "udp dport 123 meta nfproto ipv6 drop") {
		t.Error("IPv6 NTP is not closed when the panel has no IPv6 address")
	}
}

// L13 clause 1: nothing in the table rates, meters or counts packets, and the
// only drops are the NTP and NTS-KE rules that name the panel host.
func TestNothingRatesOrMeters(t *testing.T) {
	for _, p := range []Params{
		params(),
		{DNSIP: netip.MustParseAddr("2001:db8::53"), PanelAddrs: []netip.Addr{netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("198.51.100.20")}, FreePortLo: 40000, FreePortHi: 40999},
	} {
		s, err := Render(p)
		if err != nil {
			t.Fatal(err)
		}
		for _, banned := range []string{"limit", "meter", "quota", "ct count", "ct state", "flowtable", "dynamic", "timeout", "size ", "counter", "queue", "reject", "set "} {
			if strings.Contains(s, banned) {
				t.Errorf("the table holds %q", banned)
			}
		}
		for _, line := range strings.Split(s, "\n") {
			l := strings.TrimSpace(line)
			if strings.HasSuffix(l, " drop") && !regexp.MustCompile(`^(udp|tcp) dport (123|4460) `).MatchString(l) && l != ipOptionsRule {
				t.Errorf("a drop that is not an NTP, NTS-KE or IP-options rule: %s", l)
			}
			// Nothing but notrack touches port 53 traffic.
			if strings.Contains(l, "53") && strings.Contains(l, "dport") && !strings.HasSuffix(l, "notrack") {
				t.Errorf("a rule on port 53 that is not notrack: %s", l)
			}
		}
	}
}

func TestIPv6DNSIP(t *testing.T) {
	s, err := Render(Params{DNSIP: netip.MustParseAddr("2001:db8::53"), PanelAddrs: []netip.Addr{netip.MustParseAddr("2001:db8::1")}, FreePortLo: 40000, FreePortHi: 40999})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(s, "ip6 daddr 2001:db8::53 udp dport 53 notrack") || !strings.Contains(s, "ip6 daddr != { 2001:db8::1 } drop") {
		t.Error(s)
	}
}

func TestRenderRefuses(t *testing.T) {
	for _, m := range []func(*Params){
		func(p *Params) { p.DNSIP = netip.Addr{} },
		func(p *Params) { p.DNSIP = netip.IPv4Unspecified() },
		func(p *Params) { p.PanelAddrs = nil },
		func(p *Params) { p.FreePortLo = 10 },
	} {
		p := params()
		m(&p)
		if _, err := Render(p); err == nil {
			t.Error("accepted")
		}
	}
}

func TestApplyChecksThenApplies(t *testing.T) {
	r := &fake.Runner{}
	if err := Apply(context.Background(), r, params()); err != nil {
		t.Fatal(err)
	}
	c := r.Calls()
	if len(c) != 2 || c[0].String() != "nft -c -f -" || c[1].String() != "nft -f -" {
		t.Fatalf("calls: %v", r.Lines())
	}
	if !strings.Contains(string(c[1].Stdin), "notrack") || string(c[0].Stdin) != string(c[1].Stdin) {
		t.Error("the script that was checked is not the one applied")
	}
	// a refused check applies nothing
	r2 := &fake.Runner{Reply: func(c fake.Call) ([]byte, error) {
		if len(c.Args) > 0 && c.Args[0] == "-c" {
			return nil, errors.New("bad")
		}
		return nil, nil
	}}
	if err := Apply(context.Background(), r2, params()); err == nil || len(r2.Calls()) != 1 {
		t.Errorf("err=%v calls=%v", err, r2.Lines())
	}
}

// stuckRunner never answers: it returns only when its context ends, as a hung nft does.
type stuckRunner struct{}

func (stuckRunner) Run(ctx context.Context, _ []byte, _ string, _ ...string) ([]byte, error) {
	<-ctx.Done()
	return nil, ctx.Err()
}

// INT2-r1-3: a hung nft must fail the apply on its own bound, so Guard.mu is released.
func TestApplyHasItsOwnBound(t *testing.T) {
	old := applyTimeout
	applyTimeout = 50 * time.Millisecond
	defer func() { applyTimeout = old }()
	g := NewGuard(stuckRunner{})
	done := make(chan error, 1)
	go func() { done <- g.Apply(context.Background(), params()) }()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("a stuck nft applied a table")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the apply waited on a stuck nft with no bound")
	}
	if !g.Failed() {
		t.Error("the guard is not failed after a stuck apply")
	}
}

// INT2-r1-2: a `nft list tables` line with a field after the name is still our table.
func TestHoldsProxyChainsTrailingFieldIsStillListed(t *testing.T) {
	g := NewGuard(&fake.Runner{Reply: func(c fake.Call) ([]byte, error) {
		if len(c.Args) > 0 && c.Args[0] == "-s" {
			return nil, errors.New("busy")
		}
		return []byte("table ip other\ntable inet ctrlz_agent # annotated\n"), nil
	}})
	if _, known := g.HoldsProxyChains(context.Background()); known {
		t.Error("a listed table with a trailing field was taken as absent")
	}
}

// SC 5.2b, p4-nodes 7.9a Host: the table gives FREE_IP the same notrack rules as DNS_IP,
// accepts only UDP and TCP port 53 addressed to it and drops every other packet to it, in
// the family of the free address, whatever the family of DNS_IP.
func TestRenderFreeIPRules(t *testing.T) {
	for _, free := range []string{"198.51.100.5", "2001:db8::5"} {
		p := params()
		p.FreeIP = netip.MustParseAddr(free)
		s, err := Render(p)
		if err != nil {
			t.Fatal(err)
		}
		fam := "ip"
		if p.FreeIP.Is6() {
			fam = "ip6"
		}
		for _, want := range []string{
			fam + " daddr " + free + " udp dport 53 notrack",
			fam + " daddr " + free + " tcp dport 53 notrack",
			fam + " saddr " + free + " udp sport 53 notrack",
			fam + " saddr " + free + " tcp sport 53 notrack",
			"chain free_in {",
			"type filter hook input priority filter; policy accept;",
			fam + " daddr " + free + " udp dport 53 accept",
			fam + " daddr " + free + " tcp dport 53 accept",
			fam + " daddr " + free + " drop",
		} {
			if !strings.Contains(s, want) {
				t.Errorf("free %s: missing %q\n%s", free, want, s)
			}
		}
		// The drop is the last rule of the chain, after both accepts, so port 53 is never dropped.
		in := s[strings.Index(s, "chain free_in {"):]
		in = in[:strings.Index(in, "\n\t}")]
		if strings.Index(in, "accept\n\t\t"+fam+" daddr "+free+" tcp dport 53 accept") < 0 || !strings.HasSuffix(strings.TrimSpace(in), fam+" daddr "+free+" drop") {
			t.Errorf("free_in is not accept, accept, drop:\n%s", in)
		}
		// Before the drop: replies to the host's own connections (a FREE_IP that is its
		// source address must not cut the node off, N-r1-7) and neighbour discovery and
		// path-MTU signals (N-r1-8).
		dropAt := strings.LastIndex(in, fam+" daddr "+free+" drop")
		est := fam + " daddr " + free + " ct state established,related accept"
		if i := strings.Index(in, est); i < 0 || i > dropAt {
			t.Errorf("free %s: %q is not before the drop:\n%s", free, est, in)
		}
		// The free Unbound's UDP replies are notrack, so "established" never matches them:
		// they need a rule of their own before the drop (N-r2-1, N-r2-7). Lo and Hi are
		// the free port range of the params.
		reply := fam + " daddr " + free + " udp sport 53 udp dport " + strconv.Itoa(p.FreePortLo) + "-" + strconv.Itoa(p.FreePortHi) + " accept"
		if i := strings.Index(in, reply); i < 0 || i > dropAt {
			t.Errorf("free %s: %q is not before the drop:\n%s", free, reply, in)
		}
		icmp := "icmp type destination-unreachable ip daddr " + free + " accept"
		if fam == "ip6" {
			icmp = "icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, packet-too-big } ip6 daddr " + free + " accept"
		}
		if i := strings.Index(in, icmp); i < 0 || i > dropAt {
			t.Errorf("free %s: %q is not before the drop:\n%s", free, icmp, in)
		}
	}
	// A node with no free address has no such chain and no extra rule.
	s, err := Render(params())
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(s, "free_in") {
		t.Error("a node with no FREE_IP got the free chain")
	}
}

// FREE_IP must not be a node's other address: the drop rule would judge DNS_IP's packets.
func TestFreeIPRefusesAnotherRolesAddress(t *testing.T) {
	for _, bad := range []string{"203.0.114.9", "0.0.0.0", "224.0.0.1"} {
		p := params()
		p.FreeIP = netip.MustParseAddr(bad)
		if _, err := Render(p); err == nil {
			t.Errorf("FreeIP %s was rendered", bad)
		}
	}
}

// free_outgoing_interface equal to FREE_IP would have the table drop every reply the free
// Unbound waits for; agent.conf cannot see a free_bind_ip that a NodeConfig sets later
// (N-r1-3).
func TestFreeOutgoingInterfaceIsNotFreeIP(t *testing.T) {
	p := params()
	p.FreeIP = netip.MustParseAddr("198.51.100.5")
	p.FreeOutgoing = netip.MustParseAddr("198.51.100.5")
	if _, err := Render(p); err == nil {
		t.Fatal("a free_outgoing_interface equal to FREE_IP was rendered")
	}
	p.FreeOutgoing = netip.MustParseAddr("198.51.100.77")
	if _, err := Render(p); err != nil {
		t.Fatalf("another outgoing address was refused: %v", err)
	}
}
