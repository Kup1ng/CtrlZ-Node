//go:build linux && unboundlab

package hostcheck

// The host filter check against a real nft, in a network namespace of its own so that no rule
// of the runner is read or touched. Only nft says what `-j -t list ruleset` prints: that a set
// literal inside a rule survives the terse form, and how much a large ruleset comes to.
//
// scripts/unbound-lab.sh runs it, in the lab that already has root (hence the shared tag).

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx"
)

// netnsRunner runs a command inside the namespace through the agent's real runner, so the
// bound on the output is the real one.
type netnsRunner struct{ ns string }

func (r netnsRunner) Run(ctx context.Context, stdin []byte, name string, args ...string) ([]byte, error) {
	return r.RunLimit(ctx, sysx.MaxOutput, stdin, name, args...)
}

func (r netnsRunner) RunLimit(ctx context.Context, limit int, stdin []byte, name string, args ...string) ([]byte, error) {
	full := append([]string{"ip", "netns", "exec", r.ns, name}, args...)
	if os.Geteuid() != 0 {
		full = append([]string{"sudo", "-n"}, full...)
	}
	return sysx.ExecRunner{}.RunLimit(ctx, limit, stdin, full[0], full[1:]...)
}

func rootRun(t *testing.T, args ...string) {
	t.Helper()
	if os.Geteuid() != 0 {
		args = append([]string{"sudo", "-n"}, args...)
	}
	if out, err := exec.Command(args[0], args[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
}

// largeRuleset is a host with a block list in a set and thousands of rules, none of which
// stops what reaches the node: the one drop is of two TCP ports no listener uses.
func largeRuleset() []byte {
	var b strings.Builder
	b.WriteString("table ip filter {\n set blocked {\n  type ipv4_addr\n  elements = {")
	for i := range 60_000 {
		fmt.Fprintf(&b, "10.%d.%d.%d,", i>>16&255, i>>8&255, i&255)
	}
	b.WriteString("10.255.255.255 }\n }\n chain INPUT {\n  type filter hook input priority 0; policy accept;\n  tcp dport { 22, 2222 } drop\n")
	for i := range 9_000 {
		fmt.Fprintf(&b, "  ip saddr 172.%d.%d.1 counter accept\n", 16+i>>8&15, i&255)
	}
	b.WriteString(" }\n}\n")
	return []byte(b.String())
}

// Mutations caught: the call without its own bound (a real nft prints more than 1 MiB here), a
// flag nft does not take, and a form of the output in which the set literal of a rule is gone,
// which would turn the harmless drop into one that cannot be judged.
func TestHostFilterRealNftLab(t *testing.T) {
	if _, err := exec.LookPath("nft"); err != nil {
		if _, err := os.Stat("/usr/sbin/nft"); err != nil {
			t.Fatal("no nft binary: this lab cannot judge the host filter check")
		}
	}
	ns := "ctrlzhf" + strconv.Itoa(os.Getpid())
	rootRun(t, "ip", "netns", "add", ns)
	t.Cleanup(func() { rootRun(t, "ip", "netns", "del", ns) })
	run := netnsRunner{ns}
	ctx := context.Background()
	if _, err := run.Run(ctx, largeRuleset(), "nft", "-f", "-"); err != nil {
		t.Fatalf("the ruleset was not loaded: %v", err)
	}

	terse, err := run.RunLimit(ctx, maxRuleset, nil, "nft", "-j", "-t", "list", "ruleset")
	if err != nil {
		t.Fatal(err)
	}
	long, err := run.RunLimit(ctx, maxRuleset, nil, "nft", "-j", "list", "ruleset")
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("nft -j: %d bytes, with -t: %d bytes", len(long), len(terse))
	if _, err := run.Run(ctx, nil, "nft", "-j", "-t", "list", "ruleset"); !errors.Is(err, sysx.ErrOutputTooLong) {
		t.Fatalf("the ruleset of the test is not over the command cap (%d bytes, %v)", len(terse), err)
	}

	if f, err := HostFilter(ctx, run, "inet", "ctrlz_agent", Node{}); f != "" || err != nil {
		t.Errorf("a large ruleset that stops nothing: found=%q err=%v", f, err)
	}
	if _, err := run.Run(ctx, []byte("add rule ip filter INPUT tcp dport { 22, 853 } drop\n"), "nft", "-f", "-"); err != nil {
		t.Fatal(err)
	}
	if f, err := HostFilter(ctx, run, "inet", "ctrlz_agent", Node{}); f == "" || err != nil {
		t.Errorf("a drop of TCP 853 in a large ruleset: found=%q err=%v", f, err)
	}

	judgeRealRulesets(t, run)
}

// realRulesets are loaded one at a time into the namespace with the tool that writes them on a
// host, so the JSON judged is what nft and iptables-nft of the runner really print. The node
// serves on 198.51.100.5, and the loopback net is one of its host's addresses.
var realRulesets = []struct {
	name, tool, rules string
	bad               bool
}{
	{"a verdict map that drops UDP 53", "nft", `table ip filter {
 chain INPUT {
  type filter hook input priority 0; policy accept;
  udp dport vmap { 53 : drop }
 }
}`, true},
	{"ordinary verdict maps", "nft", `table inet filter {
 chain web {
  ip saddr 203.0.113.9 drop
 }
 chain input {
  type filter hook input priority 0; policy accept;
  ct state vmap { established : accept, related : accept, invalid : drop }
  iifname vmap { "lo" : accept }
  tcp dport vmap { 22 : jump web, 23 : drop }
  icmp type echo-request limit rate 5/second accept
 }
}`, false},
	{"a verdict map that jumps for TCP 853", "nft", `table inet filter {
 chain tls {
  ip saddr 203.0.113.9 drop
 }
 chain input {
  type filter hook input priority 0; policy accept;
  tcp dport vmap { 853 : jump tls }
 }
}`, true},
	{"iptables REJECT of UDP 53", "iptables-nft-restore", `*filter
-A INPUT -p udp -m udp --dport 53 -j REJECT
COMMIT`, true},
	{"iptables REJECT of everything from one source", "iptables-nft-restore", `*filter
-A INPUT -s 203.0.113.9/32 -j REJECT
COMMIT`, true},
	{"iptables REJECT of SSH from one source", "iptables-nft-restore", `*filter
-A INPUT -s 203.0.113.9/32 -p tcp -m tcp --dport 22 -j REJECT
COMMIT`, false},
	// Replies to both Unbounds come back to these ports, which no process listens on.
	{"iptables rate limit on the high UDP ports", "iptables-nft-restore", `*filter
-A INPUT -p udp -m udp --dport 32768:65535 -m limit --limit 100/sec -j ACCEPT
COMMIT`, true},
	{"a drop of the high ports answers to clients go to", "nft", `table inet filter {
 chain output {
  type filter hook output priority 0; policy accept;
  udp dport 32768-65535 drop
 }
}`, true},
	{"iptables drop of outgoing mail", "iptables-nft-restore", `*filter
-A OUTPUT -p tcp -m tcp --dport 25 -j REJECT
COMMIT`, false},
	{"iptables drop of the loopback net", "iptables-nft-restore", `*filter
-A INPUT -d 127.0.0.0/8 -j DROP
COMMIT`, true},
	// What cloud images keep on their own services: Azure's agent, and Oracle's chain.
	{"an Azure image's drop on the platform address", "iptables-nft-restore", `*security
-A OUTPUT -d 168.63.129.16/32 -p tcp -m owner --uid-owner 0 -j ACCEPT
-A OUTPUT -d 168.63.129.16/32 -p tcp -m conntrack --ctstate INVALID,NEW -j DROP
COMMIT`, false},
	{"an Oracle image's link-local services", "iptables-nft-restore", `*filter
:InstanceServices - [0:0]
-A OUTPUT -d 169.254.0.0/16 -j InstanceServices
-A InstanceServices -d 169.254.0.2/32 -p tcp -m owner --uid-owner 0 -j ACCEPT
-A InstanceServices -d 169.254.169.254/32 -p udp -m udp --dport 53 -m comment --comment "the resolver" -j ACCEPT
-A InstanceServices -d 169.254.0.0/16 -p tcp -j REJECT
-A InstanceServices -d 169.254.0.0/16 -p udp -j REJECT
COMMIT`, false},
	{"the same chain without the accept of the resolver", "iptables-nft-restore", `*filter
-A OUTPUT -d 169.254.0.0/16 -p udp -j REJECT
COMMIT`, true},
	{"a drop of UDP 53 to the platform resolver", "iptables-nft-restore", `*filter
-A OUTPUT -d 168.63.129.16/32 -p udp -m udp --dport 53 -j DROP
COMMIT`, true},
	{"the same drop on another destination", "iptables-nft-restore", `*security
-A OUTPUT -d 93.184.216.34/32 -p tcp -m conntrack --ctstate INVALID,NEW -j DROP
COMMIT`, true},
	// Targets that rewrite a header and nothing else.
	{"iptables TOS and TTL", "iptables-nft-restore", `*mangle
-A PREROUTING -j TTL --ttl-set 64
-A OUTPUT -p udp -m udp --sport 53 -j TOS --set-tos 0x10
COMMIT`, false},
	// Docker's tables with a published port: nat, its FORWARD policy and the raw drop of
	// direct access to a container, none of which touches the node's ports or address.
	{"Docker", "iptables-nft-restore", `*raw
-A PREROUTING -d 172.17.0.2/32 ! -i docker0 -j DROP
COMMIT
*filter
:FORWARD DROP [0:0]
:DOCKER - [0:0]
:DOCKER-USER - [0:0]
-A FORWARD -j DOCKER-USER
-A FORWARD -o docker0 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A FORWARD -o docker0 -j DOCKER
-A DOCKER -d 172.17.0.2/32 ! -i docker0 -o docker0 -p tcp -m tcp --dport 80 -j ACCEPT
-A DOCKER-USER -j RETURN
COMMIT
*nat
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER
-A POSTROUTING -s 172.17.0.0/16 ! -o docker0 -j MASQUERADE
-A DOCKER -i docker0 -j RETURN
-A DOCKER ! -i docker0 -p tcp -m tcp --dport 8080 -j DNAT --to-destination 172.17.0.2:80
COMMIT`, false},
	// A published port in the ephemeral range: nat sees the first packet of a connection alone,
	// so no reply to the node's own goes there. A published product port does take traffic.
	{"Docker with a published port in the ephemeral range", "iptables-nft-restore", `*nat
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A OUTPUT ! -d 127.0.0.0/8 -m addrtype --dst-type LOCAL -j DOCKER
-A DOCKER ! -i docker0 -p tcp -m tcp --dport 27017 -j DNAT --to-destination 172.17.0.2:27017
COMMIT`, false},
	{"Docker with port 53 published", "iptables-nft-restore", `*nat
:DOCKER - [0:0]
-A PREROUTING -m addrtype --dst-type LOCAL -j DOCKER
-A DOCKER ! -i docker0 -p udp -m udp --dport 53 -j DNAT --to-destination 172.17.0.2:53
COMMIT`, true},
	// ufw switched off again leaves its chains, empty, behind a policy of accept.
	{"ufw disabled", "iptables-nft-restore", `*filter
:ufw-before-input - [0:0]
:ufw-after-input - [0:0]
-A INPUT -j ufw-before-input
-A INPUT -j ufw-after-input
COMMIT`, false},
	// An enabled ufw drops by default: it is the case the check exists for.
	{"ufw enabled", "iptables-nft-restore", `*filter
:INPUT DROP [0:0]
:ufw-user-input - [0:0]
-A INPUT -j ufw-user-input
-A ufw-user-input -p tcp -m tcp --dport 22 -j ACCEPT
COMMIT`, true},
	// Ubuntu 24.04's fail2ban bans through nftables (banaction = nftables), port by port.
	{"fail2ban for sshd", "nft", `table inet f2b-table {
 set addr-set-sshd {
  type ipv4_addr
  elements = { 203.0.113.9 }
 }
 chain f2b-chain {
  type filter hook input priority filter - 1; policy accept;
  tcp dport { 22 } ip saddr @addr-set-sshd reject with icmp port-unreachable
 }
}`, false},
	// Neighbours ask for the node's IPv6 address on these groups.
	{"a drop of link-local multicast", "nft", `table ip6 filter {
 chain input {
  type filter hook input priority 0; policy accept;
  ip6 daddr ff02::/16 drop
 }
}`, true},
	{"a drop of mDNS", "nft", `table ip6 filter {
 chain input {
  type filter hook input priority 0; policy accept;
  ip6 daddr ff02::fb drop
 }
}`, false},
	// The usual hardened ruleset: ICMPv6 first, then the rest of multicast.
	{"multicast dropped behind the neighbour discovery types", "nft", `table inet filter {
 chain input {
  type filter hook input priority 0; policy accept;
  ip6 saddr fe80::/10 ip6 daddr ff02::/16 ip6 hoplimit 255 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } counter accept
  ip6 daddr ff00::/8 drop
 }
}`, false},
	{"multicast dropped behind the ICMP protocols", "nft", `table inet filter {
 chain input {
  type filter hook input priority 0; policy accept;
  meta l4proto { icmp, ipv6-icmp } accept
  ip6 daddr ff00::/8 drop
 }
}`, false},
	{"multicast dropped behind the next header", "nft", `table ip6 filter {
 chain input {
  type filter hook input priority 0; policy accept;
  ip6 nexthdr ipv6-icmp accept
  ip6 daddr ff02::/16 drop
 }
}`, false},
	{"multicast dropped behind ICMPv6, by ip6tables", "ip6tables-nft-restore", `*filter
-A INPUT -p ipv6-icmp -j ACCEPT
-A INPUT -d ff00::/8 -j DROP
COMMIT`, false},
	{"multicast dropped before ICMPv6 is let in", "nft", `table ip6 filter {
 chain input {
  type filter hook input priority 0; policy accept;
  ip6 daddr ff00::/8 drop
  meta l4proto ipv6-icmp accept
 }
}`, true},
}

// Mutations caught: a shape of nft's JSON for a verdict map, an xt statement, a port range or
// an address match that the judgement does not read (the fakes of the unit tests could all be wrong
// together).
func judgeRealRulesets(t *testing.T, run netnsRunner) {
	ctx := context.Background()
	node := Node{Addrs: []netip.Prefix{netip.MustParsePrefix("198.51.100.5/32"), netip.MustParsePrefix("127.0.0.0/8")},
		Resolvers: []netip.Addr{netip.MustParseAddr("169.254.169.254"), netip.MustParseAddr("168.63.129.16")},
		Groups:    []netip.Prefix{netip.MustParsePrefix("ff02::1/128"), netip.MustParsePrefix("ff02::1:ff00:0/104")}}
	for _, c := range realRulesets {
		t.Run(c.name, func(t *testing.T) {
			if _, err := run.Run(ctx, nil, "nft", "flush", "ruleset"); err != nil {
				t.Fatal(err)
			}
			var args []string
			if c.tool == "nft" {
				args = []string{"-f", "-"}
			}
			if _, err := run.Run(ctx, []byte(c.rules+"\n"), c.tool, args...); err != nil {
				t.Fatalf("the ruleset was not loaded: %v", err)
			}
			js, err := run.Run(ctx, nil, "nft", "-j", "-t", "list", "ruleset")
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("%s", js)
			found, err := HostFilter(ctx, run, "inet", "ctrlz_agent", node)
			if err != nil || (found != "") != c.bad {
				t.Errorf("found=%q err=%v, want bad = %v", found, err, c.bad)
			}
		})
	}
}
