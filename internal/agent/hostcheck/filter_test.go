package hostcheck

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
)

// nftJSON builds the output of `nft -j list ruleset` from chains and rules written as JSON
// fragments, in the shape nft 1.0.9 (Ubuntu 24.04) prints.
type nftJSON struct{ items []string }

func (n *nftJSON) chain(fam, table, name, hook, policy string) *nftJSON {
	if hook == "" {
		n.items = append(n.items, fmt.Sprintf(`{"chain":{"family":%q,"table":%q,"name":%q,"handle":1}}`, fam, table, name))
		return n
	}
	n.items = append(n.items, fmt.Sprintf(`{"chain":{"family":%q,"table":%q,"name":%q,"handle":1,"type":"filter","hook":%q,"prio":0,"policy":%q}}`, fam, table, name, hook, policy))
	return n
}

// natChain is a base chain of type nat, as iptables-nft's nat table has them.
func (n *nftJSON) natChain(fam, table, name, hook string) *nftJSON {
	n.items = append(n.items, fmt.Sprintf(`{"chain":{"family":%q,"table":%q,"name":%q,"handle":1,"type":"nat","hook":%q,"prio":-100,"policy":"accept"}}`, fam, table, name, hook))
	return n
}

func (n *nftJSON) rule(fam, table, chain string, exprs ...string) *nftJSON {
	n.items = append(n.items, fmt.Sprintf(`{"rule":{"family":%q,"table":%q,"chain":%q,"handle":2,"expr":[%s]}}`, fam, table, chain, strings.Join(exprs, ",")))
	return n
}

func (n *nftJSON) String() string {
	return `{"nftables":[{"metainfo":{"version":"1.0.9","release_name":"Old Doc Yak #3","json_schema_version":1}}` + strings.Join(append([]string{""}, n.items...), ",") + `]}`
}

func tcpDport(op, right string) string {
	return fmt.Sprintf(`{"match":{"op":%q,"left":{"payload":{"protocol":"tcp","field":"dport"}},"right":%s}}`, op, right)
}

const (
	drop    = `{"drop":null}`
	accept  = `{"accept":null}`
	counter = `{"counter":{"packets":1,"bytes":60}}`
	l4tcp   = `{"match":{"op":"==","left":{"meta":{"key":"l4proto"}},"right":"tcp"}}`
	udp53   = `{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":53}}`
	saddr   = `{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"203.0.113.9"}}`
	limit   = `{"limit":{"rate":10,"burst":5,"per":"second"}}`
)

func judge(t *testing.T, n *nftJSON) bool {
	t.Helper()
	return found(t, n) != ""
}

// testNode is the node of these tests: its two addresses and the loopback net, as the agent
// reads them off the host, and the hub on its default port.
func testNode() Node {
	return Node{Addrs: []netip.Prefix{
		netip.MustParsePrefix("198.51.100.5/32"), netip.MustParsePrefix("198.51.100.6/32"),
		netip.MustParsePrefix("127.0.0.0/8"),
	}, HubPort: 9443}
}

func found(t *testing.T, n *nftJSON) string {
	t.Helper()
	f, err := JudgeRuleset([]byte(n.String()), "inet", "ctrlz_agent", testNode())
	if err != nil {
		t.Fatalf("the ruleset did not parse: %v: %s", err, n)
	}
	return f
}

func TestHostFilter(t *testing.T) {
	cases := []struct {
		name string
		n    *nftJSON
		bad  bool
	}{
		{"an empty ruleset", &nftJSON{}, false},
		{"the agent's own table may drop and limit", (&nftJSON{}).
			chain("inet", "ctrlz_agent", "input", "input", "drop").
			rule("inet", "ctrlz_agent", "input", limit, drop), false},
		{"another family's table of the same name is not the agent's", (&nftJSON{}).
			chain("ip", "ctrlz_agent", "input", "input", "accept").
			rule("ip", "ctrlz_agent", "input", udp53, drop), true},
		{"a base chain with policy drop at input", (&nftJSON{}).chain("ip", "filter", "INPUT", "input", "drop"), true},
		{"policy drop at prerouting", (&nftJSON{}).chain("ip", "raw", "pre", "prerouting", "drop"), true},
		{"policy drop at output", (&nftJSON{}).chain("ip", "filter", "OUTPUT", "output", "drop"), true},
		{"policy drop at ingress of a netdev table", (&nftJSON{}).chain("netdev", "t", "c", "ingress", "drop"), true},
		{"policy drop at forward is not the node's traffic", (&nftJSON{}).chain("ip", "filter", "FORWARD", "forward", "drop"), false},
		{"policy accept and no rule", (&nftJSON{}).chain("ip", "filter", "INPUT", "input", "accept"), false},
		{"a drop of one unused TCP port", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", l4tcp, tcpDport("==", "2222"), counter, drop), false},
		{"a reject of an unused TCP port set", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", tcpDport("==", `{"set":[22,3306,{"range":[5000,5100]}]}`), `{"reject":{"type":"tcp reset"}}`), false},
		{"a drop of TCP 853", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", tcpDport("==", "853"), drop), true},
		{"a drop of TCP 53", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", tcpDport("==", "53"), drop), true},
		{"a set that holds one product port", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", tcpDport("in", `{"set":[22,443]}`), drop), true},
		{"a range over a product port", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", tcpDport("==", `{"range":[400,500]}`), drop), true},
		{"a range over the Xray loopback ports", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", tcpDport("==", `{"range":[20100,20110]}`), drop), true},
		{"not-equal covers every other port, product ports included", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", tcpDport("!=", "22"), drop), true},
		{"a named set cannot be judged", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", tcpDport("==", `"@blocked"`), drop), true},
		{"a limit on UDP 53", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", udp53, limit, accept), true},
		{"a limit of an unused TCP port", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", tcpDport("==", "22"), limit, accept), false},
		{"a meter (a set statement holding a limit)", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", udp53, `{"set":{"op":"add","elem":{"payload":{"protocol":"ip","field":"saddr"}},"stmt":[{"limit":{"rate":5,"per":"second"}}],"set":"@m"}}`), true},
		{"a queue", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", `{"queue":{"num":1}}`), true},
		{"a quota", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", `{"quota":{"val":100,"val_unit":"mbytes"}}`, drop), true},
		{"a drop of one source address", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", saddr, drop), true},
		{"a drop of all TCP is not a rule about unused ports", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", l4tcp, drop), true},
		{"an unconditional drop", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", drop), true},
		{"only accepts and counters", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", counter, accept), false},
		{"a drop in a chain no base chain reaches", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			chain("ip", "filter", "orphan", "", "").
			rule("ip", "filter", "orphan", drop), false},
		{"a drop in a chain a jump reaches", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			chain("ip", "filter", "ufw-before", "", "").
			rule("ip", "filter", "INPUT", `{"jump":{"target":"ufw-before"}}`).
			rule("ip", "filter", "ufw-before", udp53, drop), true},
		{"a goto reaches too", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			chain("ip", "filter", "x", "", "").
			rule("ip", "filter", "INPUT", `{"goto":{"target":"x"}}`).
			rule("ip", "filter", "x", drop), true},
		{"a jump taken only for an unused port scopes what it reaches", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			chain("ip", "filter", "ssh", "", "").
			rule("ip", "filter", "INPUT", tcpDport("==", "22"), `{"jump":{"target":"ssh"}}`).
			rule("ip", "filter", "ssh", saddr, drop), false},
		{"a rule that is itself only unused ports stays fine below a jump for a product port", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			chain("ip", "filter", "dot", "", "").
			rule("ip", "filter", "INPUT", tcpDport("==", "853"), `{"jump":{"target":"dot"}}`).
			rule("ip", "filter", "dot", tcpDport("==", "22"), drop), false}, // the inner rule is itself only unused ports
		{"a jump taken for a product port reaches a rule that is not port-only", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			chain("ip", "filter", "dot", "", "").
			rule("ip", "filter", "INPUT", tcpDport("==", "853"), `{"jump":{"target":"dot"}}`).
			rule("ip", "filter", "dot", saddr, drop), true},
		{"a cycle of jumps ends", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			chain("ip", "filter", "a", "", "").
			chain("ip", "filter", "b", "", "").
			rule("ip", "filter", "INPUT", `{"jump":{"target":"a"}}`).
			rule("ip", "filter", "a", `{"jump":{"target":"b"}}`).
			rule("ip", "filter", "b", `{"jump":{"target":"a"}}`), false},
		{"a jump to a chain that is not there", (&nftJSON{}).
			chain("ip", "filter", "INPUT", "input", "accept").
			rule("ip", "filter", "INPUT", `{"jump":{"target":"gone"}}`), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := judge(t, c.n); got != c.bad {
				t.Errorf("bad = %v, want %v\n%s", got, c.bad, c.n)
			}
		})
	}
}

// What the check names goes to the journal: the place and the kind of the statement, and no
// port or address of the rule. Mutations caught: the rule's text or the source address in the
// line, the chain that holds the rule replaced by its base chain, and an empty name.
func TestHostFilterNamesThePlaceAndNothingElse(t *testing.T) {
	n := (&nftJSON{}).
		chain("ip", "filter", "INPUT", "input", "accept").
		chain("ip", "filter", "mine", "", "").
		rule("ip", "filter", "INPUT", `{"jump":{"target":"mine"}}`).
		rule("ip", "filter", "mine", saddr, drop)
	if got, want := found(t, n), "table ip filter chain mine at hook input: drop"; got != want {
		t.Errorf("found %q, want %q", got, want)
	}
}

type fakeRun struct {
	out  string
	err  error
	args []string
}

func (f *fakeRun) Run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	f.args = append([]string{name}, args...)
	return []byte(f.out), f.err
}

func TestHostFilterReadsTheRulesetOnce(t *testing.T) {
	n := (&nftJSON{}).chain("ip", "filter", "INPUT", "input", "drop")
	r := &fakeRun{out: n.String()}
	f, err := HostFilter(context.Background(), r, "inet", "ctrlz_agent", Node{})
	if f == "" || err != nil {
		t.Errorf("found=%q err=%v", f, err)
	}
	if strings.Join(r.args, " ") != "nft -j -t list ruleset" {
		t.Errorf("ran %q", r.args)
	}
}

// A host with a large ruleset is still judged: the read has a bound of its own, far above the
// 1 MiB of other commands. The fake holds a reply to the bound it is asked with, as the real
// runner does. Mutations caught: the call going back to Run (unknown here), and a bound that
// is not raised above sysx.MaxOutput; past maxRuleset the answer is unknown and not "clean".
func TestHostFilterReadsARulesetOverTheCommandCap(t *testing.T) {
	n := (&nftJSON{}).chain("ip", "filter", "INPUT", "input", "accept")
	for range 12_000 {
		n.rule("ip", "filter", "INPUT", saddr, counter, accept)
	}
	n.rule("ip", "filter", "INPUT", udp53, drop)
	out := []byte(n.String())
	if len(out) <= sysx.MaxOutput {
		t.Fatalf("the ruleset of the test is %d bytes, not over the command cap", len(out))
	}
	r := &fake.Runner{Reply: func(fake.Call) ([]byte, error) { return out, nil }}
	if f, err := HostFilter(context.Background(), r, "inet", "ctrlz_agent", Node{}); f == "" || err != nil {
		t.Errorf("found=%q err=%v for a %d byte ruleset", f, err, len(out))
	}
	// Spaces are no part of the JSON: the same ruleset, padded past the bound of this call.
	long := append(append([]byte(nil), out...), bytes.Repeat([]byte{' '}, maxRuleset)...)
	r = &fake.Runner{Reply: func(fake.Call) ([]byte, error) { return long, nil }}
	if f, err := HostFilter(context.Background(), r, "inet", "ctrlz_agent", Node{}); f != "" || err == nil {
		t.Errorf("found=%q err=%v for a ruleset over the bound", f, err)
	}
}

// A busy or missing nft, or an answer that is not the JSON, is not evidence: the caller keeps
// the fault as it was.
func TestHostFilterUnknownWhenTheKernelCannotBeAsked(t *testing.T) {
	for name, r := range map[string]*fakeRun{
		"a failing nft":      {err: errors.New("exit 1")},
		"text, not JSON":     {out: "table ip filter {"},
		"JSON of no ruleset": {out: `{"other":1}`},
		"an empty answer":    {out: ""},
	} {
		t.Run(name, func(t *testing.T) {
			if f, err := HostFilter(context.Background(), r, "inet", "ctrlz_agent", Node{}); f != "" || err == nil {
				t.Errorf("found=%q err=%v", f, err)
			}
		})
	}
}
