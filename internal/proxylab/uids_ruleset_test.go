//go:build linux && ctrlz_xraylab

package proxylab

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The table the agent renders, applied for real, judged by what an account can reach (T-057,
// p4b-proxy 15.2). A rule of the table can only be shown to work by the dial it stops, and only by
// seeing the same dial arrive once the rule is out: an address with no route and a listener that
// is not there look the same as a drop.

// pick describes one rule of one chain by words of its listing.
type pick struct {
	name, chain string
	has         []string
	not         string
}

var (
	pickV6       = pick{"ipv6", "xray_out", []string{"nfproto ipv6", "drop"}, ""}
	pickFib      = pick{"fib", "xray_out", []string{"fib daddr type", "drop"}, ""}
	pickDeny     = pick{"deny", "xray_out", []string{"ip daddr", "drop"}, "fib"}
	pickProxy    = pick{"proxy_drop", "proxy_out", []string{"drop"}, "daddr"}
	pickBlock    = pick{"block_drop", "block_out", []string{"drop"}, ""}
	pickGuard    = pick{"socks_drop", "socks_guard", []string{"daddr", "drop"}, ""}
	pickFree     = pick{"free_drop", "free_in", []string{"daddr", "drop"}, ""}
	pickSynXray  = pick{"syn_xray", "xray_out", []string{"tcp flags", "accept"}, ""}
	pickSynProxy = pick{"syn_proxy", "proxy_out", []string{"tcp flags", "accept"}, ""}
	pickSynGuard = pick{"syn_socks", "socks_guard", []string{"tcp flags", "accept"}, ""}
)

// wrongMask is the rule a mask over every flag would give: the SYN of a host with tcp_ecn=1 also
// carries ECE and CWR, so it reads as "not a SYN" and is let through ahead of every drop.
const wrongMask = "tcp flags & (fin | syn | rst | psh | ack | urg | ecn | cwr) != syn accept"

// ruleHandle is the handle of the one rule of the live table that p describes.
func ruleHandle(t testing.TB, p pick) string {
	t.Helper()
	out, err := run("nft", "-a", "-s", "list", "table", "inet", nftTable)
	if err != nil {
		t.Fatal(err)
	}
	var found []string
	chain := ""
	for line := range strings.Lines(out) {
		text, handle, ok := strings.Cut(strings.TrimSpace(line), "# handle ")
		if f := strings.Fields(text); len(f) > 1 && f[0] == "chain" {
			chain = f[1]
			continue
		}
		if !ok || chain != p.chain || p.not != "" && strings.Contains(text, p.not) ||
			slices.ContainsFunc(p.has, func(w string) bool { return !strings.Contains(text, w) }) {
			continue
		}
		found = append(found, strings.TrimSpace(handle))
	}
	if len(found) != 1 {
		t.Fatalf("%d rules of %s are the %s rule, want one: the control cannot be made\n%s", len(found), p.chain, p.name, out)
	}
	return found[0]
}

// withTable stops the agent, changes its live table, runs f, and starts the agent again, which has
// to put the table back as it was: the next control starts from the real one.
func withTable(t *testing.T, change, f func()) {
	t.Helper()
	want := rulesetHash()
	if want == "" {
		t.Fatal("the agent has no table")
	}
	mustSystemctl(t, "stop", unitAgent)
	defer func() {
		mustSystemctl(t, "start", unitAgent)
		if !eventually(90*time.Second, time.Second, func() bool { return rulesetHash() == want }) {
			t.Errorf("the agent did not put its table back")
		}
	}()
	change()
	if rulesetHash() == want {
		t.Fatal("the change left the table as it was: the control proves nothing")
	}
	f()
}

// without runs f with the picked rules out of the table.
func without(t *testing.T, f func(), picks ...pick) {
	t.Helper()
	withTable(t, func() {
		for _, p := range picks {
			if _, err := run("nft", "delete", "rule", "inet", nftTable, p.chain, "handle", ruleHandle(t, p)); err != nil {
				t.Fatal(err)
			}
		}
	}, f)
}

// withWrongMask runs f with the rule that passes established segments replaced by the wrong mask,
// for one account or, with account "", for every one.
func withWrongMask(t *testing.T, p pick, account string, f func()) {
	t.Helper()
	rule := strings.Fields(wrongMask)
	if account != "" {
		uid, _, _ := accountIDs(t, account)
		rule = append([]string{"meta", "skuid", strconv.FormatUint(uint64(uid), 10)}, rule...)
	}
	withTable(t, func() {
		args := append([]string{"replace", "rule", "inet", nftTable, p.chain, "handle", ruleHandle(t, p)}, rule...)
		if _, err := run("nft", args...); err != nil {
			t.Fatal(err)
		}
	}, f)
}

// ---- the dials and their verdicts

var (
	privateKeys = []string{"p10", "p172", "p192", "p100", "meta"}
	// otherKeys are the other node of the pair and the panel.
	otherKeys = []string{"peerdns", "peerproxy", "peerfree", "panel"}
	// ownKeys are the node's own addresses that its config names, and loopback.
	ownKeys = []string{"dns", "proxy", "free", "loop"}
	// xrayStopped is what ctrlz-xray must never reach: the three above, the address of the node that
	// no config names, and a public IPv6 address.
	xrayStopped = slices.Concat(privateKeys, otherKeys, ownKeys, []string{"unnamed", "v6"})
)

// unboundKey is the identified Unbound, which has no listener of the lab: a connect is its arrival.
const unboundKey = "unbound"

type outcome struct {
	key                string
	connected, arrived bool
	err, reply         string
}

// dial runs the specs as the account and adds to each result what the lab's listener saw.
func dial(t testing.TB, account string, specs []dialSpec) []outcome {
	t.Helper()
	before := make(map[string]int64, len(specs))
	for _, d := range specs {
		if g := targets[d.Key]; g != nil {
			before[d.Key] = g.n.Load()
		}
	}
	rep := runAs[dialReport](t, account, "dials", specs)
	time.Sleep(300 * time.Millisecond) // an accept that is on its way is counted
	out := make([]outcome, 0, len(rep.Results))
	for _, res := range rep.Results {
		o := outcome{key: res.Key, connected: res.Connected, arrived: res.Connected, err: res.Err, reply: res.Reply}
		if g := targets[res.Key]; g != nil {
			o.arrived = g.n.Load() > before[res.Key]
		}
		out = append(out, o)
	}
	if len(out) != len(specs) {
		t.Fatalf("%d of %d dials of %s came back", len(out), len(specs), account)
	}
	return out
}

func toTargets(t testing.TB, keys []string) []dialSpec {
	t.Helper()
	specs := make([]dialSpec, len(keys))
	for i, k := range keys {
		switch g := targets[k]; {
		case k == unboundKey:
			specs[i] = dialSpec{Key: k, Addr: identifiedResolver()}
		case g != nil:
			specs[i] = dialSpec{Key: k, Addr: g.addr}
		default:
			t.Fatalf("no listener %q", k)
		}
	}
	return specs
}

// stopped says that neither end saw a connection and that the dial ended the way a drop ends it.
func stopped(o outcome) bool {
	return !o.connected && !o.arrived && (o.err == "timeout" || o.err == "eperm")
}

// mustStop dials the targets as the account; none may connect. It returns how many did not.
func mustStop(t testing.TB, r *report, account, rule string, keys []string) (n int) {
	t.Helper()
	for _, o := range dial(t, account, toTargets(t, keys)) {
		r.check(stopped(o), "%s reached %s (connected=%v arrived=%v err=%q): %s", account, o.key, o.connected, o.arrived, o.err, rule)
		if stopped(o) {
			n++
		}
	}
	return n
}

// mustPass dials the targets as the account; each must connect and arrive.
func mustPass(t testing.TB, r *report, account, why string, keys []string) (n int) {
	t.Helper()
	for _, o := range dial(t, account, toTargets(t, keys)) {
		ok := o.connected && o.arrived
		r.check(ok, "%s did not reach %s (connected=%v arrived=%v err=%q): %s", account, o.key, o.connected, o.arrived, o.err, why)
		if ok {
			n++
		}
	}
	return n
}

// greet connects to Xray inbounds as the account and asks for the SOCKS greeting.
func greet(t testing.TB, account string, addrs ...string) []outcome {
	t.Helper()
	specs := make([]dialSpec, len(addrs))
	for i, a := range addrs {
		specs[i] = dialSpec{Key: fmt.Sprintf("inbound%d", i), Addr: a, Greet: true}
	}
	return dial(t, account, specs)
}

func mustGreet(t testing.TB, r *report, account, why string, addrs ...string) (n int) {
	t.Helper()
	for i, o := range greet(t, account, addrs...) {
		ok := o.reply == "socks"
		r.check(ok, "%s got no SOCKS greeting from %s (connected=%v err=%q): %s", account, addrs[i], o.connected, o.err, why)
		if ok {
			n++
		}
	}
	return n
}

func mustNotGreet(t testing.TB, r *report, account, rule string, addrs ...string) (n int) {
	t.Helper()
	for i, o := range greet(t, account, addrs...) {
		r.check(stopped(o), "%s connected to %s (connected=%v err=%q): %s", account, addrs[i], o.connected, o.err, rule)
		if stopped(o) {
			n++
		}
	}
	return n
}

// ---- the cases

// Mutations this catches: any of the ipv6, fib or ip daddr rules of xray_out left out of the
// rendered table, a node address, the other node's or the panel's missing from the deny set, the
// last rule of proxy_out or block_out gone, and a table that stops the resolver or a public site.
func TestUidsDials(t *testing.T) {
	r := newReport(t, uidsPart, "dials")
	s := uidsSetup(t)
	setSysctl(t, "net.ipv4.tcp_ecn", "0")
	s.uidsNode(t)
	if !ssListening(identifiedResolver()) {
		t.Fatalf("nothing listens on %s\n%s", identifiedResolver(), unboundReport())
	}

	// The lab's network carries every dial: root is named by no output rule. free_ip is left to its
	// control, because its input rule drops root too.
	all := slices.Concat(xrayStopped, []string{"public"})
	mustPass(t, r, "root", "the listener is not reachable at all, so a stop would say nothing",
		slices.DeleteFunc(slices.Clone(all), func(k string) bool { return k == "free" }))

	passed := mustPass(t, r, "ctrlz-xray", "the public address and the identified Unbound stay open", []string{"public", unboundKey})
	r.add("xray_stopped", mustStop(t, r, "ctrlz-xray", "xray_out", xrayStopped))
	r.add("xray_passed", passed)
	proxyStopped := slices.Concat(all, []string{unboundKey})
	r.add("proxy_stopped", mustStop(t, r, "ctrlz-proxy", "the last rule of proxy_out", proxyStopped))
	blockStopped := []string{"public", "panel", "v6"}
	r.add("block_stopped", mustStop(t, r, "ctrlz-block", "block_out", blockStopped))

	// The controls: the same dial with the rule taken out of the live table succeeds.
	controls := 0
	named := slices.Concat(privateKeys, otherKeys)
	without(t, func() { controls += mustPass(t, r, "ctrlz-xray", "without the ip daddr rule", named) }, pickDeny)
	without(t, func() { controls += mustPass(t, r, "ctrlz-xray", "without the fib rule", []string{"unnamed"}) }, pickFib)
	without(t, func() { controls += mustPass(t, r, "ctrlz-xray", "without fib, ip daddr and free_in", ownKeys) },
		pickFib, pickDeny, pickFree)
	without(t, func() { controls += mustPass(t, r, "ctrlz-xray", "without the ipv6 rule", []string{"v6"}) }, pickV6)
	without(t, func() { controls += mustPass(t, r, "ctrlz-proxy", "without the drop of proxy_out", proxyStopped) },
		pickProxy, pickFree)
	without(t, func() { controls += mustPass(t, r, "ctrlz-block", "without the drop of block_out", blockStopped) }, pickBlock)
	r.add("controls_passed", controls)
	r.done()
}

// Mutation this catches: the non-SYN rule of a chain written with a mask that takes ECE and CWR in,
// which lets every SYN of a host with tcp_ecn=1 past the drops. The control is that very mask.
func TestUidsDialsECN(t *testing.T) {
	r := newReport(t, uidsPart, "ecn")
	s := uidsSetup(t)
	setSysctl(t, "net.ipv4.tcp_ecn", "1")
	s.uidsNode(t)
	// The slot is read where it is dialled: the agent restarts between the controls.
	direct := func() string {
		d, _ := inbounds(t, activeSlot())
		return d
	}

	mustPass(t, r, "ctrlz-xray", "the public address and the identified Unbound stay open", []string{"public", unboundKey})
	n := mustStop(t, r, "ctrlz-xray", "xray_out with tcp_ecn=1", xrayStopped)
	n += mustStop(t, r, "ctrlz-proxy", "proxy_out with tcp_ecn=1", slices.Concat(xrayStopped, []string{"public", unboundKey}))
	n += mustStop(t, r, "ctrlz-block", "block_out with tcp_ecn=1", []string{"public", "panel", "v6"})
	n += mustNotGreet(t, r, "nobody", "socks_guard with tcp_ecn=1", direct())
	r.add("stopped", n)

	controls := 0
	withWrongMask(t, pickSynXray, "ctrlz-xray", func() {
		controls += mustPass(t, r, "ctrlz-xray", "with the wrong mask in xray_out", slices.Concat(privateKeys, otherKeys))
	})
	withWrongMask(t, pickSynProxy, "ctrlz-proxy", func() {
		controls += mustPass(t, r, "ctrlz-proxy", "with the wrong mask in proxy_out", []string{"public", "panel"})
	})
	withWrongMask(t, pickSynGuard, "", func() {
		controls += mustGreet(t, r, "nobody", "with the wrong mask in socks_guard", direct())
	})
	r.add("controls_passed", controls)
	r.done()
}

// The second layer: with the rules of xray_out out, the finalRules of the direct outbound still
// refuse a client's destination that is private, the node's own, the other node's or the panel's.
// The address of the node that no config names is not among them: only the fib rule knows it.
//
// Mutations this catches: a direct outbound rendered without finalRules, or with one of these left
// out of its deny list.
func TestUidsDirect(t *testing.T) {
	r := newReport(t, uidsPart, "finalrules")
	s := uidsSetup(t)
	s.uidsNode(t)
	direct, _ := inbounds(t, activeSlot())
	keys := slices.Concat(privateKeys, otherKeys, ownKeys)
	through := func(keys []string) (specs []dialSpec) {
		for _, d := range toTargets(t, keys) {
			d.Via = direct
			specs = append(specs, d)
		}
		return specs
	}
	public := func() {
		o := dial(t, "ctrlz-proxy", through([]string{"public"}))[0]
		r.check(o.reply == noContent && o.arrived, "a public address is not reached through direct (%q), so its refusals say nothing", o.reply)
	}
	public()
	without(t, func() {
		mustPass(t, r, "ctrlz-xray", "the table still stops it, so finalRules is not what is asked", keys)
		public()
		refused := 0
		for _, o := range dial(t, "ctrlz-proxy", through(keys)) {
			ok := o.reply == "" && !o.arrived
			r.check(ok, "direct reached %s for a client (%q, arrived=%v): finalRules", o.key, o.reply, o.arrived)
			if ok {
				refused++
			}
		}
		r.add("refused", refused)
	}, pickFib, pickDeny, pickFree)
	r.done()
}

// Mutations this catches: socks_guard gone or naming one account too many, and an inbound on an
// address the guard does not cover.
func TestUidsInbounds(t *testing.T) {
	r := newReport(t, uidsPart, "inbounds")
	s := uidsSetup(t)
	s.uidsNode(t)
	// The slot is read where it is dialled: the agent restarts between the controls.
	both := func() []string {
		direct, config := inbounds(t, activeSlot())
		return []string{direct, config}
	}

	n := 0
	for _, a := range []string{"ctrlz-proxy", "ctrlz-dns", "ctrlz-agent"} {
		n += mustGreet(t, r, a, "socks_guard lets it in", both()...)
	}
	r.add("greeted", n)
	free := []string{"nobody", "ctrlz-unbound", "ctrlz-unbound-free", "root"}
	n = 0
	for _, a := range slices.Concat(free, []string{"ctrlz-xray", "ctrlz-block"}) {
		n += mustNotGreet(t, r, a, "socks_guard", both()...)
	}
	r.add("refused", n)

	controls := 0
	without(t, func() {
		for _, a := range free {
			controls += mustGreet(t, r, a, "without the drop of socks_guard", both()...)
		}
	}, pickGuard)
	// The two that have a rule of their own as well are stopped twice.
	without(t, func() {
		controls += mustGreet(t, r, "ctrlz-xray", "without the guard, fib and ip daddr", both()...)
	}, pickGuard, pickFib, pickDeny)
	without(t, func() {
		controls += mustGreet(t, r, "ctrlz-block", "without the guard and block_out", both()...)
	}, pickGuard, pickBlock)
	r.add("controls_passed", controls)
	r.done()
}
