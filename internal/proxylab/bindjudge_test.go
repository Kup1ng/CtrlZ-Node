package proxylab

import (
	"net/netip"
	"strings"
	"testing"
)

// The judge of the case bind on broken input. The case runs only on a lab's host; a judge that
// passes everything would make it green there for nothing.

// Mutations it catches: judgeMove that accepts a round in which neither address answered
// everything, that does not look at the last round, or that accepts no rounds at all.
func TestTheBindJudgeSeesAnOldAddressClosedTooEarly(t *testing.T) {
	all := reachDNS
	clean := []bindRound{{all, 0}, {all, all}, {0, all}}
	if got := judgeMove(clean, all); len(got) != 0 {
		t.Fatalf("a clean move is judged broken: %v", got)
	}
	for name, rounds := range map[string][]bindRound{
		"the old closed before the new was up": {{all, 0}, {0, 0}, {0, all}},
		"the old lost one transport too early": {{all, 0}, {all &^ reachDoQ, all &^ reachDoH3}, {0, all}},
		"the old still answers at the end":     {{all, 0}, {all, all}},
		"the new lacks a transport at the end": {{all, 0}, {all, all &^ reachDoH3}},
		"nothing was probed":                   nil,
	} {
		if len(judgeMove(rounds, all)) == 0 {
			t.Errorf("%s: passed", name)
		}
	}
	if got := judgeMove([]bindRound{{reachProxy, 0}, {reachProxy, reachProxy}, {0, reachProxy}}, reachProxy); len(got) != 0 {
		t.Errorf("a clean move of the proxy is judged broken: %v", got)
	}
	if got := judgeMove([]bindRound{{0, 0}, {0, reachProxy}}, reachProxy); len(got) == 0 {
		t.Error("a proxy that answered on neither address passed")
	}
}

// Mutations it catches: judgeTaken that accepts an old address that stopped serving, a new address
// that served in full past a taken port, or too few rounds to say anything.
func TestTheBindJudgeSeesATakenPort(t *testing.T) {
	all := reachDNS
	if got := judgeTaken([]bindRound{{all, 0}, {all, 0}, {all, reachUDP}}, all); len(got) != 0 {
		t.Fatalf("an old address that went on serving is judged broken: %v", got)
	}
	for name, rounds := range map[string][]bindRound{
		"the old lost a transport": {{all, 0}, {all &^ reachTCP, 0}, {all, 0}},
		"the new served in full":   {{all, 0}, {all, all}, {all, 0}},
		"two rounds only":          {{all, 0}, {all, 0}},
	} {
		if len(judgeTaken(rounds, all)) == 0 {
			t.Errorf("%s: passed", name)
		}
	}
}

// nftListing is the agent's table as `nft -j` prints it, cut to the rules the judge reads. The
// deny list holds a prefix, a range and a single address, the three forms of a set.
func nftListing(in, out, deny string) []byte {
	rule := func(chain, field, right, verdict string) string {
		return `{"rule":{"family":"inet","table":"ctrlz_agent","chain":"` + chain + `","expr":[` +
			`{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"` + field + `"}},"right":` + right + `}},` +
			`{"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":53}},` +
			`{"` + verdict + `":null}]}}`
	}
	rules := []string{`{"metainfo":{"json_schema_version":1}}`, `{"chain":{"name":"raw_in"}}`}
	for _, a := range strings.Fields(in) {
		rules = append(rules, rule("raw_in", "daddr", `"`+a+`"`, "notrack"))
	}
	for _, a := range strings.Fields(out) {
		rules = append(rules, rule("raw_out", "saddr", `"`+a+`"`, "notrack"))
	}
	if deny != "" {
		rules = append(rules, `{"rule":{"chain":"xray_out","expr":[{"match":{"op":"==","left":{"meta":{"key":"skuid"}},"right":997}},`+
			`{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":{"set":[{"prefix":{"addr":"10.0.0.0","len":8}},`+deny+`]}}},{"drop":null}]}}`)
	}
	rules = append(rules, `{"rule":{"chain":"time_out","expr":[{"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"daddr"}},"right":"11.92.0.10"}},{"drop":null}]}}`)
	return []byte(`{"nftables":[` + strings.Join(rules, ",") + `]}`)
}

// Mutations it catches: judgeBoth or judgeOnly that looks at one chain only, readNFT that reads a
// set's range or prefix as nothing (so that a kept address reads as gone), or that accepts a
// listing with no rules.
func TestTheBindJudgeReadsTheTableOfAMove(t *testing.T) {
	old, now := netip.MustParseAddr("11.90.1.2"), netip.MustParseAddr("11.90.1.21")
	read := func(in, out, deny string) nftAddrs {
		t.Helper()
		n, err := readNFT(nftListing(in, out, deny))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	both := read("11.90.1.2 11.90.1.21", "11.90.1.2 11.90.1.21", `{"range":["11.90.1.1","11.90.1.2"]},"11.90.1.21"`)
	only := read("11.90.1.21", "11.90.1.21", `{"range":["11.90.1.0","11.90.1.1"]},{"prefix":{"addr":"11.90.1.20","len":30}}`)
	if got := both.judgeBoth(old, now); len(got) != 0 {
		t.Errorf("a table that names both is judged broken: %v", got)
	}
	if got := only.judgeOnly(old, now); len(got) != 0 {
		t.Errorf("a table that names only the new is judged broken: %v", got)
	}
	if len(both.judgeOnly(old, now)) == 0 {
		t.Error("a table that still names the old address passed as naming only the new one")
	}
	if len(only.judgeBoth(old, now)) == 0 {
		t.Error("a table that forgot the old address passed as naming both")
	}
	for name, n := range map[string]nftAddrs{
		"no notrack on the way out": read("11.90.1.2 11.90.1.21", "11.90.1.2", `"11.90.1.2","11.90.1.21"`),
		"no notrack on the way in":  read("11.90.1.21", "11.90.1.2 11.90.1.21", `"11.90.1.2","11.90.1.21"`),
		"the deny list lacks one":   read("11.90.1.2 11.90.1.21", "11.90.1.2 11.90.1.21", `"11.90.1.21"`),
	} {
		if len(n.judgeBoth(old, now)) == 0 {
			t.Errorf("%s: passed", name)
		}
	}
	// A range of the deny list alone still names the address: nothing else does here.
	kept := read("11.90.1.21", "11.90.1.21", `{"range":["11.90.1.2","11.90.1.3"]},"11.90.1.21"`)
	if len(kept.judgeOnly(old, now)) == 0 {
		t.Error("an old address inside a range passed as gone")
	}
	for name, b := range map[string][]byte{
		"no rules":            []byte(`{"nftables":[{"metainfo":{}}]}`),
		"no JSON":             []byte(`table inet ctrlz_agent {}`),
		"no deny list":        nftListing("11.90.1.1", "11.90.1.1", ""),
		"an unknown operand":  nftListing("11.90.1.1", "11.90.1.1", `{"map":1}`),
		"no notrack on input": nftListing("", "11.90.1.1", `"11.90.1.1"`),
	} {
		if _, err := readNFT(b); err == nil {
			t.Errorf("%s: read as the agent's table", name)
		}
	}
}

// Mutations it catches: cidrsOf that reads no prefix below a map or a list, or that passes a file
// with none; boundTo that matches an address by the start of its text (.1 against .11) or reads the
// peer's column.
func TestTheBindJudgeReadsSlotsAndSockets(t *testing.T) {
	spans, err := cidrsOf([]byte(`{"outbounds":[{"settings":{"finalRules":[{"ip":["11.90.1.20/30","0.0.0.0/8"]}]}}]}`))
	if err != nil || !covers(spans, netip.MustParseAddr("11.90.1.21")) || covers(spans, netip.MustParseAddr("11.90.1.2")) {
		t.Errorf("the prefixes of a slot's file: %v %v", spans, err)
	}
	if _, err := cidrsOf([]byte(`{"log":{}}`)); err == nil {
		t.Error("a file with no prefix passed")
	}
	ss := "udp UNCONN 0 0 11.90.1.1:53 0.0.0.0:*\n" +
		"tcp LISTEN 0 4096 11.90.1.11:443 0.0.0.0:*\n" +
		"tcp LISTEN 0 4096 0.0.0.0:22 11.90.1.2:*\n" +
		"tcp LISTEN 0 4096 [::ffff:11.90.1.21]:443 [::]:*\n"
	for a, want := range map[string]int{"11.90.1.1": 1, "11.90.1.2": 0, "11.90.1.11": 1, "11.90.1.21": 1} {
		if got := boundTo(ss, netip.MustParseAddr(a)); len(got) != want {
			t.Errorf("sockets of %s: %v, want %d", a, got, want)
		}
	}
}
