package hostcheck

import (
	"os"
	"regexp"
	"strconv"
	"testing"
)

// The range that counts without a read of the host is the one the install sets. Mutation
// caught: the sysctl file and the check moved apart.
func TestTheEphemeralRangeIsTheInstalledOne(t *testing.T) {
	raw, err := os.ReadFile("../../../packaging/sysctl/60-ctrlz.conf")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^net\.ipv4\.ip_local_port_range\s*=\s*(\d+)\s+(\d+)\s*$`).FindSubmatch(raw)
	if m == nil {
		t.Fatal("the sysctl file sets no ip_local_port_range")
	}
	if string(m[1]) != strconv.Itoa(ephemeralLo) || string(m[2]) != strconv.Itoa(ephemeralHi) {
		t.Errorf("the check counts %d-%d, the install sets %s-%s", ephemeralLo, ephemeralHi, m[1], m[2])
	}
}

// A host that runs with another range than the install's (the sysctl file not applied) gets its
// replies there. Mutation caught: the range read from the host left out of the judgement.
func TestTheLiveEphemeralRangeCounts(t *testing.T) {
	n := (&nftJSON{}).chain("ip", "filter", "INPUT", "input", "accept").
		rule("ip", "filter", "INPUT", payload("udp", "dport", "50000"), drop)
	for live, bad := range map[PortRange]bool{{}: false, {32768, 60999}: true} {
		node := testNode()
		node.Ephemeral = live
		f, err := JudgeRuleset([]byte(n.String()), "inet", "ctrlz_agent", node)
		if err != nil || (f != "") != bad {
			t.Errorf("live range %v: found=%q err=%v, want bad = %v", live, f, err, bad)
		}
	}
}

// An exit or an upstream may listen on any port. Mutation caught: Node.Called left out of the
// ports of the output hook.
func TestTheCalledPortsCountAtOutput(t *testing.T) {
	n := (&nftJSON{}).chain("ip", "filter", "OUTPUT", "output", "accept").
		rule("ip", "filter", "OUTPUT", payload("udp", "dport", `{"set":[1900,2408]}`), drop)
	for called, bad := range map[PortRange]bool{{}: false, {2408, 2408}: true, {2000, 3000}: true} {
		node := testNode()
		node.Called = []PortRange{called}
		f, err := JudgeRuleset([]byte(n.String()), "inet", "ctrlz_agent", node)
		if err != nil || (f != "") != bad {
			t.Errorf("called %v: found=%q err=%v, want bad = %v", called, f, err, bad)
		}
	}
}
