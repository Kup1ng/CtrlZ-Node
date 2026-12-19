package vectors

import (
	"encoding/json"
	"strings"
	"testing"
)

// requiredGroups are the golden vector groups of contract section 15 that
// exist in P0, with the number of cases each must keep. The minimum is the
// count when the group was last reviewed, so removing a case shows up here and
// in the diff of this file, not only in a rehashed CHECKSUMS.
//
// Every group of section 15 is written (the pair-table-apply group with the P4 gate,
// T-541; xray, sharelink and grants with P4b B1). When one is added its group is
// added to this list in the same change; until then a file of that name is an
// unlisted file and fails TestGroupFilesAreTheListedOnes.
var requiredGroups = map[string]int{
	"hash": 17, "names": 59, "identity": 83, "tokens": 54, "precedence": 18, "specificity": 19, "merge": 13,
	"schedule": 15, "client-order": 4, "expiry": 7, "geo-order": 10, "dest-geo": 17, "cname": 13,
	"qtype-matrix": 76, "options": 43, "safe-search": 15, "dnssec": 32, "sysnames": 35, "locations": 9,
	"auto-random": 13, "route": 29, "upload": 8, "blob": 37, "gtable": 28, "quarantine": 14, "no-redirect": 42,
	// P4 W1 (SC 8a.10): the zone package. zone-failover is written by
	// sharedtool failover-vectors and nobody edits it.
	"zone-answer": 65, "zone-failover": 124, "pair-table-validate": 83,
	// P4 gate (T-541, T-545): the node's apply rules, run by a reference model here and
	// by the node's table writer there.
	"pair-table-apply": 30,
	// P4b B1 (SC 14, p4b-proxy 7.2, 7.3): the Xray allow-list and the share link converter.
	"xray": 145, "sharelink": 46, "grants": 40,
	// P6 C0 (p6-catalog 4, 17.3): the CatalogRef a node accepts, and its rewrites.
	"catalog-ref": 37, "rewrites": 27,
	// P6 C0 (p6-catalog 17.3): the merge of a category table against a brute-force map.
	"categories": 17,
	// P5 A2 (p5-analytics 11.3, SC 15): the log reference grammar, the counters batch and its rows, the
	// stack ids, the Domain Test messages, and the sealed spool batch opened with a fixed key.
	// P6 O1 (p6-ops 11.3): the bundle file and the root chain. zonemd comes with shared/rootzone (O8a); acme-value, setup-code and
	// cert-choice of 11.3 come with the packages that build what they test.
	"bundle-archive": 44, "root-chain": 16, "zonemd": 33,
	"decision-ref": 32, "counters-validate": 66, "stack-validate": 12, "domain-test-validate": 61, "spool-seal": 44,
}

// extraGroups are groups the module has that section 15 does not list by name:
// they pin parts of sections 5, 9, 10, 13 and 11 that need their own files.
var extraGroups = map[string]int{
	"locations-sets": 26, "schedule-zones": 6, "traffic-cat": 5, "manifest": 26,
	// P3 (SC 14 and 15): the Apple DNS profile request, its stored form and its identity.
	"appleprofile": 31,
	// P4 W1b: the activity entry of three forms and the free part of a counters batch.
	"telemetry-validate": 108,
	// P4 W1b (D42, T-524): a Redirect for an Iranian name is a Bypass at every stage.
	"iranian-redirect": 26,
}

func caseCount(t *testing.T, name string) int {
	t.Helper()
	g, err := ReadGroup(name)
	if err != nil {
		t.Fatal(err)
	}
	var cases []json.RawMessage
	if err := json.Unmarshal(g.Cases, &cases); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return len(cases)
}

// Section 17 makes "every group exists" part of done. Run iterates whatever is
// embedded, so deleting a group file and rehashing would otherwise leave every
// test green and the coverage gone.
func TestEveryRequiredGroupExists(t *testing.T) {
	have := map[string]bool{}
	for _, n := range Groups() {
		have[n] = true
	}
	for _, list := range []map[string]int{requiredGroups, extraGroups} {
		for name, min := range list {
			if !have[name] {
				t.Errorf("vector group %q is missing", name)
				continue
			}
			if n := caseCount(t, name); n < min {
				t.Errorf("vector group %q has %d cases, at least %d are required", name, n, min)
			}
		}
	}
}

// A group file that is not in either list is a group nobody has said must
// exist; it is listed here when it is added.
func TestGroupFilesAreTheListedOnes(t *testing.T) {
	var unlisted []string
	for _, n := range Groups() {
		_, a := requiredGroups[n]
		_, b := extraGroups[n]
		if !a && !b {
			unlisted = append(unlisted, n)
		}
	}
	if len(unlisted) > 0 {
		t.Errorf("vector groups not in requiredGroups or extraGroups: %s", strings.Join(unlisted, ", "))
	}
	if len(requiredGroups) != 44 {
		t.Errorf("the written groups are 44 (section 15, the no-redirect group of P2, pair-table-apply, xray, sharelink and grants of P4b, catalog-ref, rewrites and categories of P6, decision-ref, counters-validate, stack-validate, domain-test-validate and spool-seal of P5, bundle-archive, root-chain and zonemd of P6); the list has %d", len(requiredGroups))
	}
	for n := range requiredGroups {
		if _, dup := extraGroups[n]; dup {
			t.Errorf("%q is in both lists", n)
		}
	}
}

// A negative text vector names the text its error must contain, so it cannot
// pass for a reason other than its own (review A11). Every checked-in negative
// case does.
func TestNegativeTextVectorsNameTheirCause(t *testing.T) {
	checked := 0
	for _, name := range Groups() {
		g, err := ReadGroup(name)
		if err != nil {
			t.Fatal(err)
		}
		if g.Fixture != "" || name == "blob" || name == "gtable" || name == "quarantine" || name == "grants" || name == "zone-answer" || name == "zone-failover" || name == "pair-table-validate" || name == "pair-table-apply" || name == "telemetry-validate" || name == "counters-validate" || name == "stack-validate" || name == "domain-test-validate" || name == "spool-seal" || name == "catalog-ref" || name == "rewrites" || name == "categories" || name == "bundle-archive" || name == "root-chain" || name == "zonemd" {
			continue
		}
		var cases []TextCase
		if err := decodeStrict(g.Cases, &cases); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, c := range cases {
			if c.Error && c.ErrorContains == "" {
				t.Errorf("%s/%s is a negative case without error_contains", name, c.ID)
			}
			if !c.Error && c.ErrorContains != "" {
				t.Errorf("%s/%s has error_contains but is not a negative case", name, c.ID)
			}
			if c.Error {
				checked++
			}
		}
	}
	if checked < 80 {
		t.Errorf("only %d negative cases found; the walk is broken", checked)
	}
}

// The runner itself: a negative case passes only for its own cause, and an
// unknown op never passes.
func TestTextVerdict(t *testing.T) {
	cases := []struct {
		name string
		c    TextCase
		fail string // "" for a pass, else text the failure must contain
	}{
		{"positive", TextCase{Op: "parse_user", Input: "Example.COM", Expect: "example.com"}, ""},
		{"positive, wrong output", TextCase{Op: "parse_user", Input: "example.com", Expect: "other.com"}, "got"},
		{"negative for its own cause", TextCase{Op: "parse_user", Input: "a b.example", Error: true, ErrorContains: "outside [a-z0-9_-]"}, ""},
		{"negative for another cause", TextCase{Op: "parse_user", Input: "a b.example", Error: true, ErrorContains: "empty label"}, "another reason"},
		{"negative that is accepted", TextCase{Op: "parse_user", Input: "example.com", Error: true, ErrorContains: "x"}, "accepted"},
		{"positive that is rejected", TextCase{Op: "parse_user", Input: "a b.example", Expect: "x"}, "rejected"},
		{"unknown op in a negative case", TextCase{Op: "parse_usr", Input: "example.com", Error: true}, "unknown vector op"},
		{"unknown op with a cause named", TextCase{Op: "rules_pars", Input: "x", Error: true, ErrorContains: "unknown"}, "unknown vector op"},
		{"unknown op in a positive case", TextCase{Op: "nope", Input: "x", Expect: "y"}, "unknown vector op"},
		{"unknown location op", TextCase{Op: "loc_nope", Error: true}, "unknown vector op"},
	}
	for _, tc := range cases {
		c := tc.c
		got := textVerdict(&c)
		switch {
		case tc.fail == "" && got != "":
			t.Errorf("%s: failed: %s", tc.name, got)
		case tc.fail != "" && !strings.Contains(got, tc.fail):
			t.Errorf("%s: verdict %q, want it to contain %q", tc.name, got, tc.fail)
		}
	}
}
