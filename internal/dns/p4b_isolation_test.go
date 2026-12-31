package dns

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
	"github.com/Kup1ng/CtrlZ-Shared/blob"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/rules"
	"github.com/miekg/dns"
)

// Cases of p4b-proxy 15.1 that no other test walked: the registered mutants of mutants.yaml
// name these, so each states the one that it catches.

const (
	epFamily byte = 18 // the parent redirects pub.example.com, its client kid shows a page for it
	epWild   byte = 19 // redirects *.example.com
)

func oneRuleProfile(t testing.TB, token string, r blob.RuleSpec, o blob.Options) ([]byte, [32]byte) {
	p, err := rules.Parse(token)
	if err != nil {
		t.Fatal(err)
	}
	r.ID, r.Pattern = [16]byte{1}, p
	d, err := blob.Build(&blob.Spec{Default: blob.ActBypass, Rules: []blob.RuleSpec{r}, Options: o})
	if err != nil {
		t.Fatal(err)
	}
	return d, storetest.Hash(d)
}

func isolationWorld(t *testing.T) (*world, *Grants) {
	t.Helper()
	w, g, _ := newProxyWorldWith(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
		d, h := redirectProfile(t, 5)
		put("family", d, h)
		kd, kh := oneRuleProfile(t, "pub.example.com", blob.RuleSpec{Action: blob.ActBlock},
			blob.Options{Present: blob.OptBlockResponse, BlockResponse: blob.BlockBranded, BlockPageHash: [32]byte{9}})
		put("family-kid", kd, kh)
		rec := record(epFamily, h)
		rec.AccountHash = bytes.Repeat([]byte{epFamily}, 16)
		ch := identity.ClientHash("kid")
		rec.Clients = []*policyv1.ClientRecord{{ClientId: bytes.Repeat([]byte{0x79}, 16), ClientHash: ch[:],
			Stack: &policyv1.StackRecord{Profile1Hash: ptr(kh)}}}
		addEndpoint(in, rec)

		wd, wh := oneRuleProfile(t, "*.example.com", blob.RuleSpec{Action: blob.ActRedirect,
			Target: &blob.TargetSpec{Kind: blob.TargetLocation, Location: 5}}, blob.Options{})
		put("wild", wd, wh)
		wrec := record(epWild, wh)
		wrec.AccountHash = bytes.Repeat([]byte{epWild}, 16)
		addEndpoint(in, wrec)
	})
	return w, g
}

// Two clients of one Endpoint behind one address (15.1), in both orders: the second never changes
// what the first was given. Mutant: grants-holder-without-its-client.
func TestASecondClientOfOneEndpointDoesNotChangeTheFirstsOutcome(t *testing.T) {
	kid := qopt{t: listen.DoT, sni: rid(epFamily) + "-kid." + testZone}
	t.Run("parent first", func(t *testing.T) {
		w, g := isolationWorld(t)
		w.dot(epFamily, "pub.example.com", dns.TypeA)
		wantA(t, "the child is refused the parent's redirect and stays blocked", w.call(kid, "pub.example.com", dns.TypeA), "0.0.0.0")
		if v := g.look(1, "pub.example.com"); v.Kind != sock.VerdictProxy {
			t.Fatalf("the parent's connection no longer goes to its location: %+v", v)
		}
	})
	t.Run("child first", func(t *testing.T) {
		w, g := isolationWorld(t)
		w.call(kid, "pub.example.com", dns.TypeA)
		wantA(t, "the parent is refused the child's page and gets the true answer", w.dot(epFamily, "pub.example.com", dns.TypeA), "93.184.216.34")
		if v := g.look(1, "pub.example.com"); v.Kind != sock.VerdictBlock {
			t.Fatalf("the child's connection no longer gets the page: %+v", v)
		}
	})
}

// A Grant of a wildcard rule opens for its exact source alone, whatever the width (4.3): a rule
// on the name itself is widened. Mutant: grants-wildcard-rule-widens.
func TestAWildcardRuleNeverWidensItsGrant(t *testing.T) {
	neighbour := netip.MustParseAddr("127.0.0.9")
	w, g := isolationWorld(t)
	w.dot(epWild, "pub2.example.com", dns.TypeA)
	if _, ok := g.Table().Lookup(srcLocal, 0, wn("pub2.example.com"), grant.WidthPrefix24); !ok {
		t.Fatal("the source that asked has no Grant")
	}
	if h, ok := g.Table().Lookup(neighbour, 0, wn("pub2.example.com"), grant.WidthPrefix24); ok {
		t.Fatalf("another address of the /24 uses a wildcard Grant: %+v", h)
	}
	w.dot(epP1, "pub.example.com", dns.TypeA)
	if _, ok := g.Table().Lookup(neighbour, 0, wn("pub.example.com"), grant.WidthPrefix24); !ok {
		t.Fatal("control: a Grant of an exact rule is not widened")
	}
}
