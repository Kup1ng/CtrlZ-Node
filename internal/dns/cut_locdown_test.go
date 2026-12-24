package dns

import (
	"os"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// Where the owner's two decisions of D167 meet: an Endpoint whose policy cannot be read is cut
// (p4-nodes 7.6a), and a Redirect whose location is down gets our page (p4b-proxy 6.5). With both
// at once the cut comes first, for a query, for the Domain Test and for a forward of the pair
// node: without its policy nobody knows that the name was redirected at all. The tenant beside
// it keeps the page, and a Grant that a healthy policy made keeps its page until it ends.
// Mutants: decide before the cut check in route or in DomainTest (a panic on the empty view, or
// the page); a forward judged without the check.
func TestAnEndpointIsCutBeforeItsLocationIsLookedAt(t *testing.T) {
	w, g, _, l := downWorld(t, bothLocations)
	g.OnLocations(downAt(5))
	wantA(t, "healthy", w.dot(epDefOnly, "pub.example.com", dns.TypeA), selfDNSIP)
	if e := one(t, l, "healthy"); !isDownRow(e) {
		t.Fatalf("row: action %v flags %v", e.Action, e.Flags.Names())
	}
	file := blobFile(t, w, "DefaultOnly")
	good, err := os.ReadFile(file)
	must(t, err)
	must(t, os.Remove(file))
	cold(w)

	holders := g.Table().Holders()
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS} {
		wantCut(t, dns.TypeToString[qt], w.dot(epDefOnly, "pub3.example.com", qt))
		e := one(t, l, "cut")
		if e.Ref.Kind != sharedpolicy.RefDegraded || e.Flags != 0 || e.Location != 0 {
			t.Fatalf("row of a cut query: ref %v flags %v location %d", e.Ref, e.Flags.Names(), e.Location)
		}
	}
	r := domainTest(t, w, epDefOnly, "pub3.example.com", uint32(dns.TypeA), "")
	if r.Rcode != dns.RcodeServerFailure || len(r.Answers) != 0 || len(r.Flags) != 0 || r.Location != 0 ||
		r.Action != commonv1.Action_ACTION_UNSPECIFIED || r.DecisionRef != "degraded" {
		t.Fatalf("the Domain Test of a cut Endpoint: %v", r)
	}
	if g.acceptForward(sharedForward(t, w, epDefOnly, "pub3.example.com", 5), [16]byte(storetest.NodeID(1))) {
		t.Fatal("a forward was taken for an Endpoint with no policy")
	}
	if n := g.Table().Holders(); n != holders {
		t.Fatalf("%d holders after the cut, %d before", n, holders)
	}
	if v := g.look(1, "pub3.example.com"); v.Kind != sock.VerdictNone {
		t.Fatalf("a connection of a cut Endpoint: %+v", v)
	}
	wantPage(t, "the Grant from before", g.look(2, "pub.example.com"), epDefOnly)

	// Another account, on the same down location.
	wantA(t, "tenant 2", w.dot(epDef, "pub2.example.com", dns.TypeA), selfDNSIP)
	wantPage(t, "tenant 2", g.look(3, "pub2.example.com"), epDef)
	if e := one(t, l, "tenant 2"); !isDownRow(e) || e.Location != 5 {
		t.Fatalf("tenant 2: action %v flags %v", e.Action, e.Flags.Names())
	}

	// The file is back: the Endpoint is served again, and its location is still down.
	must(t, os.WriteFile(file, good, 0o644))
	cold(w)
	w.advance(time.Second)
	wantA(t, "repaired", w.dot(epDefOnly, "pub3.example.com", dns.TypeA), selfDNSIP)
	wantPage(t, "repaired", g.look(4, "pub3.example.com"), epDefOnly)
}
