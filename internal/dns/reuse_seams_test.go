package dns

// Where connection reuse (p4b-proxy 5.7) meets what was built beside it: the cut of an Endpoint
// whose policy cannot be read (p4-nodes 7.6a), the location that is down (6.5), and the offers of
// the pair node that wait for the image (4.5). Container-free, over the real Handler, Grants and
// connection table; a connection is a verdict of the proxy's lookup, with no proxy behind it.

import (
	"bytes"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	peerv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// bothNodes is the address list of an ordinary Redirect whose location is up: this node, then the
// pair peer. A page, a strict name and a down location are answered with this node alone.
var bothNodes = []string{selfDNSIP, peerProxyIP}

// seamAccount is the account of a tenant here: not its Endpoint id, so that a log row or a verdict
// that fell back to the Endpoint would show.
func seamAccount(ep byte) []byte { return bytes.Repeat([]byte{0xa0 | ep}, 16) }

// seamWorld is the proxy world with the two tenants of reuse_test.go: everything under
// example.com and example.net goes to location 5 (loc6.example.com to 6), blocked.example.com
// shows the Branded page, and search.example.com is rewritten to a safe host. Each tenant has a
// named client "kid". The pair peer is usable, and every location is up until the test says
// otherwise.
func seamWorld(t *testing.T, tune ...func(*grant.Limits)) (*world, *Grants, *agentRec, *evlog) {
	t.Helper()
	w, g, rec := newProxyWorldWith(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
		d, h := siteProfile(t)
		put("S", d, h)
		for _, id := range []byte{epS1, epS2} {
			r := record(id, h)
			r.AccountHash = seamAccount(id)
			kid := identity.ClientHash("kid")
			r.Clients = []*policyv1.ClientRecord{{ClientId: bytes.Repeat([]byte{0x77}, 16), ClientHash: kid[:]}}
			addEndpoint(in, r)
		}
	}, tune...)
	w.h.cfg.Catalog = siteCatalog()
	public := map[string][]string{}
	for _, n := range []string{"open.example.com", "more.example.com", "loc6.example.com", "search.example.com", "safe.example.com"} {
		public[n] = []string{"93.184.216.34"}
	}
	w.res.Backend = newScript(public)
	l := &evlog{}
	w.h.cfg.Recorder = l
	return w, g, rec, l
}

func downSeamPage(t *testing.T, what string, v *sock.LinkVerdict, ep byte) {
	t.Helper()
	if v.Kind != sock.VerdictBlock || !v.Down || len(v.Targets) != 0 || !bytes.Equal(v.Account, seamAccount(ep)) {
		t.Fatalf("%s: want the down page of Endpoint %d, got %+v", what, ep, v)
	}
}

// 5.7 at 6.5. The answer of a location that is down still gives our address, so it is noted as the
// Redirect it stands for: it withholds a sibling's page and, beside a live page, marks the family.
// The connection that gets our page is in no rule: ctrlz-block speaks HTTP/1.1 with a leaf for one
// name, so no browser sends a second name down it. It withholds no page and is never refused.
// Mutants: a down answer that leaves no note; a down page indexed as a connection of port 443; rule
// 3 asked for a down page.
func TestADownAnswerIsNotedAndItsPageConnectionIsInNoReuseRule(t *testing.T) {
	w, g, _, _ := seamWorld(t)
	g.OnLocations(downAt(6))

	r := w.dot(epS1, "loc6.example.com", dns.TypeA)
	wantA(t, "down", r, selfDNSIP)
	if got := answerTTLs(r.Msg); !slices.Equal(got, []uint32{downTTL}) {
		t.Fatalf("TTL of a down answer beside the cap of 60: %v", got)
	}
	downSeamPage(t, "down", g.look(1, "loc6.example.com"), epS1)

	wantA(t, "beside the down answer", w.dot(epS1, "blocked.example.com", dns.TypeA), "0.0.0.0")
	if n := g.count("page_withheld"); n != 1 {
		t.Fatalf("page_withheld %d, want 1", n)
	}

	// The note has run out and the down page connection is still open.
	w.advance((downTTL + 61) * time.Second)
	wantA(t, "beside the down page connection", w.dot(epS1, "blocked.example.com", dns.TypeA), selfDNSIP)

	// The page is noted now. The down page is still given, and a redirected connection is not:
	// the control that shows the note is live.
	downSeamPage(t, "under a page note", g.look(2, "loc6.example.com"), epS1)
	if n := g.count("page_held"); n != 0 {
		t.Fatalf("a down page was refused by rule 3 (page_held %d)", n)
	}
	wantA(t, "the down answer meets the page", w.dot(epS1, "loc6.example.com", dns.TypeA), selfDNSIP)
	// The other tenant behind the same address: the page note is not its own.
	wantA(t, "tenant 2", w.dot(epS2, "open.example.com", dns.TypeA), bothNodes...)
	wantExit(t, "tenant 2", g.look(3, "open.example.com"), "127.0.0.20:20001")
	wantA(t, "the control", w.dot(epS1, "more.example.com", dns.TypeA), bothNodes...)
	if v := g.look(4, "more.example.com"); v.Kind != sock.VerdictNone || g.count("page_held") != 1 {
		t.Fatalf("a redirected connection under a page note: %+v, page_held %d", v, g.count("page_held"))
	}
	// Every note has run out: only the mark of the meeting is left.
	g.Closed(&sock.LinkClosed{IDs: []uint64{1, 2}})
	w.advance(time.Hour * 2)
	wantA(t, "marked", w.dot(epS1, "blocked.example.com", dns.TypeA), "0.0.0.0")
}

// Rule 2 at 6.5: a Safe Search name whose location is down is answered for 30 s, and ends the
// redirected connections its client may reuse, through another location too. The down page beside
// them is not one of them.
// Mutants: no rule 2 for a down answer; the cap of 60 in place of the down TTL; a down page ended.
func TestASafeSearchNameOfADownLocationEndsExitsAndNoDownPage(t *testing.T) {
	w, g, rec, _ := seamWorld(t)
	g.OnLocations(downAt(5))

	wantA(t, "up", w.dot(epS1, "loc6.example.com", dns.TypeA), bothNodes...)
	wantExit(t, "up", g.look(1, "loc6.example.com"), "127.0.0.20:20003")
	wantA(t, "down", w.dot(epS1, "open.example.com", dns.TypeA), selfDNSIP)
	downSeamPage(t, "down", g.look(2, "open.example.com"), epS1)
	if got := rec.endedIDs(); len(got) != 0 {
		t.Fatalf("ends before the search: %v", got)
	}

	r := w.dot(epS1, "search.example.com", dns.TypeA)
	wantA(t, "search", r, selfDNSIP)
	if got := answerTTLs(r.Msg); !slices.Equal(got, []uint32{downTTL}) {
		t.Fatalf("TTL of a down strict answer: %v", got)
	}
	if got := rec.endedIDs(); !slices.Equal(got, []uint64{1}) {
		t.Fatalf("ended %v, want the exit connection alone", got)
	}
}

// The cut comes before everything of 5.7: the query of a cut Endpoint writes no note, ends nothing
// and withholds nothing, whatever it asks for. The other tenant is served.
// Mutant: an Endpoint cut after the Grant and the answer of 5.7.
func TestACutEndpointGetsServfailBeforeAnyReuseRule(t *testing.T) {
	w, g, rec, _ := seamWorld(t)
	wantA(t, "healthy", w.dot(epS1, "more.example.com", dns.TypeA), bothNodes...)
	wantExit(t, "healthy", g.look(1, "more.example.com"), "127.0.0.20:20001")

	file := blobFile(t, w, "S")
	good, err := os.ReadFile(file)
	must(t, err)
	must(t, os.Remove(file))
	cold(w)
	wantCut(t, "a search name", w.dot(epS1, "search.example.com", dns.TypeA))
	wantCut(t, "a blocked name", w.dot(epS1, "blocked.example.com", dns.TypeA))
	if got := rec.endedIDs(); len(got) != 0 {
		t.Fatalf("a cut query ended a connection: %v", got)
	}
	if n := g.count("page_withheld"); n != 0 {
		t.Fatalf("page_withheld %d for a cut Endpoint", n)
	}
	wantA(t, "tenant 2", w.dot(epP1, "pub.example.com", dns.TypeA), bothNodes...)

	// Served again, the same query ends the sibling: the control.
	must(t, os.WriteFile(file, good, 0o644))
	cold(w)
	w.advance(time.Second)
	wantA(t, "repaired", w.dot(epS1, "search.example.com", dns.TypeA), selfDNSIP)
	if got := rec.endedIDs(); !slices.Equal(got, []uint64{1}) {
		t.Fatalf("ended %v after the repair", got)
	}
}

// waitsForTheImage hands dns a forward of the pair node that is ahead of the image, and then lets
// the image reach its seq and has it judged again.
func waitsForTheImage(t *testing.T, w *world, g *Grants, name, dial string) {
	t.Helper()
	f := &peerv1.GrantForward{}
	must(t, proto.Unmarshal(pairForward(w, 1, epS1, name, w.img.Seq()+1), f))
	if dial != "" {
		f.DialHostWire = wn(dial)
	}
	raw, err := proto.Marshal(f)
	must(t, err)
	if g.acceptForward(raw, [16]byte(storetest.NodeID(1))) {
		t.Fatalf("%s: a forward ahead of the image was acknowledged", name)
	}
	g.mu.Lock()
	if len(g.waiting) != 1 {
		t.Fatalf("%s: %d offers wait", name, len(g.waiting))
	}
	g.waiting[0].fwd.SenderConfigSeq = w.img.Seq()
	g.mu.Unlock()
	g.pass()
	rejudged(t, g)
	// The copy taken while behind lives 60 s; the one of the second look lives on.
	w.advance(61 * time.Second)
	if _, ok := g.Table().Lookup(srcLocal, 64500, wn(name), grant.WidthExact); !ok {
		t.Fatalf("%s: not judged again", name)
	}
}

// 4.5 and 5.7: a forward, taken at its arrival and written again at the second look, is no answer
// of this node. It writes no note, so it marks nothing beside a live page, and it ends nothing,
// not even as a Safe Search name.
// Mutant: the rules of 5.7 called where a forward is judged.
func TestAnOfferJudgedAgainWritesNoMarkAndEndsNothing(t *testing.T) {
	t.Run("mark", func(t *testing.T) {
		w, g, _, _ := seamWorld(t)
		wantA(t, "page", w.dot(epS1, "blocked.example.com", dns.TypeA), selfDNSIP)
		waitsForTheImage(t, w, g, "open.example.com", "")
		w.advance(2 * time.Hour)
		wantA(t, "no mark was made", w.dot(epS1, "blocked.example.com", dns.TypeA), selfDNSIP)
	})
	t.Run("end", func(t *testing.T) {
		w, g, rec, _ := seamWorld(t)
		wantA(t, "open", w.dot(epS1, "more.example.com", dns.TypeA), bothNodes...)
		wantExit(t, "open", g.look(1, "more.example.com"), "127.0.0.20:20001")
		waitsForTheImage(t, w, g, "search.example.com", "safe.example.com")
		if got := rec.endedIDs(); len(got) != 0 {
			t.Fatalf("a forward ended a connection: %v", got)
		}
		wantA(t, "the control", w.dot(epS1, "search.example.com", dns.TypeA), selfDNSIP)
		if got := rec.endedIDs(); !slices.Equal(got, []uint64{1}) {
			t.Fatalf("ended %v by this node's own answer", got)
		}
	})
}

// A withheld page is one log row like any answer, of the account whose daily budget it counts in
// (p5-analytics 4.3), and one count. The page's Grant behind it adds no second row.
// Mutants: a row for the Grant and one for the refused form; a row with no account.
func TestAWithheldPageIsOneRowOfItsAccount(t *testing.T) {
	w, g, _, l := seamWorld(t)
	wantA(t, "sibling", w.dot(epS1, "more.example.com", dns.TypeA), bothNodes...)
	l.take()
	wantA(t, "withheld", w.dot(epS1, "blocked.example.com", dns.TypeA), "0.0.0.0")
	e := one(t, l, "withheld")
	if e.Action != sharedpolicy.ActionBlock || e.Flags&sharedpolicy.FlagGrantRefused == 0 ||
		e.Endpoint != epID(epS1) || e.Account != [16]byte(seamAccount(epS1)) {
		t.Fatalf("row: action %v flags %v endpoint %x account %x", e.Action, e.Flags.Names(), e.Endpoint, e.Account)
	}
	if n := g.count("page_withheld"); n != 1 {
		t.Fatalf("page_withheld %d, want 1", n)
	}
}

// A mark counts in the share of the account of the Endpoint that asked: an account that has filled
// its share gets no further page, and another account's pages are as before. Under one share for
// all, the marks of one customer would withhold the page of every customer of the node.
//
// Mutation: the account left out of what the answer hands the connection table.
func TestOneAccountsMarksWithholdNoOtherAccountsPage(t *testing.T) {
	w, g, _, _ := seamWorld(t, func(l *grant.Limits) { l.MarksNode = 8 }) // a share of one
	wantA(t, "page", w.dot(epS1, "blocked.example.com", dns.TypeA), selfDNSIP)
	wantA(t, "the site meets it", w.dot(epS1, "more.example.com", dns.TypeA), bothNodes...)
	// Another client of the same account has met nothing, and the share has no room for its mark.
	kid := w.call(qopt{t: listen.DoT, sni: rid(epS1) + "-kid." + testZone}, "blocked.example.com", dns.TypeA)
	wantA(t, "past the share", kid, "0.0.0.0")
	if n := g.count("marks_full"); n != 1 {
		t.Fatalf("marks_full %d, want 1", n)
	}
	// From another address: two accounts' pages for one name behind one address collide (4.2).
	other := w.call(qopt{t: listen.DoT, src: "198.51.100.7", sni: rid(epS2) + "." + testZone}, "blocked.example.com", dns.TypeA)
	wantA(t, "tenant 2", other, selfDNSIP)
}
