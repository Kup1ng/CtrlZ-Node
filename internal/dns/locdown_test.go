package dns

// The node's dns side of a location that is down (p4b-proxy 6.5 and 15.11, D167 item 1):
// the Redirect stays and each connection gets an exit or our page. Container-free, over the
// real Handler, Grants table and policy resolver of newProxyWorld. A health that only a real
// Xray can tell is the lab test's (locdown_xraylab_test.go, tag ctrlz_xraylab).

import (
	"bytes"
	"context"
	"net/netip"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	peerv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"
	sharedlocations "github.com/Kup1ng/CtrlZ-Shared/locations"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/rules"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// The Endpoints the cases need beside P1, P2 and P4, each of its own account.
const (
	epAuto byte = 18 // Auto over locations 5 and 6
	epRand byte = 19 // Random over locations 5 and 6
	epDef  byte = 20 // the Default Rule goes to location 5; allow.example.com has a Bypass rule
	epFlag byte = 21 // a rule to location 5 that the compiler marked location_unavailable
	epFull byte = 22 // as P1, at the analytics level Full
	// A Default Rule to location 5 with nothing else, the same beside a destination rule, and a
	// second Auto Endpoint of its own account.
	epDefOnly byte = 23
	epGeo     byte = 24
	epAuto2   byte = 25
)

// Bits of the pair's location bitmap: the wire id of a location is its bit.
const (
	bothLocations byte = 0x60 // locations 5 and 6
	onlyLocation6 byte = 0x40
)

const peerProxyIP = "8.8.4.4" // the pair peer's PROXY_IP in the standard image

func downProfile(t *testing.T, spec *blob.Spec) ([]byte, [32]byte) {
	t.Helper()
	d, err := blob.Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	return d, storetest.Hash(d)
}

func ruleFor(t *testing.T, name string, id byte, action blob.Action, tg *blob.TargetSpec) blob.RuleSpec {
	t.Helper()
	p, err := rules.Parse(name)
	if err != nil {
		t.Fatal(err)
	}
	return blob.RuleSpec{ID: [16]byte{id}, Pattern: p, Action: action, Target: tg}
}

// downWorld is the proxy world with the Endpoints above, the pair's bitmap as given and a
// recorder. Every location of locs() is healthy until the test says otherwise.
func downWorld(t *testing.T, bitmap byte) (*world, *Grants, *agentRec, *evlog) {
	t.Helper()
	loc5 := &blob.TargetSpec{Kind: blob.TargetLocation, Location: 5}
	set := func(kind blob.TargetKind) *blob.Spec {
		tg := &blob.TargetSpec{Kind: kind, Set: []uint16{5, 6}}
		return &blob.Spec{Default: blob.ActBypass, Rules: []blob.RuleSpec{
			ruleFor(t, "pub.example.com", 1, blob.ActRedirect, tg), ruleFor(t, "pub2.example.com", 2, blob.ActRedirect, tg),
			ruleFor(t, "pub3.example.com", 3, blob.ActRedirect, tg)}}
	}
	flagged := ruleFor(t, "pub.example.com", 1, blob.ActRedirect, loc5)
	flagged.LocationUnavailable = true
	specs := []struct {
		id    byte
		name  string
		level commonv1.AnalyticsLevel
		spec  *blob.Spec
	}{
		{epAuto, "Auto", lvlSome, set(blob.TargetAuto)},
		{epRand, "Random", lvlSome, set(blob.TargetRandom)},
		{epDef, "Default", lvlSome, &blob.Spec{Default: blob.ActRedirect, DefaultTarget: loc5,
			Rules: []blob.RuleSpec{ruleFor(t, "allow.example.com", 1, blob.ActBypass, nil)}}},
		{epFlag, "Flagged", lvlSome, &blob.Spec{Default: blob.ActBypass, Rules: []blob.RuleSpec{flagged}}},
		{epFull, "Full", lvlFull, &blob.Spec{Default: blob.ActBypass,
			Rules: []blob.RuleSpec{ruleFor(t, "pub.example.com", 1, blob.ActRedirect, loc5)}}},
		{epDefOnly, "DefaultOnly", lvlSome, &blob.Spec{Default: blob.ActRedirect, DefaultTarget: loc5}},
		{epGeo, "Geo", lvlSome, &blob.Spec{Default: blob.ActRedirect, DefaultTarget: loc5,
			Rules: []blob.RuleSpec{ruleFor(t, "@IR", 1, blob.ActBypass, nil)}}},
		{epAuto2, "Auto2", lvlSome, set(blob.TargetAuto)},
	}
	w, g, rec := newProxyWorldWith(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
		for _, s := range specs {
			d, h := downProfile(t, s.spec)
			put(s.name, d, h)
			r := record(s.id, h)
			r.AccountHash = bytes.Repeat([]byte{s.id}, 16)
			r.AnalyticsLevel = s.level
			addEndpoint(in, r)
		}
		in.Member.Pairs[0].LocationBitmap = []byte{bitmap}
	})
	l := &evlog{}
	w.h.cfg.Recorder = l
	return w, g, rec, l
}

// downAt is the node's list with every config of the given locations unhealthy.
func downAt(locations ...uint32) *sock.Locations {
	l := locs(true, "127.0.0.20:20001")
	for i := range l.Configs {
		if slices.Contains(locations, l.Configs[i].Location) {
			l.Configs[i].Healthy = false
		}
	}
	return l
}

// without is the node's list with no config of a location at all.
func without(location uint32) *sock.Locations {
	l := locs(true, "127.0.0.20:20001")
	l.Configs = slices.DeleteFunc(l.Configs, func(c sock.LocationConfig) bool { return c.Location == location })
	return l
}

func allUpList() *sock.Locations { return locs(true, "127.0.0.20:20001") }

func answerTTLs(m *dns.Msg) (out []uint32) {
	for _, rr := range m.Answer {
		out = append(out, rr.Header().Ttl)
	}
	return out
}

// shortNegative asserts our own NODATA of a redirected name (never the true one), which no
// cache may keep longer than downTTL.
func shortNegative(t *testing.T, what string, r listen.Reply) {
	t.Helper()
	if r.Msg == nil || r.Msg.Rcode != dns.RcodeSuccess || len(r.Msg.Answer) != 0 || len(r.Msg.Ns) != 1 {
		t.Fatalf("%s: not a NODATA: %v", what, r.Msg)
	}
	soa, ok := r.Msg.Ns[0].(*dns.SOA)
	if !ok || soa.Ns != "ns.invalid." {
		t.Fatalf("%s: not the synthesized SOA: %v", what, r.Msg.Ns[0])
	}
	if soa.Hdr.Ttl > downTTL || soa.Minttl > downTTL {
		t.Fatalf("%s: cached for ttl %d minimum %d", what, soa.Hdr.Ttl, soa.Minttl)
	}
}

// wantPage asserts the verdict of 6.5 item 5: our page, of the given Endpoint and its
// account, with no SOCKS target and no tenant page.
func wantPage(t *testing.T, what string, v *sock.LinkVerdict, ep byte) {
	t.Helper()
	id := bytes.Repeat([]byte{ep}, 16)
	if v.Kind != sock.VerdictBlock || !v.Down || len(v.Targets) != 0 || len(v.PageHash) != 0 ||
		!bytes.Equal(v.Endpoint, id) || !bytes.Equal(v.Account, id) {
		t.Fatalf("%s: want the down page of Endpoint %d, got %+v", what, ep, v)
	}
}

func wantExit(t *testing.T, what string, v *sock.LinkVerdict, socks string) {
	t.Helper()
	if v.Kind != sock.VerdictProxy || v.Down || len(v.Targets) == 0 || v.Targets[0].Socks != socks {
		t.Fatalf("%s: want the exit at %s, got %+v", what, socks, v)
	}
}

func isDownRow(e Event) bool {
	return e.Action == sharedpolicy.ActionRedirect && e.Flags&sharedpolicy.FlagLocationUnavailable != 0
}

// 6.5 items 3 to 5: a location with no healthy config keeps its Redirect, for thirty seconds
// and with one address, and its connection gets our page with no SOCKS target. The other
// tenants are judged on their own location. It fails when the second pass is taken out (the
// true address is answered), when the answer keeps the Redirect TTL or both addresses, or
// when the verdict keeps a target.
func TestADownLocationKeepsItsRedirectAndGetsThePage(t *testing.T) {
	w, g, _, l := downWorld(t, bothLocations)
	g.OnLocations(downAt(5))

	r := w.dot(epP1, "pub.example.com", dns.TypeA)
	wantA(t, "down", r, selfDNSIP)
	if got := answerTTLs(r.Msg); len(got) != 1 || got[0] != downTTL {
		t.Fatalf("TTLs of a down answer: %v", got)
	}
	if e := one(t, l, "down"); !isDownRow(e) || e.Location != 5 {
		t.Fatalf("row: action %v location %d flags %v", e.Action, e.Location, e.Flags.Names())
	}
	if n := g.Table().Holders(); n != 1 {
		t.Fatalf("%d holders: the connection needs a Grant to get the page", n)
	}
	wantPage(t, "down", g.look(1, "pub.example.com"), epP1)
	if n, p := g.count("no_location"), g.count("down_page"); n != 1 || p != 1 {
		t.Fatalf("counters: no_location %d down_page %d", n, p)
	}
	if k1, k2 := g.Conns().Open(); k1 != 0 || k2 != 1 || g.Conns().ExitOpen("exit0005") != 0 || g.Conns().NodeOpen() != 0 {
		t.Fatalf("a down page is a kind 2 connection and no exit's: %d %d", k1, k2)
	}
	// AAAA and HTTPS stay our NODATA: the true records would take the site out directly.
	shortNegative(t, "AAAA", w.dot(epP1, "pub.example.com", dns.TypeAAAA))
	shortNegative(t, "HTTPS", w.dot(epP1, "pub.example.com", dns.TypeHTTPS))
	l.take()

	// Another tenant, another location: two addresses, the Redirect TTL, no flag, the exit.
	r = w.dot(epP2, "pub3.example.com", dns.TypeA)
	wantA(t, "tenant 2", r, selfDNSIP, peerProxyIP)
	if got := answerTTLs(r.Msg); got[0] != 60 {
		t.Fatalf("tenant 2's TTL: %v", got)
	}
	if e := one(t, l, "tenant 2"); e.Flags&sharedpolicy.FlagLocationUnavailable != 0 {
		t.Fatal("tenant 2 was flagged for tenant 1's location")
	}
	wantExit(t, "tenant 2", g.look(2, "pub3.example.com"), "127.0.0.20:20003")

	// A second account behind the same address joins the entry: the page is the newest
	// holder's, so its leaf is under that account's root.
	w.advance(time.Second)
	wantA(t, "a second account", w.dot(epP4, "pub.example.com", dns.TypeA), selfDNSIP)
	wantPage(t, "a shared entry", g.look(3, "pub.example.com"), epP4)
}

// 6.5 item 1: before the node has anything to say about a location, the site keeps its
// Redirect and shows the page, and the next connection after the list comes reaches the exit
// with no new query. It fails when the verdict stays `none`.
func TestALocationNotYetUpShowsThePageUntilItIs(t *testing.T) {
	for label, set := range map[string]func(g *Grants){
		"no locations list yet":       func(g *Grants) { g.locs.Store(nil) },
		"the guard is off":            func(g *Grants) { g.OnLocations(&sock.Locations{}) },
		"no config of it in the list": func(g *Grants) { g.OnLocations(without(5)) },
		"Xray restarting: all unwell": func(g *Grants) { g.OnLocations(downAt(5, 6)) },
	} {
		t.Run(label, func(t *testing.T) {
			w, g, _, l := downWorld(t, bothLocations)
			set(g)
			wantA(t, label, w.dot(epP1, "pub.example.com", dns.TypeA), selfDNSIP)
			if e := one(t, l, label); !isDownRow(e) {
				t.Fatalf("row: action %v flags %v", e.Action, e.Flags.Names())
			}
			wantPage(t, label, g.look(1, "pub.example.com"), epP1)
			g.OnLocations(allUpList())
			wantExit(t, "after the list came", g.look(2, "pub.example.com"), "127.0.0.20:20001")
		})
	}
}

// 6.5 item 10: a location that flaps changes no Grant, no holder and no forward, and no open
// connection is ended. Each connection gets what the health says at its moment. It fails when
// the outcome of the entry follows the health.
func TestAFlappingLocationLeavesTheGrantAlone(t *testing.T) {
	w, g, rec, _ := downWorld(t, bothLocations)
	w.dot(epP1, "pub.example.com", dns.TypeA)
	g.sendForwards()
	if n := len(rec.of(sock.TypeGrantOut)); n != 1 {
		t.Fatalf("setup: %d forwards", n)
	}
	for i := 0; i < 10; i++ {
		down := i%2 == 0
		if down {
			g.OnLocations(downAt(5))
		} else {
			g.OnLocations(allUpList())
		}
		r := w.dot(epP1, "pub.example.com", dns.TypeA)
		v := g.look(uint64(i+1), "pub.example.com")
		if down {
			wantA(t, "down", r, selfDNSIP)
			wantPage(t, "down", v, epP1)
		} else {
			wantA(t, "back", r, selfDNSIP, peerProxyIP)
			if got := answerTTLs(r.Msg); got[0] != 60 {
				t.Fatalf("back with TTL %v", got)
			}
			wantExit(t, "back", v, "127.0.0.20:20001")
		}
		if n := g.Table().Holders(); n != 1 {
			t.Fatalf("change %d: %d holders", i, n)
		}
		if out, ok := g.Table().Live(wn("pub.example.com"), srcLocal); !ok || out.Kind != 1 || out.Location != 5 {
			t.Fatalf("change %d: the outcome moved: %+v", i, out)
		}
	}
	g.pass()
	g.sendForwards()
	if n := len(rec.of(sock.TypeGrantOut)); n != 1 {
		t.Fatalf("health changes offered the Grant again: %d forwards", n)
	}
	if ids := rec.endedIDs(); len(ids) != 0 {
		t.Fatalf("health changes ended connections %v", ids)
	}
}

// 6.5 item 2: the other configs of the location, and for Auto and Random a healthy location of
// the set, come before any page. It fails when the second pass runs first: it would take the
// lowest wire id, location 5, though location 6 works.
func TestOtherExitsComeBeforeThePage(t *testing.T) {
	w, g, _, l := downWorld(t, bothLocations)
	first := allUpList()
	first.Configs[0].Healthy = false // 127.0.0.20:20001, the best of location 5
	g.OnLocations(first)
	wantA(t, "second config", w.dot(epP1, "pub.example.com", dns.TypeA), selfDNSIP, peerProxyIP)
	if e := one(t, l, "second config"); e.Flags&sharedpolicy.FlagLocationUnavailable != 0 {
		t.Fatal("flagged with a healthy config left")
	}
	wantExit(t, "second config", g.look(1, "pub.example.com"), "127.0.0.20:20002")

	g.OnLocations(downAt(5))
	for i, c := range []struct {
		ep   byte
		name string
	}{{epAuto, "pub2.example.com"}, {epRand, "pub3.example.com"}} {
		wantA(t, "the set has a healthy location", w.dot(c.ep, c.name, dns.TypeA), selfDNSIP, peerProxyIP)
		if e := one(t, l, "set"); e.Flags&sharedpolicy.FlagLocationUnavailable != 0 || e.Location != 6 {
			t.Fatalf("Endpoint %d: location %d flags %v", c.ep, e.Location, e.Flags.Names())
		}
		wantExit(t, "set", g.look(uint64(10+i), c.name), "127.0.0.20:20003")
	}

	// Nothing of the set is left: the page, for both.
	g.OnLocations(downAt(5, 6))
	for i, c := range []struct {
		ep   byte
		name string
	}{{epAuto, "pub2.example.com"}, {epRand, "pub3.example.com"}} {
		wantA(t, "the whole set down", w.dot(c.ep, c.name, dns.TypeA), selfDNSIP)
		if e := one(t, l, "set down"); !isDownRow(e) {
			t.Fatalf("Endpoint %d: action %v flags %v", c.ep, e.Action, e.Flags.Names())
		}
		wantPage(t, "set down", g.look(uint64(20+i), c.name), c.ep)
	}
}

// 6.5 item 4: a down answer names one node. Our own until the peer has taken this holder's
// forward, the peer's after it, our own again when it refuses; a receiver on which the
// location is down refuses the forward. It fails with both addresses, with the peer's before
// the acceptance, and with a receiver that judges as if every location were up.
func TestADownAnswerNamesOneNode(t *testing.T) {
	w, g, rec, l := downWorld(t, bothLocations)
	g.OnLocations(downAt(5))
	answerForward := func(n int, result string) {
		t.Helper()
		g.sendForwards()
		outs := rec.of(sock.TypeGrantOut)
		if len(outs) != n {
			t.Fatalf("%d forwards, want %d", len(outs), n)
		}
		var f peerv1.GrantForward
		if err := proto.Unmarshal(outs[n-1].GrantOut.Forward, &f); err != nil {
			t.Fatal(err)
		}
		g.OnAgent(&sock.Msg{Type: sock.TypeGrantSent, GrantSent: &sock.GrantSent{GrantID: f.GrantId, Result: result}})
	}
	wantA(t, "a new holder", w.dot(epP1, "pub.example.com", dns.TypeA), selfDNSIP)
	answerForward(1, sock.GrantAccepted)
	r := w.dot(epP1, "pub.example.com", dns.TypeA)
	wantA(t, "the peer took it", r, peerProxyIP)
	if got := answerTTLs(r.Msg); got[0] != downTTL {
		t.Fatalf("TTL %v", got)
	}
	wantA(t, "a second name, new", w.dot(epP1, "pub2.example.com", dns.TypeA), selfDNSIP)
	answerForward(2, sock.GrantRefused)
	wantA(t, "alone", w.dot(epP1, "pub2.example.com", dns.TypeA), selfDNSIP)
	l.take()

	// Our own proxy stops listening: the peer's is the only address, for a holder that is
	// not alone, and the alone one has none.
	g.listening.Store(false)
	wantA(t, "own down, taken", w.dot(epP1, "pub.example.com", dns.TypeA), peerProxyIP)
	wantA(t, "own down, new", w.dot(epP1, "pub3.example.com", dns.TypeA), peerProxyIP)
	l.take()
	wantA(t, "own down, alone", w.dot(epP1, "pub2.example.com", dns.TypeA), "93.184.216.35")
	if e := one(t, l, "no address"); e.Action != sharedpolicy.ActionBypass || e.Flags&sharedpolicy.FlagLocationUnavailable == 0 {
		t.Fatalf("action %v flags %v", e.Action, e.Flags.Names())
	}
	g.listening.Store(true)

	// The receiving side: the same forward is taken only while this node has the location.
	fw, _ := proto.Marshal(&peerv1.GrantForward{GrantId: bytes.Repeat([]byte{9}, 16), EndpointId: bytes.Repeat([]byte{epP1}, 16),
		SourcePrefix: append(netip.MustParseAddr("127.0.0.77").AsSlice(), 32), NameWire: wn("pub.example.com"),
		Location: 5, GrantKind: 1, ExpiresAt: time.Now().Add(time.Hour).Unix(), SenderConfigSeq: 7})
	peer := [16]byte(storetest.NodeID(1))
	if g.acceptForward(fw, peer) {
		t.Fatal("a receiver on which the location is down took the forward")
	}
	g.OnLocations(allUpList())
	if !g.acceptForward(fw, peer) {
		t.Fatal("control: the forward is refused with the location up")
	}
}

// 6.5 items 11 and 12: a down Default Rule closes what the Default Rule decides and nothing
// else. Iranian and never-proxied names, a name with a rule of its own and our own names are
// answered as with the location up, with no holder and no verdict. It fails when the second
// pass runs before the never-proxied check.
func TestADownDefaultRuleLeavesIranianAndOwnNamesAlone(t *testing.T) {
	w, g, _, l := downWorld(t, bothLocations)
	w.h.cfg.NeverProxied = func(n names.Name) bool { return neverIR(n) || n.String() == "pub2.example.com" }
	panel := w.dot(epDef, "panel.example.org", dns.TypeA)
	panelUp := aAddrs(panel.Msg)
	g.OnLocations(downAt(5))
	l.take()

	wantA(t, "a foreign name", w.dot(epDef, "pub.example.com", dns.TypeA), selfDNSIP)
	if e := one(t, l, "foreign"); !isDownRow(e) {
		t.Fatalf("row: action %v flags %v", e.Action, e.Flags.Names())
	}
	wantPage(t, "foreign", g.look(1, "pub.example.com"), epDef)

	for name, want := range map[string]string{
		"www.example.ir":    "192.0.2.88",    // Iranian by its suffix
		"pub2.example.com":  "93.184.216.35", // on the never-proxied list
		"allow.example.com": "192.0.2.30",    // a rule of its own
	} {
		wantA(t, name, w.dot(epDef, name, dns.TypeA), want)
		if e := one(t, l, name); e.Flags&sharedpolicy.FlagLocationUnavailable != 0 {
			t.Fatalf("%s was flagged", name)
		}
		if v := g.look(9, name); v.Kind != sock.VerdictNone {
			t.Fatalf("%s: verdict %+v", name, v)
		}
	}
	wantA(t, "our own panel", w.dot(epDef, "panel.example.org", dns.TypeA), panelUp...)
	if n := g.Table().Holders(); n != 1 {
		t.Fatalf("%d holders, only the foreign name has one", n)
	}
}

// 6.5 item 5: an Iranian address of a redirected foreign name goes to the direct inbound
// whatever the location's health; with no direct inbound to use it gets the page. It fails
// when the page is chosen before the address is looked at.
func TestAnIranianAddressOfADownRedirectStillGoesDirect(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	g.OnLocations(downAt(5))
	wantA(t, "down", w.dot(epP1, "ir.example.com", dns.TypeA), selfDNSIP)
	v := g.look(1, "ir.example.com")
	wantExit(t, "direct", v, directSocks)
	if len(v.Targets) != 1 || v.Targets[0].Host != "5.200.1.1" {
		t.Fatalf("direct: %+v", v.Targets)
	}
	noDirect := downAt(5)
	noDirect.Direct = ""
	g.OnLocations(noDirect)
	wantPage(t, "no direct inbound", g.look(2, "ir.example.com"), epP1)
	g.OnLocations(&sock.Locations{})
	wantPage(t, "guard off", g.look(3, "ir.example.com"), epP1)
}

// 6.5 item 1: a location that left the set is the Bypass it was, whether its exits work or
// not: a rule the compiler marked. It fails when the second pass also forgives the mark.
// (A location out of the pair's bitmap is TestALocationThatIsNotUsableBypassesAndWritesNoGrant.)
func TestARuleMarkedUnavailableStaysBypass(t *testing.T) {
	w, g, _, l := downWorld(t, bothLocations)
	for _, list := range []*sock.Locations{allUpList(), downAt(5)} {
		g.OnLocations(list)
		wantA(t, "marked", w.dot(epFlag, "pub.example.com", dns.TypeA), "93.184.216.34")
		e := one(t, l, "marked")
		if e.Action != sharedpolicy.ActionBypass || e.Flags&sharedpolicy.FlagLocationUnavailable == 0 || g.Table().Holders() != 0 {
			t.Fatalf("action %v flags %v holders %d", e.Action, e.Flags.Names(), g.Table().Holders())
		}
	}
}

// 6.5 item 3: the Domain Test says what a query would get, and writes nothing. It fails when
// it keeps its own copy of the evaluation steps.
func TestTheDomainTestOfADownLocationSaysWhatAQueryGets(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	check := func(label string, ep byte, action sharedpolicy.Action, flagged bool, ttl uint32, addrs ...string) {
		t.Helper()
		r := domainTest(t, w, ep, "pub.example.com", uint32(dns.TypeA), "")
		var got []string
		for _, a := range r.Answers {
			got = append(got, a.Data)
			if ttl != 0 && a.Ttl != ttl {
				t.Fatalf("%s: TTL %d", label, a.Ttl)
			}
		}
		if r.Action != commonv1.Action(action) || slices.Contains(r.Flags, "location_unavailable") != flagged || !slices.Equal(got, addrs) {
			t.Fatalf("%s: action %v flags %v answers %v", label, r.Action, r.Flags, got)
		}
	}
	check("up", epP1, sharedpolicy.ActionRedirect, false, 60, selfDNSIP, peerProxyIP)
	g.OnLocations(downAt(5))
	check("down", epP1, sharedpolicy.ActionRedirect, true, downTTL, selfDNSIP)
	check("marked", epFlag, sharedpolicy.ActionBypass, true, 0, "93.184.216.34")
	if n := g.Table().Holders(); n != 0 {
		t.Fatalf("a Domain Test wrote %d holders", n)
	}
}

// 6.5 item 5: down pages are connections of kind 2 under their caps. Over the cap of an
// Endpoint the connection gets no verdict, and none of them is charged to an exit.
func TestDownPagesAreCapped(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	g.OnLocations(downAt(5))
	w.dot(epP1, "pub.example.com", dns.TypeA)
	limit := g.lim.BlockEndpoint
	for i := 1; i <= limit; i++ {
		wantPage(t, "under the cap", g.look(uint64(i), "pub.example.com"), epP1)
	}
	if v := g.look(uint64(limit+1), "pub.example.com"); v.Kind != sock.VerdictNone {
		t.Fatalf("over the cap: %+v", v)
	}
	if k1, k2 := g.Conns().Open(); k1 != 0 || k2 != limit || g.Conns().NodeOpen() != 0 {
		t.Fatalf("open %d %d node %d", k1, k2, g.Conns().NodeOpen())
	}
	for _, exit := range []string{"exit0005", "exit005b", "exit005c"} {
		if n := g.Conns().ExitOpen(exit); n != 0 {
			t.Fatalf("%s holds %d places", exit, n)
		}
	}
	if n := g.count("down_page"); n != uint64(limit) {
		t.Fatalf("down_page %d", n)
	}
	g.Closed(&sock.LinkClosed{IDs: []uint64{1}})
	wantPage(t, "a place is free again", g.look(uint64(limit+2), "pub.example.com"), epP1)
}

// A Full row of a down location carries no true answer, as the row of a working Redirect
// does not: the first pass asked for it only to build a Bypass that was then not given. The
// control is the same name out of the set, where the true answer is what was sent.
func TestAFullRowOfADownLocationHasNoTrueAnswer(t *testing.T) {
	for _, c := range []struct {
		bitmap byte
		truth  bool
	}{{bothLocations, false}, {onlyLocation6, true}} {
		w, g, _, l := downWorld(t, c.bitmap)
		g.OnLocations(downAt(5))
		w.dot(epFull, "pub.example.com", dns.TypeA)
		e := one(t, l, "full")
		if e.Level != lvlFull {
			t.Fatalf("level %v", e.Level)
		}
		if e.AnswerAddr.IsValid() != c.truth {
			t.Fatalf("bitmap %x: AnswerAddr %v", c.bitmap, e.AnswerAddr)
		}
	}
}

// deadUpstream is the resolver of a node whose way out is down: it counts what it is asked
// and answers with a failure, which no cache keeps. The background A of a new holder is
// switched off, so that every ask counted is one a caller waited for.
type deadUpstream struct{ asked atomic.Int32 }

func (d *deadUpstream) Lookup(_ context.Context, n names.Name, _ uint16, _ sharedpolicy.ResolveParams) (*sharedpolicy.TrueAnswer, error) {
	d.asked.Add(1)
	return &sharedpolicy.TrueAnswer{RCode: sharedpolicy.RCodeServFail, Failed: true, Chain: []names.Name{n}}, nil
}

func killUpstream(w *world, g *Grants) *deadUpstream {
	for len(g.warm) < cap(g.warm) {
		g.warm <- struct{}{}
	}
	d := &deadUpstream{}
	w.h.cfg.Resolver = d
	return d
}

// answerForwardOf sends what is queued and answers the forward of one name with result.
func answerForwardOf(t *testing.T, g *Grants, rec *agentRec, name, result string) {
	t.Helper()
	g.sendForwards()
	for _, m := range rec.of(sock.TypeGrantOut) {
		var f peerv1.GrantForward
		if err := proto.Unmarshal(m.GrantOut.Forward, &f); err != nil {
			t.Fatal(err)
		}
		if bytes.Equal(f.NameWire, wn(name)) {
			g.OnAgent(&sock.Msg{Type: sock.TypeGrantSent, GrantSent: &sock.GrantSent{GrantID: f.GrantId, Result: result}})
			return
		}
	}
	t.Fatalf("no forward of %s", name)
}

// 6.5 item 3: a down location makes nobody wait for the upstream. A rule or a bare Default
// Rule is answered with no lookup at all, as when its location works. A CNAME walk and a
// destination rule need the answer either way, and ask for it once across both passes and the
// redo of an alone Grant. A receiver refuses a forward for the down location without asking.
// It fails when the first pass does its lookup before the health is looked at (one ask where
// none is allowed), when the query's answers are not remembered or the redo asks the
// handler's resolver (two asks), and when the receiver goes to AcceptGrant first.
func TestADownRedirectDoesNotWaitForALookup(t *testing.T) {
	w, g, rec, l := downWorld(t, bothLocations)
	dead := killUpstream(w, g)
	g.OnLocations(downAt(5, 6))
	asks := func(what string, want int32, f func()) {
		t.Helper()
		before := dead.asked.Load()
		f()
		if n := dead.asked.Load() - before; n != want {
			t.Fatalf("%s: %d lookups, want %d", what, n, want)
		}
	}
	for _, c := range []struct {
		what string
		ep   byte
		name string
		want int32
		aaaa int32
	}{
		{"a fixed location", epP1, "pub.example.com", 0, 0},
		{"Auto", epAuto, "pub2.example.com", 0, 0},
		{"Random", epRand, "pub3.example.com", 0, 0},
		{"a bare Default Rule", epDefOnly, "default.example.com", 0, 0},
		{"a Default Rule with a CNAME walk", epDef, "walk.example.com", 1, 1},
		// A destination rule reads the A set of the name (SC 5.8), so an AAAA asks twice.
		{"a destination rule", epGeo, "geo.example.com", 1, 2},
	} {
		asks(c.what, c.want, func() {
			wantA(t, c.what, w.dot(c.ep, c.name, dns.TypeA), selfDNSIP)
		})
		if e := one(t, l, c.what); !isDownRow(e) {
			t.Fatalf("%s: action %v flags %v", c.what, e.Action, e.Flags.Names())
		}
		asks(c.what+", AAAA", c.aaaa, func() {
			shortNegative(t, c.what, w.dot(c.ep, c.name, dns.TypeAAAA))
		})
		l.take()
	}
	answerForwardOf(t, g, rec, "walk.example.com", sock.GrantRefused)
	asks("the redo of an alone Grant", 1, func() {
		wantA(t, "alone", w.dot(epDef, "walk.example.com", dns.TypeA), selfDNSIP)
	})

	fw, _ := proto.Marshal(&peerv1.GrantForward{GrantId: bytes.Repeat([]byte{9}, 16), EndpointId: bytes.Repeat([]byte{epP1}, 16),
		SourcePrefix: append(netip.MustParseAddr("127.0.0.77").AsSlice(), 32), NameWire: wn("pub.example.com"),
		Location: 5, GrantKind: 1, ExpiresAt: time.Now().Add(time.Hour).Unix(), SenderConfigSeq: 7})
	asks("a forward for a down location", 0, func() {
		if g.acceptForward(fw, [16]byte(storetest.NodeID(1))) {
			t.Fatal("a receiver on which the location is down took the forward")
		}
	})
}

// 6.5 item 4: when the whole set of an Auto or Random Grant goes down on this node, the entry
// keeps the location it names, so that the peer that took the forward still gets the client
// and no new forward is made. It fails when the second pass makes a pick of its own (the
// lowest wire id, or the day hash over the whole set), and when the redo of an alone Grant
// puts that pick in the row.
func TestADownSetKeepsTheLocationOfItsGrant(t *testing.T) {
	for _, c := range []struct {
		label, name, result string
		ep                  byte
	}{
		{"Auto, taken", "pub2.example.com", sock.GrantAccepted, epAuto},
		{"Auto, alone", "pub2.example.com", sock.GrantRefused, epAuto},
		{"Random, taken", "pub3.example.com", sock.GrantAccepted, epRand},
		{"Random, alone", "pub3.example.com", sock.GrantRefused, epRand},
	} {
		t.Run(c.label, func(t *testing.T) {
			w, g, rec, l := downWorld(t, bothLocations)
			w.setNow(time.Now())
			// pick is what the second pass would choose on its own: the live one is the other.
			pick := uint16(5)
			if c.ep == epRand {
				pick = sharedlocations.RandomPick([]uint16{5, 6}, [16]byte(bytes.Repeat([]byte{c.ep}, 16)), wn(c.name), w.now().Unix())
			}
			live := 5 + 6 - pick
			g.OnLocations(downAt(uint32(pick)))
			w.dot(c.ep, c.name, dns.TypeA)
			if e := one(t, l, "setup"); e.Location != live || e.Flags&sharedpolicy.FlagLocationUnavailable != 0 {
				t.Fatalf("setup: location %d flags %v", e.Location, e.Flags.Names())
			}
			answerForwardOf(t, g, rec, c.name, c.result)
			g.OnLocations(downAt(5, 6))
			want := peerProxyIP
			if c.result == sock.GrantRefused {
				want = selfDNSIP
			}
			wantA(t, c.label, w.dot(c.ep, c.name, dns.TypeA), want)
			if e := one(t, l, c.label); !isDownRow(e) || e.Location != live {
				t.Fatalf("location %d flags %v, want %d", e.Location, e.Flags.Names(), live)
			}
			if out, ok := g.Table().Live(wn(c.name), srcLocal); !ok || out.Location != live {
				t.Fatalf("the entry moved: %+v", out)
			}
			g.sendForwards()
			if n := len(rec.of(sock.TypeGrantOut)); n != 1 {
				t.Fatalf("%d forwards", n)
			}
		})
	}
}

// The location a Grant keeps is its own Endpoint's. Another tenant behind the same address
// decides for itself, which its Domain Test shows, since that writes no Grant. Its query joins
// the entry, as it may, and then its row names the location its connections are cut on, the
// entry's. It fails when the live location is taken from whatever entry the address has.
func TestADownSetDoesNotReadAnotherTenantsGrant(t *testing.T) {
	w, g, _, l := downWorld(t, bothLocations)
	g.OnLocations(downAt(5))
	w.dot(epAuto, "pub2.example.com", dns.TypeA)
	l.take()
	g.OnLocations(downAt(5, 6))
	if r := domainTest(t, w, epAuto2, "pub2.example.com", uint32(dns.TypeA), ""); r.Location != 5 {
		t.Fatalf("tenant 2's own decision was given tenant 1's location: %d %v", r.Location, r.Flags)
	}
	wantA(t, "tenant 2", w.dot(epAuto2, "pub2.example.com", dns.TypeA), selfDNSIP)
	if e := one(t, l, "tenant 2"); !isDownRow(e) || e.Location != 6 {
		t.Fatalf("the row does not name the location the connection is cut on: %d %v", e.Location, e.Flags.Names())
	}
	if out, ok := g.Table().Live(wn("pub2.example.com"), srcLocal); !ok || out.Location != 6 {
		t.Fatalf("tenant 1's entry moved: %+v", out)
	}
}

// 6.5 item 5: the checks of the name and its address come before the page, so a name whose
// true answer the Sanity Gate refuses as private or loopback gets no verdict, down as up. It
// fails when the location is looked at first.
func TestAPrivateAnswerOfADownRedirectGetsNoPage(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	w.h.cfg.GateClass = w.res.GateClass
	g.OnLocations(downAt(5))
	for i, name := range []string{"private.example.com", "loop.example.com"} {
		wantA(t, name, w.dot(epP1, name, dns.TypeA), selfDNSIP)
		g.waitWarm(t)
		if v := g.look(uint64(i+1), name); v.Kind != sock.VerdictNone {
			t.Fatalf("%s: %+v", name, v)
		}
	}
	if n := g.count("down_page"); n != 0 {
		t.Fatalf("%d pages for private names", n)
	}
}

// sharedForward is a GrantForward of the pair node for the source the tests ask from.
func sharedForward(t *testing.T, w *world, ep byte, name string, location uint32) []byte {
	t.Helper()
	b, err := proto.Marshal(&peerv1.GrantForward{GrantId: bytes.Repeat([]byte{ep}, 16), EndpointId: bytes.Repeat([]byte{ep}, 16),
		SourcePrefix: append(srcLocal.AsSlice(), 32), NameWire: wn(name), Location: location, GrantKind: 1,
		ExpiresAt: w.now().Add(time.Hour).Unix(), SenderConfigSeq: 7})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// 6.5 item 3 with 4.2: the Grant of a down location holds its (name, source) entry, and that must
// not send another account behind the same address to the site. P1 redirects the name to
// location 5 alone, Auto draws from {5, 6}, and 5 is down. Auto joins the entry and gets the page
// although 6 works, because one name behind one address has one outcome; it does so whether it
// comes new or already held the entry while 5 worked. It fails when the join test of a query sees
// the real health (Auto is refused and answered the true address), when the answer of that join is
// not cut down and flagged, and when the redo of an alone Grant names Auto's own pick. P2, whose
// rule does not have location 5, is refused as with every location up, which fails when a down
// location is joined by any holder at all. A forward keeps the real health on its receiver.
func TestADownGrantDoesNotSendAnotherTenantDirect(t *testing.T) {
	for label, before := range map[string]bool{"Auto asks during the outage": false, "Auto held the entry before it": true} {
		t.Run(label, func(t *testing.T) {
			w, g, rec, l := downWorld(t, bothLocations)
			if !before {
				g.OnLocations(downAt(5))
			}
			w.dot(epP1, "pub.example.com", dns.TypeA)
			if before {
				wantA(t, "while 5 works", w.dot(epAuto, "pub.example.com", dns.TypeA), selfDNSIP, peerProxyIP)
				g.OnLocations(downAt(5))
			}
			l.take()
			asks := func(what string) {
				t.Helper()
				r := w.dot(epAuto, "pub.example.com", dns.TypeA)
				wantA(t, what, r, selfDNSIP)
				if got := answerTTLs(r.Msg); got[0] != downTTL {
					t.Fatalf("%s: TTL %v", what, got)
				}
				if e := one(t, l, what); !isDownRow(e) || e.Location != 5 {
					t.Fatalf("%s: action %v location %d flags %v", what, e.Action, e.Location, e.Flags.Names())
				}
			}
			for i := range 3 {
				w.advance(time.Second)
				asks("round " + itoa(i))
				wantPage(t, "shared", g.look(uint64(i+1), "pub.example.com"), epAuto)
				w.dot(epP1, "pub.example.com", dns.TypeA)
				l.take()
			}
			if n := g.Table().Holders(); n != 2 {
				t.Fatalf("%d holders", n)
			}

			g.sendForwards()
			for _, m := range rec.of(sock.TypeGrantOut) {
				var f peerv1.GrantForward
				if err := proto.Unmarshal(m.GrantOut.Forward, &f); err != nil {
					t.Fatal(err)
				}
				g.OnAgent(&sock.Msg{Type: sock.TypeGrantSent, GrantSent: &sock.GrantSent{GrantID: f.GrantId, Result: sock.GrantRefused}})
			}
			asks("alone")

			wantA(t, "a rule without location 5", w.dot(epP2, "pub.example.com", dns.TypeA), "93.184.216.34")
			if e := one(t, l, "P2"); e.Flags&sharedpolicy.FlagGrantRefused == 0 {
				t.Fatalf("P2: flags %v", e.Flags.Names())
			}
			if g.acceptForward(sharedForward(t, w, epAuto2, "pub.example.com", 6), [16]byte(storetest.NodeID(1))) {
				t.Fatal("a receiver judged a forward as if its down location were up")
			}
		})
	}
}

// Two accounts on Auto {5, 6} behind one address share one entry, so one location. When it dies
// and the other works, the first to ask moves the entry and both reach the exit: no answer of
// either is the true address, and neither is left on the page. It fails when the entry cannot move
// (the first to ask joins the dead location and is cut although its rule has a working one), and
// when a holder's set is the healthy one of the moment it was written, for a Grant decided here
// and for one the pair node forwarded.
func TestAutoHoldersLeaveADownLocationTogether(t *testing.T) {
	const name = "pub2.example.com"
	ask := func(w *world, ep byte) { w.dot(ep, name, dns.TypeA) }
	for label, setup := range map[string]func(t *testing.T, w *world, g *Grants){
		"one dies": func(_ *testing.T, w *world, _ *Grants) {
			ask(w, epAuto)
			ask(w, epAuto2)
		},
		"the whole set down, the other returns first": func(_ *testing.T, w *world, g *Grants) {
			ask(w, epAuto)
			ask(w, epAuto2)
			g.OnLocations(downAt(5, 6))
			ask(w, epAuto)
			ask(w, epAuto2)
		},
		"the other was down when both last asked": func(_ *testing.T, w *world, g *Grants) {
			g.OnLocations(downAt(6))
			ask(w, epAuto)
			ask(w, epAuto2)
		},
		"one copy came from the pair node while the other was down": func(t *testing.T, w *world, g *Grants) {
			g.OnLocations(downAt(6))
			ask(w, epAuto)
			if !g.acceptForward(sharedForward(t, w, epAuto2, name, 5), [16]byte(storetest.NodeID(1))) {
				t.Fatal("setup: the forward is refused")
			}
		},
	} {
		t.Run(label, func(t *testing.T) {
			w, g, _, l := downWorld(t, bothLocations)
			setup(t, w, g)
			if out, ok := g.Table().Live(wn(name), srcLocal); !ok || out.Location != 5 {
				t.Fatalf("setup: the entry is on %+v", out)
			}
			l.take()
			g.OnLocations(downAt(5))
			for i, ep := range []byte{epAuto, epAuto2} {
				w.advance(time.Second)
				wantA(t, "the other works", w.dot(ep, name, dns.TypeA), selfDNSIP, peerProxyIP)
				if e := one(t, l, "moved"); e.Flags&(sharedpolicy.FlagLocationUnavailable|sharedpolicy.FlagGrantRefused) != 0 || e.Location != 6 {
					t.Fatalf("Endpoint %d: location %d flags %v", ep, e.Location, e.Flags.Names())
				}
				wantExit(t, "moved", g.look(uint64(i+1), name), "127.0.0.20:20003")
			}
		})
	}
}

// twoNodes is the pair with the peer's Grants real, on one clock. The query is of P1, whose rule
// has location 5, from the address of its claim.
const (
	pairName = "pub.example.com"
	ownNode  = "8.8.8.8" // the primary's PROXY_IP
)

func twoNodes(t *testing.T) (a, b *pnode, later func(time.Duration), restartPeer func() *pnode) {
	t.Helper()
	a, b = newPNode(t, 0), newPNode(t, 1)
	start := time.Now().Truncate(time.Second)
	a.w.setNow(start)
	b.w.setNow(start)
	// Nobody carries a forward while a query waits here, unless a test makes somebody do it.
	a.g.confirmFor = time.Millisecond
	cur, passed := b, time.Duration(0)
	later = func(d time.Duration) {
		passed += d
		a.w.advance(d)
		cur.w.advance(d)
	}
	restartPeer = func() *pnode {
		cur = newPNode(t, 1)
		cur.w.setNow(start.Add(passed))
		return cur
	}
	return a, b, later, restartPeer
}

// 6.5 item 4: a down answer names the peer alone only while the peer's word is fresh. Its Grants
// are memory: after a restart of its dns the copy is gone and nothing says so, and an answer that
// still named it would send the visitor to a close with no byte, with no page, for hours. It fails
// when an old acceptance is trusted (the peer's address is answered to a query that nobody
// confirmed), when the holder is not offered again (the restarted peer stays without the copy), and
// when a query does not wait for the peer's word (a device that asks every ten minutes gets our
// page for ever, although the peer serves the site).
func TestADownAnswerTrustsThePeerOnlyWhileItsWordIsFresh(t *testing.T) {
	a, b, later, restartPeer := twoNodes(t)
	src := "127.0.0." + itoa(int(epP1))
	ask := func(what, want string) {
		t.Helper()
		wantA(t, what, a.w.plain(epP1, pairName, dns.TypeA), want)
	}
	wantA(t, "up", a.w.plain(epP1, pairName, dns.TypeA), ownNode, peerProxyIP)
	a.pump(b)

	b = restartPeer()
	a.g.OnLocations(downAt(5))
	later(3 * time.Minute)
	if n := len(b.holdersOf(src, pairName)); n != 0 {
		t.Fatalf("setup: the restarted peer holds %d", n)
	}
	ask("the acceptance is three minutes old", ownNode)
	a.pump(b)
	if n := len(b.holdersOf(src, pairName)); n != 1 {
		t.Fatalf("the peer did not get the copy back: %d holders", n)
	}
	ask("confirmed again", peerProxyIP)

	// The forward now travels while the query waits, over the worker that sends them.
	peer := b
	send := a.g.o.Send
	a.g.o.Send = func(m *sock.Msg) bool {
		var f peerv1.GrantForward
		if m.Type == sock.TypeGrantOut && proto.Unmarshal(m.GrantOut.Forward, &f) == nil {
			res := sock.GrantRefused
			if peer.g.acceptForward(m.GrantOut.Forward, a.self) {
				res = sock.GrantAccepted
			}
			a.g.OnAgent(&sock.Msg{Type: sock.TypeGrantSent, GrantSent: &sock.GrantSent{GrantID: f.GrantId, Result: res}})
		}
		return send(m)
	}
	a.g.confirmFor = 10 * time.Second // ends at the answer, long before this
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { defer close(stopped); a.g.Run(ctx) }()
	t.Cleanup(func() { cancel(); <-stopped })
	for i := range 2 {
		later(10 * time.Minute)
		ask("a query every ten minutes, "+itoa(i), peerProxyIP)
	}
}

// The same stale word, with the location up and our own proxy not listening: the answer then
// names the peer alone, so the peer is asked again and a restarted one gets the copy back. It
// fails when only a down location makes the node ask.
func TestARestartedPeerGetsTheCopyBackWhileOwnProxyIsDown(t *testing.T) {
	a, b, later, restartPeer := twoNodes(t)
	src := "127.0.0." + itoa(int(epP1))
	wantA(t, "up", a.w.plain(epP1, pairName, dns.TypeA), ownNode, peerProxyIP)
	a.pump(b)
	b = restartPeer()
	a.g.listening.Store(false)
	later(3 * time.Minute)
	wantA(t, "own proxy down", a.w.plain(epP1, pairName, dns.TypeA), peerProxyIP)
	a.pump(b)
	if n := len(b.holdersOf(src, pairName)); n != 1 {
		t.Fatalf("the peer did not get the copy back: %d holders", n)
	}
}

// 6.5 item 4: a peer that does not confirm (the location is down there too) takes the trust from
// its copy and nothing else. It fails when the refusal of an ask makes the holder alone: then a
// node whose own proxy cannot show the page answers the true address, and both addresses do not
// come back with the location. It also fails when the peer is not asked at all.
func TestARefusedConfirmationDoesNotMakeTheHolderAlone(t *testing.T) {
	a, b, later, _ := twoNodes(t)
	ask := func(what string, want ...string) {
		t.Helper()
		wantA(t, what, a.w.plain(epP1, pairName, dns.TypeA), want...)
	}
	ask("up", ownNode, peerProxyIP)
	a.pump(b)
	a.g.OnLocations(downAt(5))
	b.g.OnLocations(downAt(5))
	later(90 * time.Second)
	ask("accepted 90 s ago", peerProxyIP)
	a.pump(b)
	ask("the peer did not confirm", ownNode)
	a.g.listening.Store(false)
	ask("own proxy down", peerProxyIP)
	a.g.listening.Store(true)
	a.g.OnLocations(allUpList())
	ask("back", ownNode, peerProxyIP)
}

// 6.5 item 4: a UDP query with no cookie writes nothing and so cannot ask the peer. When only the
// age of the acceptance keeps the peer out of its answer it is sent to TCP, where the query asks.
// It fails when such a query is answered with our own address for as long as the Grant lives, so
// that a router with no cookie never reaches the other node's exits.
func TestAnUnvalidatedQueryWithAnOldAcceptanceGoesToTCP(t *testing.T) {
	a, b, later, _ := twoNodes(t)
	udp := func() listen.Reply {
		return a.w.call(qopt{t: listen.UDP, src: "127.0.0." + itoa(int(epP1))}, pairName, dns.TypeA)
	}
	wantA(t, "tcp first", a.w.plain(epP1, pairName, dns.TypeA), ownNode, peerProxyIP)
	a.pump(b)
	a.g.OnLocations(downAt(5))
	later(time.Minute)
	wantA(t, "udp, fresh", udp(), peerProxyIP)
	later(2 * time.Minute)
	if r := udp(); r.Msg == nil || !r.Msg.Truncated || len(r.Msg.Answer) != 0 {
		t.Fatalf("udp with an old acceptance: %v", r.Msg)
	}
	wantA(t, "the retry over TCP asks", a.w.plain(epP1, pairName, dns.TypeA), ownNode)
	a.pump(b)
	wantA(t, "udp, confirmed", udp(), peerProxyIP)
}

// 6.5 item 3, two accounts behind one address: V's own decision is a down one (Auto over 5 and 6,
// both down) and it joins the entry M's fixed rule put on 6. V's row names 6, where its connections
// are cut, and not the 5 its own pick would be: also in the redo of an alone Grant. It fails when
// the location is corrected only for a decision that was healthy, and when the corrected location
// is not kept for the redo.
func TestTheRowOfADownJoinerNamesTheEntrysLocation(t *testing.T) {
	w, g, rec, l := downWorld(t, bothLocations)
	g.OnLocations(downAt(5, 6))
	wantA(t, "M", w.dot(epP2, pairName, dns.TypeA), selfDNSIP)
	w.advance(time.Second) // V decides later: its account signs the page of the shared entry
	l.take()
	row := func(what string) {
		t.Helper()
		wantA(t, what, w.dot(epAuto, pairName, dns.TypeA), selfDNSIP)
		if e := one(t, l, what); !isDownRow(e) || e.Location != 6 {
			t.Fatalf("%s: action %v location %d flags %v", what, e.Action, e.Location, e.Flags.Names())
		}
	}
	row("joins")
	g.sendForwards()
	for _, m := range rec.of(sock.TypeGrantOut) {
		var f peerv1.GrantForward
		if err := proto.Unmarshal(m.GrantOut.Forward, &f); err != nil {
			t.Fatal(err)
		}
		g.OnAgent(&sock.Msg{Type: sock.TypeGrantSent, GrantSent: &sock.GrantSent{GrantID: f.GrantId, Result: sock.GrantRefused}})
	}
	row("alone")
	wantPage(t, "cut on 6", g.look(1, pairName), epAuto)
}

// 6.5 item 4: the peer had the location down too when it was first offered the holder, so it
// refused. Our own location returns first: the up answers must not leave the peer out for the ten
// minutes of an ordinary refusal once it can take the Grant. It fails when a refusal of an offer
// made during our outage is kept that long.
func TestARefusalDuringAnOutageIsNotKeptForTenMinutes(t *testing.T) {
	a, b, later, _ := twoNodes(t)
	ask := func(what string, want ...string) {
		t.Helper()
		wantA(t, what, a.w.plain(epP1, pairName, dns.TypeA), want...)
	}
	a.g.OnLocations(downAt(5))
	b.g.OnLocations(downAt(5))
	ask("both down", ownNode)
	a.pump(b)
	a.g.OnLocations(allUpList())
	ask("ours is back, the peer refused", ownNode)
	b.g.OnLocations(allUpList())
	later(61 * time.Second)
	ask("offered again", ownNode)
	a.pump(b)
	ask("the peer took it", ownNode, peerProxyIP)
}

// 6.5 item 4: a refusal from before our outage (the location was down on the peer alone) must not
// keep the visitor on our page once the peer serves the site and we do not. It fails when an alone
// holder waits the ten minutes although the answer now rests on the peer, and when a query with no
// cookie, which cannot offer, is not sent to TCP to do it.
func TestAnAloneHolderIsOfferedAgainWhenOnlyThePeerCanServe(t *testing.T) {
	a, b, later, _ := twoNodes(t)
	ask := func(what string, want ...string) {
		t.Helper()
		wantA(t, what, a.w.plain(epP1, pairName, dns.TypeA), want...)
	}
	b.g.OnLocations(downAt(5))
	ask("up here, down on the peer", ownNode, peerProxyIP)
	a.pump(b)
	ask("refused", ownNode)
	a.g.OnLocations(downAt(5))
	b.g.OnLocations(allUpList())
	later(61 * time.Second)
	r := a.w.call(qopt{t: listen.UDP, src: "127.0.0." + itoa(int(epP1))}, pairName, dns.TypeA)
	if r.Msg == nil || !r.Msg.Truncated || len(r.Msg.Answer) != 0 {
		t.Fatalf("udp while the offer is due: %v", r.Msg)
	}
	ask("the retry over TCP offers", ownNode)
	a.pump(b)
	ask("named", peerProxyIP)
}

// An ask that finds no place in the queue never left this node, so it says nothing of the peer.
// It fails when the full queue takes the trust from the copy: then a wide outage answers our page
// to visitors whose site the peer serves.
func TestAnAskWithNoPlaceKeepsThePeersWord(t *testing.T) {
	a, b, later, _ := twoNodes(t)
	ask := func(what string, want ...string) {
		t.Helper()
		wantA(t, what, a.w.plain(epP1, pairName, dns.TypeA), want...)
	}
	ask("up", ownNode, peerProxyIP)
	a.pump(b)
	a.g.OnLocations(downAt(5))
	later(90 * time.Second)
	lim := grant.DefaultLimits()
	lim.ForwardQueue = 0
	a.g.fwd = grant.NewFwdQueue(lim)
	ask("the ask finds no place", peerProxyIP)
	ask("the next query", peerProxyIP)
}

// The page of a down location is marked as one (grant.Conn.Down), so that JudgeConns looks for the
// Redirect it came from; and a query that waits on a forward which a newer one replaced hears the
// newer one's answer. It fails when downVerdict does not mark the connection, and when the answer
// closes only the channel of the forward that was sent.
func TestADownPageIsMarkedAndAReplacedForwardIsAnswered(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	g.OnLocations(downAt(5))
	wantA(t, "down", w.dot(epP1, "pub.example.com", dns.TypeA), selfDNSIP)
	wantPage(t, "down", g.look(1, "pub.example.com"), epP1)
	if cn, ok := g.Conns().Get(1); !ok || !cn.Down {
		t.Fatal("the down page is not marked")
	}

	older, newer := make(chan struct{}), make(chan struct{})
	g.sent(&grant.FwdItem{Done: newer, Replaced: []chan struct{}{older}}, sock.GrantAccepted)
	for _, c := range []chan struct{}{older, newer} {
		select {
		case <-c:
		default:
			t.Fatal("a waiter was not answered")
		}
	}
}
