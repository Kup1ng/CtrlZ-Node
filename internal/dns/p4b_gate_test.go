package dns

// The tests of the P4b gate, part two (B12 test A and B), for the node's dns side:
// a location that is not usable (T-064), the real catalogue set at the verdict
// (T-526) and the Iranian destinations of 5.3 (T-528). They are container-free and
// run the real Handler, Grants table and policy resolver of newProxyWorld.

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	peerv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog/catalogtest"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

const directSocks = "127.0.0.20:20000" // locs(): the direct inbound

// plant writes a kind 1 Grant for a name as a stale or forged one would exist: with
// no query behind it, so only the verdict can stop it.
func (g *Grants) plant(t testing.TB, name string, ep byte, loc uint16) {
	t.Helper()
	res := g.Table().Put(&grant.PutReq{Name: wn(name), Source: srcLocal, Validated: true,
		Out:    grant.Outcome{Kind: grant.KindRedirect, Location: loc},
		Holder: grant.Holder{Endpoint: epID(ep), Account: epID(ep), Open: true}})
	if res.Verdict != grant.Ok {
		t.Fatalf("plant %s: %+v", name, res)
	}
}

// count reads one named counter of the node's stats.
func (g *Grants) count(name string) uint64 {
	for _, c := range g.Stats().Counters {
		if c.Name == name {
			return c.Value
		}
	}
	return 0
}

// scriptBackend is the identified resolver of a test that needs the A of a name to
// be chosen, to stall, and to be counted.
type scriptBackend struct {
	mu    sync.Mutex
	addrs map[string][]string
	stall map[string]bool
	hits  map[string]int
	ended int // exchanges that have returned, so a test can wait for a stalled one to end
}

func newScript(addrs map[string][]string) *scriptBackend {
	return &scriptBackend{addrs: addrs, stall: map[string]bool{}, hits: map[string]int{}}
}

func (b *scriptBackend) Route(*names.Name, uint16) string { return "" }

func (b *scriptBackend) hitCount(name string) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.hits[name]
}

func (b *scriptBackend) waitEnded(t testing.TB, n int) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		b.mu.Lock()
		ok := b.ended >= n
		b.mu.Unlock()
		if ok {
			return
		}
	}
	t.Fatal("a stalled exchange did not end")
}

func (b *scriptBackend) setStall(name string, on bool) {
	b.mu.Lock()
	b.stall[name] = on
	b.mu.Unlock()
}

func (b *scriptBackend) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, string, error) {
	q := req.Question[0]
	name := strings.TrimSuffix(strings.ToLower(q.Name), ".")
	b.mu.Lock()
	b.hits[name]++
	stall, addrs := b.stall[name], b.addrs[name]
	b.mu.Unlock()
	if stall {
		<-ctx.Done()
		b.mu.Lock()
		b.ended++
		b.mu.Unlock()
		return nil, "", ctx.Err()
	}
	m := new(dns.Msg)
	m.SetReply(req)
	m.RecursionAvailable = true
	if q.Qtype != dns.TypeA {
		m.Ns = []dns.RR{soaFor("example.com.")}
		return m, "", nil
	}
	if len(addrs) == 0 {
		return nil, "", errors.New("no such name in the script")
	}
	for _, a := range addrs {
		m.Answer = append(m.Answer, rrA(q.Name, a))
	}
	return m, "", nil
}

// geoFn is a GeoIP view made of a function, so a test can make it stale or empty.
type geoFn func(netip.Addr) [2]byte

func (f geoFn) Country(a netip.Addr) [2]byte { return f(a) }
func (geoFn) ASN(netip.Addr) uint32          { return 64500 }

var iranIn = [2]byte{'I', 'R'}

// ---- T-064: a location that is not usable

// 4.4 on the node: when a location has no healthy config, or leaves the list, a
// Redirect to it is the built Bypass with location_unavailable and no Grant is
// written, whatever the nftables guard says. Another tenant that redirects to a
// location that is still usable keeps its Grant, and when the location returns the
// first tenant is granted again. A Grant made before the loss gives no verdict.
func TestALocationThatIsNotUsableBypassesAndWritesNoGrant(t *testing.T) {
	w, g, _ := newProxyWorld(t)
	l := &evlog{}
	w.h.cfg.Recorder = l

	// P1 and P2 each hold a Grant while both locations are healthy.
	w.dot(epP1, "pub.example.com", dns.TypeA)
	if g.Table().Holders() != 1 {
		t.Fatalf("setup: %d holders", g.Table().Holders())
	}
	l.take()

	withLocs := func(keep func(c *sock.LocationConfig) bool) *sock.Locations {
		in := locs(true, "127.0.0.20:20001")
		out := &sock.Locations{Guard: in.Guard, Direct: in.Direct}
		for _, c := range in.Configs {
			c := c
			if keep(&c) {
				out.Configs = append(out.Configs, c)
			}
		}
		return out
	}
	for label, v := range map[string]*sock.Locations{
		"no healthy config": withLocs(func(c *sock.LocationConfig) bool {
			if c.Location == 5 {
				c.Healthy = false
			}
			return true
		}),
		"the location left the list": withLocs(func(c *sock.LocationConfig) bool { return c.Location != 5 }),
	} {
		g.OnLocations(v)
		before := g.Table().Holders()
		wantA(t, label+": true answer", w.dot(epP1, "pub2.example.com", dns.TypeA), "93.184.216.35")
		if g.Table().Holders() != before {
			t.Fatalf("%s: a Grant was written for an unavailable location", label)
		}
		if _, ok := g.Table().Lookup(srcLocal, 64500, wn("pub2.example.com"), grant.WidthExact); ok {
			t.Fatalf("%s: the table holds a Grant for the name", label)
		}
		e := one(t, l, label)
		if e.Action != sharedpolicy.ActionBypass || e.Flags&sharedpolicy.FlagLocationUnavailable == 0 {
			t.Fatalf("%s: want Bypass with location_unavailable, got action %v flags %v", label, e.Action, e.Flags)
		}
		// The tenant whose location is still usable is granted as before.
		if got := aAddrs(w.dot(epP2, "pub3.example.com", dns.TypeA).Msg); len(got) != 2 || got[0] != selfDNSIP {
			t.Fatalf("%s: tenant 2's location is usable, its answer is %v", label, got)
		}
		if e := one(t, l, label+" tenant 2"); e.Flags&sharedpolicy.FlagLocationUnavailable != 0 {
			t.Fatalf("%s: tenant 2 was flagged", label)
		}
		g.Table().Drop(wn("pub3.example.com"), srcLocal, epID(epP2), [16]byte{}, [16]byte{})
		// The Grant written before the loss gives no verdict: no target is left for 5.
		if v := g.look(77, "pub.example.com"); v.Kind != sock.VerdictNone {
			t.Fatalf("%s: a Grant for a lost location gave a verdict: %+v", label, v)
		}
	}
	if g.count("no_location") == 0 {
		t.Fatal("the lookup of the old Grant was not stopped for want of a location")
	}
	// The location returns: the same tenant is granted again.
	g.OnLocations(locs(true, "127.0.0.20:20001"))
	if got := aAddrs(w.dot(epP1, "pub2.example.com", dns.TypeA).Msg); len(got) != 2 || got[0] != selfDNSIP {
		t.Fatalf("after the return: %v", got)
	}
	if e := one(t, l, "after the return"); e.Flags&sharedpolicy.FlagLocationUnavailable != 0 {
		t.Fatal("the flag stayed after the location returned")
	}
}

// ---- T-526: the real catalogue set at the verdict

// neverSet is a catalogue set whose never-proxied list holds the given suffixes, for a
// test that needs a list the shared fixture does not have.
func neverSet(t testing.TB, version uint64, suffixes ...string) *sharedpolicy.CatalogSet {
	t.Helper()
	key := [16]byte{9, byte(version)}
	var es []gtable.Entry
	for _, s := range suffixes {
		es = append(es, gtable.Entry{Name: wn(s)})
	}
	b, err := (&gtable.Builder{Kind: gtable.KindNoRedirect, CatalogVersion: version, Key: key, Entries: es}).Build()
	if err != nil {
		t.Fatal(err)
	}
	tb, err := gtable.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	cs, err := sharedpolicy.NewCatalogSet(&sharedpolicy.Catalog{NoRedirect: tb, Version: version, Key: key})
	if err != nil {
		t.Fatal(err)
	}
	return cs
}

// openFixtureSet opens the catalogue fixture (bank.example as a domain entry,
// host.example as an exact one) the way the node does.
func openFixtureSet(t testing.TB) *sharedpolicy.CatalogSet {
	t.Helper()
	w := catalogtest.New(t, 1, 1)
	dir := t.TempDir()
	w.Install(t, dir)
	set, err := catalog.Open(dir, w.Ref, catalog.OpenOptions{VerifyHash: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = set.Close() })
	return set.Policy
}

// useSet makes the handler judge as the node does (querypath): D42 reads the set in
// force at each call, and no set at all means every name is never-proxied.
func useSet(w *world, cur *atomic.Pointer[sharedpolicy.CatalogSet]) {
	w.h.cfg.NeverProxied = func(n names.Name) bool { return cur.Load().NeverProxied(n) }
}

// The verdict reads D42 from the real CatalogSet: a name on the list, a host entry, a
// name under .ir or the Persian TLD, a single-label name and metadata.google.internal
// give none for a Grant that exists (forged, or made before the list changed); a set
// that is replaced or missing moves the verdict at the next lookup, and the old set
// back gives the connection again.
func TestTheVerdictReadsTheRealCatalogueSet(t *testing.T) {
	w, g, _ := iranWorld(t, map[string][]string{"pub.example.com": {"93.184.216.34"}, "pub2.example.com": {"93.184.216.35"}, "sub.host.example": {"93.184.216.40"}})
	var cur atomic.Pointer[sharedpolicy.CatalogSet]
	v1 := openFixtureSet(t)
	cur.Store(v1)
	useSet(w, &cur)

	// A Grant that the query path made under v1, and forged ones for the rest.
	w.dot(epP1, "pub.example.com", dns.TypeA)
	if g.Table().Holders() != 1 {
		t.Fatal("setup: no Grant")
	}
	g.waitWarm(t)
	forged := []string{"bank.example", "www.bank.example", "a.b.bank.example", "host.example", "shop.ir", "x.xn--mgba3a4f16a",
		"intranet", "metadata.google.internal", "printer.lan"}
	for _, n := range forged {
		g.plant(t, n, epP1, 5)
	}
	id := uint64(100)
	look := func(name string) *sock.LinkVerdict { id++; return g.look(id, name) }

	if v := look("pub.example.com"); v.Kind != sock.VerdictProxy {
		t.Fatalf("the control name gave %+v", v)
	}
	g.plant(t, "sub.host.example", epP1, 5) // a host entry is the name alone
	if v := look("sub.host.example"); v.Kind != sock.VerdictProxy {
		t.Fatalf("sub.host.example is not on the list: %+v", v)
	}
	before := g.count("never_proxied")
	for _, n := range forged {
		if v := look(n); v.Kind != sock.VerdictNone {
			t.Errorf("%s: a forged Grant gave %+v", n, v)
		}
	}
	// Six of the names are on the list or under an Iranian TLD; the rest meet R9.
	if got := g.count("never_proxied") - before; got != 6 {
		t.Errorf("the set's NeverProxied stopped %d of the 6 names on it or under the Iranian TLDs", got)
	}

	// The set is replaced by one that lists the control name: the Grant made before
	// is now none, and a pass takes the holder out.
	cur.Store(neverSet(t, 2, "pub.example.com"))
	if v := look("pub.example.com"); v.Kind != sock.VerdictNone {
		t.Fatalf("a name added to the list after the Grant: %+v", v)
	}
	if v := look("sub.host.example"); v.Kind != sock.VerdictProxy {
		t.Fatalf("a name the new list does not hold: %+v", v)
	}
	g.pass()
	if _, ok := g.Table().Lookup(srcLocal, 64500, wn("pub.example.com"), grant.WidthExact); ok {
		t.Fatal("the pass kept the Grant of a never-proxied name")
	}

	g.plant(t, "sub.host.example", epP1, 5) // the pass took the planted holders, which no image backs
	// No set at all (a node that has not opened one) fails closed: nothing is proxied.
	cur.Store(nil)
	if v := look("sub.host.example"); v.Kind != sock.VerdictNone {
		t.Fatalf("with no set the verdict must be none: %+v", v)
	}
	// A set with no list is the same.
	cur.Store(&sharedpolicy.CatalogSet{Version: 3})
	if v := look("sub.host.example"); v.Kind != sock.VerdictNone {
		t.Fatalf("a set with no list: %+v", v)
	}
	cur.Store(v1)
	if v := look("sub.host.example"); v.Kind != sock.VerdictProxy {
		t.Fatalf("the list is back and the Grant stands: %+v", v)
	}
	// A local Redirect with no set is a Bypass: no Grant may be written.
	cur.Store(nil)
	w.dot(epP1, "pub2.example.com", dns.TypeA)
	if _, ok := g.Table().Lookup(srcLocal, 64500, wn("pub2.example.com"), grant.WidthExact); ok {
		t.Fatal("with no set a Redirect must be Bypass: no Grant may be written")
	}

	// Forwarded Grants meet the same list (4.5): the receiver judges the name with the set
	// it holds, so a pair peer that is out of date, or compromised, cannot plant a Grant
	// for a never-proxied name. bank.example is refused only by the set (the TLD rule
	// does not know it), which is what this checks.
	cur.Store(v1)
	peer := [16]byte(storetest.NodeID(1))
	fwd := func(name string) []byte {
		fw := &peerv1.GrantForward{GrantId: bytes.Repeat([]byte{9}, 16), EndpointId: bytes.Repeat([]byte{epP2}, 16),
			SourcePrefix: append(netip.MustParseAddr("127.0.0.77").AsSlice(), 32), NameWire: wn(name), Location: 6, GrantKind: 1,
			ExpiresAt: time.Now().Add(time.Hour).Unix(), SenderConfigSeq: 7}
		b, err := proto.Marshal(fw)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if g.acceptForward(fwd("bank.example"), peer) || g.acceptForward(fwd("www.bank.example"), peer) {
		t.Error("a forward for a name on the never-proxied list was accepted")
	}
	cur.Store(nil)
	if g.acceptForward(fwd("pub2.example.com"), peer) {
		t.Error("a forward was accepted while this node holds no catalogue set")
	}
	// The control: with the set back, the same forward is one the receiver would have
	// granted itself, so the two refusals above are the list's and nothing else's.
	cur.Store(v1)
	if !g.acceptForward(fwd("pub2.example.com"), peer) {
		t.Error("a forward for an ordinary name was refused with the set in force")
	}
}

// ---- T-528: Iranian destinations

func iranWorld(t *testing.T, addrs map[string][]string) (*world, *Grants, *scriptBackend) {
	t.Helper()
	w, g, _ := newProxyWorld(t)
	sb := newScript(addrs)
	w.res.Backend = sb
	w.h.cfg.GateClass = w.res.GateClass // as the node wires it: a refused class is none, an injected one is not
	return w, g, sb
}

// 5.3: any address in IR makes the only target the direct inbound with that numeric
// address, whatever the other addresses are and in whichever order; foreign ones go
// to the exit by name; an Iranian address that is private is none, and one that is
// injected is never dialled numerically.
func TestIranianAddressesGoDirectWhateverTheMix(t *testing.T) {
	w, g, _ := iranWorld(t, map[string][]string{
		"foreign.example.com":   {"93.184.216.34", "93.184.216.35"},
		"mixed.example.com":     {"93.184.216.34", "5.200.1.9"},
		"mixed2.example.com":    {"5.200.1.9", "93.184.216.34"},
		"private.example.com":   {"5.200.1.1", "192.168.1.5"},
		"inject.example.com":    {"10.10.34.5"},
		"injectir.example.com":  {"5.200.1.1", "10.10.34.5"},
		"loopback.example.com":  {"127.0.0.1"},
		"metadata.example.com":  {"169.254.169.254"},
		"private10.example.com": {"10.0.0.5"},
	})
	// A GeoIP that is wrong about the private and the injected ranges too.
	w.h.cfg.Geo = geoFn(func(a netip.Addr) [2]byte {
		if a.Is4() && (a.As4()[0] == 5 && a.As4()[1] == 200 || a.As4()[0] == 10 || a.As4()[0] == 192 || a.As4()[0] == 169) {
			return iranIn
		}
		return [2]byte{}
	})
	for n := range map[string]bool{"foreign.example.com": true, "mixed.example.com": true, "mixed2.example.com": true, "private.example.com": true,
		"inject.example.com": true, "injectir.example.com": true, "loopback.example.com": true, "metadata.example.com": true, "private10.example.com": true} {
		g.plant(t, n, epP1, 5)
	}
	id := uint64(0)
	look := func(name string) *sock.LinkVerdict { id++; return g.look(id, name) }

	if v := look("foreign.example.com"); v.Kind != sock.VerdictProxy || v.Targets[0].Socks != "127.0.0.20:20001" || v.Targets[0].Host != "foreign.example.com" {
		t.Fatalf("a foreign name goes to the exit by name: %+v", v)
	}
	for _, n := range []string{"mixed.example.com", "mixed2.example.com"} {
		v := look(n)
		if v.Kind != sock.VerdictProxy || len(v.Targets) != 1 || v.Targets[0].Socks != directSocks || v.Targets[0].Host != "5.200.1.9" {
			t.Errorf("%s: mixed addresses go direct to the Iranian one: %+v", n, v)
		}
	}
	// Private is never dialled, by address or by name, even when the GeoIP calls it Iranian.
	for _, n := range []string{"private.example.com", "loopback.example.com", "metadata.example.com", "private10.example.com"} {
		if v := look(n); v.Kind != sock.VerdictNone {
			t.Errorf("%s: an address that is not public gave %+v", n, v)
		}
	}
	// An injected address is a filtered name: through the exit by name, and never as a
	// numeric dial of the filter's own address, even when the GeoIP calls it Iranian.
	if v := look("inject.example.com"); v.Kind != sock.VerdictProxy || v.Targets[0].Socks == directSocks || v.Targets[0].Host != "inject.example.com" {
		t.Errorf("an injected address must go to the exit by name: %+v", v)
	}
	// The Sanity Gate refuses an answer that holds an injected address as a whole, so one
	// that sits beside an Iranian address is the filter's too: by name, never direct.
	if v := look("injectir.example.com"); v.Kind != sock.VerdictProxy || v.Targets[0].Socks == directSocks || v.Targets[0].Host != "injectir.example.com" {
		t.Errorf("injected beside an Iranian address: %+v", v)
	}
}

// 5.3: a resolver that does not answer sends the name to the exit within the 300 ms
// of D31 and is asked again in 60 s at the earliest, not before; when it answers by
// then with an Iranian address the name goes direct.
func TestAResolverThatDoesNotAnswerGoesToTheExitAndIsAskedAgainAfter60s(t *testing.T) {
	w, g, sb := iranWorld(t, map[string][]string{"slow.example.com": {"5.200.1.1"}})
	// The resolver's own deadline is far above the 300 ms wait, so a verdict that returns
	// in under 800 ms can only have been cut by aWait, not by the resolver giving up.
	w.res.Deadline = 3 * time.Second
	sb.setStall("slow.example.com", true)
	g.plant(t, "slow.example.com", epP1, 5)

	start := time.Now()
	v := g.look(1, "slow.example.com")
	if took := time.Since(start); took > 800*time.Millisecond {
		t.Fatalf("the verdict waited %v for a resolver that never answers (the wait is 300 ms)", took)
	}
	if v.Kind != sock.VerdictProxy || v.Targets[0].Socks != "127.0.0.20:20001" || v.Targets[0].Host != "slow.example.com" {
		t.Fatalf("no answer goes to the exit by name: %+v", v)
	}
	if sb.hitCount("slow.example.com") != 1 {
		t.Fatalf("%d lookups", sb.hitCount("slow.example.com"))
	}
	// Not asked again inside the minute, even though the resolver is back. The first fetch is
	// let finish first, so that a second lookup cannot join it and hide a repeated ask.
	sb.waitEnded(t, 1)
	sb.setStall("slow.example.com", false)
	w.advance(50 * time.Second) // the clock is real time plus this, and the stalled fetch took about 3 s of it: 53 s in all
	if v := g.look(2, "slow.example.com"); v.Kind != sock.VerdictProxy || v.Targets[0].Socks == directSocks {
		t.Fatalf("inside the minute: %+v", v)
	}
	if n := sb.hitCount("slow.example.com"); n != 1 {
		t.Fatalf("the resolver was asked again inside the minute: %d lookups", n)
	}
	w.advance(12 * time.Second)
	v = g.look(3, "slow.example.com")
	if n := sb.hitCount("slow.example.com"); n != 2 {
		t.Fatalf("the resolver was not asked again after the minute: %d lookups", n)
	}
	if v.Kind != sock.VerdictProxy || len(v.Targets) != 1 || v.Targets[0].Socks != directSocks || v.Targets[0].Host != "5.200.1.1" {
		t.Fatalf("an answer in time goes direct: %+v", v)
	}
}

// 5.3: a stale GeoIP and an empty one change only the route. The DNS answer the
// client gets is the same in every case, no verdict is refused, and the route is
// the exit by name unless the GeoIP says Iranian, in which case the address checked
// is the address dialled.
func TestStaleAndEmptyGeoIPChangeOnlyTheRoute(t *testing.T) {
	w, g, _ := iranWorld(t, map[string][]string{"ir.example.com": {"5.200.1.1"}, "pub.example.com": {"93.184.216.34"}})
	type route struct {
		geo     sharedpolicy.GeoView
		name    string
		socks   string
		host    string
		targets int
	}
	exit := func(name string) route { return route{name: name, socks: "127.0.0.20:20001", host: name, targets: 3} }
	cases := map[string]route{
		"fresh":            {geo: fakeGeo{}, name: "ir.example.com", socks: directSocks, host: "5.200.1.1", targets: 1},
		"no GeoIP at all":  exit("ir.example.com"),
		"an empty GeoIP":   exit("ir.example.com"),
		"stale, said so":   exit("ir.example.com"),
		"stale, said IR":   {geo: geoFn(func(netip.Addr) [2]byte { return iranIn }), name: "pub.example.com", socks: directSocks, host: "93.184.216.34", targets: 1},
		"stale, said none": exit("pub.example.com"),
	}
	geos := map[string]sharedpolicy.GeoView{
		"no GeoIP at all":  nil,
		"an empty GeoIP":   geoFn(func(netip.Addr) [2]byte { return [2]byte{} }),
		"stale, said so":   geoFn(func(a netip.Addr) [2]byte { return [2]byte{'D', 'E'} }),
		"stale, said none": geoFn(func(netip.Addr) [2]byte { return [2]byte{} }),
	}
	answers := map[string][]string{}
	id := uint64(0)
	for label, c := range cases {
		if gv, ok := geos[label]; ok {
			c.geo = gv
		}
		if c.geo == nil {
			w.h.cfg.Geo = nil
		} else {
			w.h.cfg.Geo = c.geo
		}
		got := aAddrs(w.dot(epP1, c.name, dns.TypeA).Msg)
		if prev, ok := answers[c.name]; ok && strings.Join(prev, ",") != strings.Join(got, ",") {
			t.Errorf("%s: the answer changed with the GeoIP: %v then %v", label, prev, got)
		}
		answers[c.name] = got
		if len(got) != 2 || got[0] != selfDNSIP {
			t.Errorf("%s: the client did not get the proxy addresses: %v", label, got)
		}
		id++
		v := g.look(id, c.name)
		if v.Kind != sock.VerdictProxy || len(v.Targets) != c.targets || v.Targets[0].Socks != c.socks || v.Targets[0].Host != c.host {
			t.Errorf("%s: route %+v, want %d target(s) from %s to %s", label, v, c.targets, c.socks, c.host)
		}
	}
}
