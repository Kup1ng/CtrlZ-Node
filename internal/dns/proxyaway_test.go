package dns

// The short stretch in which dns has no word from its proxy (p4b-proxy 4.4, proxyaway.go).
// Container-free, over the real Handler, Grants table and policy resolver of newProxyWorld, on a
// clock the test sets. The link's own calls (LinkUp, LinkDown, State) are made by hand; what a
// real proxy and a real restart of dns do is the lab's case dnsrestart.

import (
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

const (
	pubTrue     = "93.184.216.34" // the true address of pub.example.com
	trueTTLOver = downTTL + 1     // the fake upstream's records live far longer than a down answer
)

// restartedDNS is a restart of ctrlz-dns at the world's present time: new Grants with nothing in
// them and no word from a proxy. list is what the agent has sent so far, nil for nothing yet.
func restartedDNS(w *world, g *Grants, list *sock.Locations) *Grants {
	n := newGrants(w.h, g.o)
	if list != nil {
		n.OnLocations(list)
	}
	w.h.grants = n
	return n
}

// dnsAlone is the proxy world restarted, on a fixed clock, with a pair peer that is not usable
// (no key for it in the table), so that only this node's own proxy could be named.
func dnsAlone(t *testing.T) (*world, *Grants, *agentRec) {
	t.Helper()
	w, g, rec := newProxyWorld(t)
	w.setNow(time.Now().Truncate(time.Second))
	noPeer(w)
	return w, restartedDNS(w, g, allUpList()), rec
}

func noPeer(w *world) { w.h.srv.Load().img.PairTable().Nodes[1].SpkiSha256 = nil }

func says(g *Grants, listening bool) { g.State(&sock.LinkState{Listening: listening}) }

// listens brings up a proxy of the given run: it links and says that it listens.
func listens(g *Grants, run uint64) {
	g.LinkUp(run, nil)
	says(g, true)
}

// held asserts the answer of a Redirect that is on this node's own address.
func held(t *testing.T, what string, w *world, ep byte, name string) {
	t.Helper()
	wantA(t, what, w.dot(ep, name, dns.TypeA), selfDNSIP)
}

// direct asserts the site's own address, on a TTL no longer than a down answer's.
func direct(t *testing.T, what string, w *world, ep byte, name, address string) {
	t.Helper()
	r := w.dot(ep, name, dns.TypeA)
	wantA(t, what, r, address)
	for _, ttl := range answerTTLs(r.Msg) {
		if ttl > downTTL {
			t.Fatalf("%s: a Bypass for want of an address is kept for %d s", what, ttl)
		}
	}
}

// full asserts the site's own address with the site's own TTL.
func full(t *testing.T, what string, r listen.Reply, address string) {
	t.Helper()
	wantA(t, what, r, address)
	for _, ttl := range answerTTLs(r.Msg) {
		if ttl < trueTTLOver {
			t.Fatalf("%s: the site's TTL was cut to %d", what, ttl)
		}
	}
}

// 4.4: from the start of dns until the proxy listens, at most proxyGrace, a Redirect is
// answered with our own address and gets its Grant, with a location list or with none yet. It
// fails when the start gives no grace (the true address at once), when the link coming up or
// the "not listening" sent right after it ends the grace (the true address after LinkUp), when
// the grace does not end, and when a link that comes later renews it.
func TestARestartOfDNSHoldsARedirectUntilTheProxyListens(t *testing.T) {
	for name, list := range map[string]*sock.Locations{"with the location list": allUpList(), "no location list yet": nil} {
		t.Run(name, func(t *testing.T) {
			w, g, _ := newProxyWorld(t)
			w.setNow(time.Now().Truncate(time.Second))
			noPeer(w)
			before := w.dot(epP1, "pub.example.com", dns.TypeA)
			wantA(t, "before the restart", before, selfDNSIP)
			g = restartedDNS(w, g, list)
			// The TTL of the rule; with no list the location counts as down (6.5), at most downTTL.
			want := answerTTLs(before.Msg)[0]
			if list == nil {
				want = min(want, downTTL)
			}

			ask := func(what string) {
				t.Helper()
				r := w.dot(epP1, "pub.example.com", dns.TypeA)
				wantA(t, what, r, selfDNSIP)
				if got := answerTTLs(r.Msg); got[0] != want {
					t.Fatalf("%s: TTL %d, want %d", what, got[0], want)
				}
				for _, qt := range []uint16{dns.TypeAAAA, dns.TypeHTTPS} {
					if n := w.dot(epP1, "pub.example.com", qt).Msg; n.Rcode != dns.RcodeSuccess || len(n.Answer) != 0 {
						t.Fatalf("%s: type %d of a redirected name: %v", what, qt, n)
					}
				}
			}
			ask("before the link")
			if n := g.Table().Holders(); n != 1 {
				t.Fatalf("the Grant of the held answer: %d holders", n)
			}
			g.LinkUp(1, nil)
			ask("linked, no state yet")
			says(g, false)
			ask("linked, the proxy has no config yet")
			w.advance(proxyGrace - time.Millisecond)
			ask("just inside the grace")
			w.advance(time.Millisecond)
			direct(t, "the grace is over", w, epP1, "pub.example.com", pubTrue)
			g.LinkDown()
			g.LinkUp(2, nil)
			says(g, false)
			direct(t, "another link in the same absence", w, epP1, "pub.example.com", pubTrue)
			says(g, true)
			held(t, "the proxy listens", w, epP1, "pub.example.com")
		})
	}
}

// 4.4: a proxy that listened and goes away, by its link ending or by another taking its place,
// has proxyGrace from that moment. It fails when only a start of dns gives a grace, when the
// relink renews it (held 5 s after the relink and not after the loss), and when a replaced
// session, which calls no LinkDown, is not seen.
func TestARestartOfTheProxyHoldsARedirect(t *testing.T) {
	for name, lose := range map[string]func(*Grants){
		"the link ends":            func(g *Grants) { g.LinkDown() },
		"another proxy takes over": func(g *Grants) { g.LinkUp(2, nil) },
	} {
		t.Run(name, func(t *testing.T) {
			w, g, _ := dnsAlone(t)
			listens(g, 1)
			held(t, "up", w, epP1, "pub.example.com")
			lose(g)
			held(t, "gone", w, epP1, "pub.example.com")
			w.advance(3 * time.Second)
			g.LinkUp(3, nil)
			says(g, false)
			held(t, "relinked, not listening yet", w, epP1, "pub.example.com")
			w.advance(proxyGrace - 3*time.Second - time.Millisecond)
			held(t, "just inside the grace", w, epP1, "pub.example.com")
			w.advance(time.Millisecond)
			direct(t, "the grace is over", w, epP1, "pub.example.com", pubTrue)
			says(g, true)
			held(t, "back", w, epP1, "pub.example.com")
		})
	}
}

// 4.4: a proxy that goes away is given a grace twice in any lossWindow, so one restart is
// covered however soon after a start it comes, and one that crashes in a loop does not keep its
// sites closed. It fails when a first loss gets none because dns or the proxy has only just
// started, when only one loss in a window gets one, when every loss does, and when the window
// is not moved on with the graces that are given.
func TestAProxyThatDiesInALoopGetsTwoGracesAMinute(t *testing.T) {
	w, g, _ := dnsAlone(t)
	var run uint64
	var at time.Duration // since the start of dns
	to := func(d time.Duration) {
		w.advance(d - at)
		at = d
	}
	lose := func() {
		run++
		listens(g, run)
		g.LinkDown()
	}
	lose()
	held(t, "a restart right after dns started", w, epP1, "pub.example.com")
	to(proxyGrace)
	direct(t, "its grace is over", w, epP1, "pub.example.com", pubTrue)
	lose()
	held(t, "a second restart within the minute", w, epP1, "pub.example.com")
	to(2 * proxyGrace)
	direct(t, "its grace is over too", w, epP1, "pub.example.com", pubTrue)
	for i := range 4 { // the loop: from the third loss on, nothing is held
		to(time.Duration(3+i) * proxyGrace)
		lose()
		direct(t, "a turn of the loop", w, epP1, "pub.example.com", pubTrue)
	}
	listens(g, 100)
	held(t, "while it listens", w, epP1, "pub.example.com")
	to(lossWindow - time.Millisecond)
	lose()
	direct(t, "a moment inside the minute of the first", w, epP1, "pub.example.com", pubTrue)
	to(lossWindow)
	lose()
	held(t, "a minute after the first", w, epP1, "pub.example.com")
	to(lossWindow + time.Second)
	lose()
	direct(t, "the minute of the second is not over", w, epP1, "pub.example.com", pubTrue)
	to(lossWindow + proxyGrace)
	lose()
	held(t, "a minute after the second", w, epP1, "pub.example.com")
}

// 4.4: a proxy that says on a live link that it no longer listens cannot (the bind of a moved
// address failed): nothing is held for it, and its link ending later does not start a grace. It
// fails when such a frame is taken as a loss like any other.
func TestAProxyThatCannotListenGetsNoGrace(t *testing.T) {
	w, g, _ := dnsAlone(t)
	listens(g, 1)
	says(g, false)
	direct(t, "it cannot listen", w, epP1, "pub.example.com", pubTrue)
	g.LinkDown()
	direct(t, "its link ends too", w, epP1, "pub.example.com", pubTrue)
	g.LinkUp(2, nil)
	says(g, true)
	held(t, "it listens again", w, epP1, "pub.example.com")
}

// 4.4: a first bind that fails is said by the state frame (sock.ReasonBindDown), and
// the grace ends with it, though nothing listened before. It fails when only a proxy
// that listened before can end the grace (the site stays on our address), and when the
// frame without the mark, sent before the proxy has its config, ends it.
func TestAFirstBindThatFailsEndsTheGrace(t *testing.T) {
	w, g, _ := dnsAlone(t)
	g.LinkUp(1, nil)
	says(g, false)
	held(t, "no config tried yet", w, epP1, "pub.example.com")
	g.State(&sock.LinkState{Refused: []sock.Refusal{
		{Reason: "listen", Count: 1}, {Reason: sock.ReasonBindDown, Count: 1}}})
	direct(t, "it cannot listen", w, epP1, "pub.example.com", pubTrue)
	says(g, true)
	held(t, "the retry bound", w, epP1, "pub.example.com")
}

// 4.4: a usable peer is named at once, alone, in the grace as out of it. It fails when the
// grace puts our own address, on which nothing listens, before or in place of the peer's.
func TestAUsablePeerIsNamedDuringTheGrace(t *testing.T) {
	w, g, _ := newProxyWorld(t)
	w.setNow(time.Now().Truncate(time.Second))
	g = restartedDNS(w, g, allUpList())
	wantA(t, "start", w.dot(epP1, "pub.example.com", dns.TypeA), peerProxyIP)
	listens(g, 1)
	g.LinkDown()
	wantA(t, "the proxy gone", w.dot(epP1, "pub3.example.com", dns.TypeA), peerProxyIP)
}

// 4.4: a node with no PROXY_IP has no address to hold: it answers as before, the true address
// on the site's TTL, in the first second and later. It fails when such a node's Bypass is cut
// short.
func TestANodeWithNoAddressOfItsOwnIsNotHeld(t *testing.T) {
	w, g, _ := dnsAlone(t)
	w.h.cfg.Self = func() sharedpolicy.SelfAddrs {
		return sharedpolicy.SelfAddrs{DNSIP: netip.MustParseAddr(selfDNSIP)}
	}
	full(t, "in the first second", w.dot(epP1, "pub.example.com", dns.TypeA), pubTrue)
	w.advance(proxyGrace)
	full(t, "later", w.dot(epP1, "pub.example.com", dns.TypeA), pubTrue)
	if n := g.Table().Holders(); n != 0 {
		t.Fatalf("%d holders", n)
	}
}

// 4.4: a proxy_blocked PROXY_IP is still the one an answer names when there is no usable peer,
// so such a node is held like any other, after a start of dns and after a loss of its proxy. It
// fails when a blocked node is taken to have no address: the site's own address in the grace,
// and after it on the site's TTL.
func TestABlockedNodeWithNoPeerIsHeld(t *testing.T) {
	w, g, _ := dnsAlone(t)
	w.h.srv.Load().nodes[g.facts().Self].ProxyBlocked = true
	held(t, "in the first second", w, epP1, "pub.example.com")
	w.advance(proxyGrace)
	direct(t, "the grace is over", w, epP1, "pub.example.com", pubTrue)
	listens(g, 1)
	held(t, "the proxy listens", w, epP1, "pub.example.com")
	g.LinkDown()
	held(t, "the proxy gone", w, epP1, "pub.example.com")
}

// 4.4: the env of a query holds what the proxy was at its start, and the proxy can report
// before the query is decided. Such a query names our address, as a first decision and as the
// redo of a Grant that the peer refused. It fails when only the grace is asked for after the
// env was taken: the report ends the grace, so the query gets the site's own address the moment
// the proxy came up. The report is made from the node's probe of the peer, which fillSelf asks
// after it has read the proxy.
func TestAProxyThatReportsDuringAQueryIsNamed(t *testing.T) {
	for name, peerRefused := range map[string]bool{"a first decision": false, "the redo of a refused forward": true} {
		t.Run(name, func(t *testing.T) {
			w, g, rec, _ := downWorld(t, bothLocations)
			w.setNow(time.Now().Truncate(time.Second))
			g = restartedDNS(w, g, allUpList())
			g.LinkUp(1, nil) // linked, and not listening yet
			var reports atomic.Bool
			facts := g.o.Facts
			g.o.Facts = func() ProxyFacts {
				f := facts()
				f.PeerDown = func([16]byte) bool {
					if reports.CompareAndSwap(true, false) {
						says(g, true)
					}
					return !peerRefused
				}
				return f
			}
			if peerRefused {
				wantA(t, "the peer is usable", w.dot(epP1, "pub.example.com", dns.TypeA), peerProxyIP)
				answerForwardOf(t, g, rec, "pub.example.com", sock.GrantRefused)
			}
			reports.Store(true)
			held(t, "the proxy reports while the query is decided", w, epP1, "pub.example.com")
			if reports.Load() || !g.Listening() {
				t.Fatal("the proxy did not report within the query, so nothing was tried")
			}
		})
	}
}

// 4.4: a Branded block needs no proxy to block, so it is not held: 0.0.0.0 and no Grant in the
// grace as after it, also when the peer that was named refuses the forward. It fails when the
// grace is given to every answer with no address and not to a Redirect alone.
func TestABrandedBlockIsNotHeld(t *testing.T) {
	w, g, _ := dnsAlone(t)
	wantA(t, "in the grace", w.dot(epB1, "brand.example.com", dns.TypeA), "0.0.0.0")
	if n := g.Table().Holders(); n != 0 {
		t.Fatalf("%d holders", n)
	}
	w.advance(proxyGrace)
	wantA(t, "after it", w.dot(epB1, "brand.example.com", dns.TypeA), "0.0.0.0")

	w, g, rec := newProxyWorld(t)
	w.setNow(time.Now().Truncate(time.Second))
	restartedDNS(w, g, allUpList())
	g = w.h.grants
	wantA(t, "the peer is usable", w.dot(epB1, "brand.example.com", dns.TypeA), peerProxyIP)
	answerForwardOf(t, g, rec, "brand.example.com", sock.GrantRefused)
	wantA(t, "the peer refused", w.dot(epB1, "brand.example.com", dns.TypeA), "0.0.0.0")
}

// Two tenants behind one node, one that redirects the name and one that does not, in the grace
// and after it, on every transport. Only the Redirect is held and only its Bypass is cut; the
// other tenant gets the site's TTL from the same cache, after the cut answers as before them.
// It fails when the TTL is cut in the cached records, when every Bypass of a node that waits
// for its proxy is cut, and when a transport is left with the long TTL.
func TestTheGraceAndTheShortBypassAreTheRedirectingTenantsOwn(t *testing.T) {
	w, _, _ := dnsAlone(t)
	other := func(what string) {
		t.Helper()
		full(t, what+": the other tenant", w.dot(epB, "pub.example.com", dns.TypeA), pubTrue)
		if r := w.dot(epB, "pub.example.com", dns.TypeAAAA).Msg; len(r.Ns) != 1 || r.Ns[0].Header().Ttl < trueTTLOver {
			t.Fatalf("%s: the other tenant's NODATA: %v", what, r)
		}
	}
	other("first, to fill the cache")
	held(t, "in the grace", w, epP1, "pub.example.com")
	other("in the grace")
	w.advance(proxyGrace)

	askers := append(allAskers(), asker{"udp", listen.UDP, func(w *world, ep byte, name string, qt uint16) listen.Reply {
		return w.call(qopt{t: listen.UDP, src: "127.0.0." + itoa(int(ep))}, name, qt)
	}})
	for _, a := range askers {
		r := a.ask(w, epP1, "pub.example.com", dns.TypeA)
		wantA(t, a.name, r, pubTrue)
		if got := answerTTLs(r.Msg); len(got) != 1 || got[0] > downTTL {
			t.Fatalf("%s: TTLs %v", a.name, got)
		}
		n := a.ask(w, epP1, "pub.example.com", dns.TypeAAAA).Msg
		if len(n.Answer) != 0 || len(n.Ns) != 1 || n.Ns[0].Header().Ttl > downTTL {
			t.Fatalf("%s: a negative answer kept for longer than a down one: %v", a.name, n)
		}
	}
	other("after the cut answers")
}

// 4.4 adds no wait: the decision past the grace is made twice, and a lookup that fails is in no
// cache. It fails when the second one asks the upstream again.
func TestAProxyThatStaysAwayCostsOneLookup(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	w.setNow(time.Now().Truncate(time.Second))
	noPeer(w)
	g = restartedDNS(w, g, allUpList())
	dead := killUpstream(w, g)
	w.advance(proxyGrace)
	// A Default Rule beside rules: the true answer is needed by either decision.
	w.dot(epDef, "walk.example.com", dns.TypeA)
	if n := dead.asked.Load(); n != 1 {
		t.Fatalf("%d lookups for one query", n)
	}
}

// 4.4 cuts the TTL of a Bypass that is one for want of an address, and of no other: a location
// that left the set is a Bypass with a proxy or without one, and keeps the site's TTL. It fails
// when every Bypass with location_unavailable of a node without its proxy is cut.
func TestALocationOutOfTheSetKeepsTheSitesTTL(t *testing.T) {
	for name, c := range map[string]struct {
		ep     byte
		bitmap byte
	}{
		"not in the pair's bitmap": {epP1, onlyLocation6},
		"marked by the compiler":   {epFlag, bothLocations},
	} {
		t.Run(name, func(t *testing.T) {
			w, g, _, _ := downWorld(t, c.bitmap)
			w.setNow(time.Now().Truncate(time.Second))
			noPeer(w)
			g = restartedDNS(w, g, allUpList())
			full(t, "in the grace", w.dot(c.ep, "pub.example.com", dns.TypeA), pubTrue)
			w.advance(proxyGrace)
			full(t, "after it", w.dot(c.ep, "pub.example.com", dns.TypeA), pubTrue)
		})
	}
}

// 6.5 and 4.4 together: a location that is down is still held and, past the grace with no
// address for its page, is the short Bypass. It fails when the second pass of 6.5 is not
// taken inside the grace, or when the classing of the Bypass looks at the first pass alone.
func TestADownLocationInAndAfterTheGrace(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	w.setNow(time.Now().Truncate(time.Second))
	noPeer(w)
	restartedDNS(w, g, downAt(5))
	r := w.dot(epP1, "pub.example.com", dns.TypeA)
	wantA(t, "in the grace", r, selfDNSIP)
	if got := answerTTLs(r.Msg); got[0] != downTTL {
		t.Fatalf("a down answer: TTL %v", got)
	}
	w.advance(proxyGrace)
	direct(t, "after it", w, epP1, "pub.example.com", pubTrue)
}

// A forward that the peer refuses leaves its holder with no usable peer, so the answer that
// follows is held in the grace and cut short after it, as a first one is. It fails when the
// redo of an alone Grant is made with the proxy down (the true address in the grace), and when
// the shaping of a down answer then reads the peer as usable (an empty answer).
func TestARefusedForwardInTheGrace(t *testing.T) {
	for name, list := range map[string]*sock.Locations{"location up": allUpList(), "location down": downAt(5)} {
		t.Run(name, func(t *testing.T) {
			w, g, rec, _ := downWorld(t, bothLocations)
			w.setNow(time.Now().Truncate(time.Second))
			g = restartedDNS(w, g, list)
			wantA(t, "the peer is usable", w.dot(epP1, "pub.example.com", dns.TypeA), peerProxyIP)
			answerForwardOf(t, g, rec, "pub.example.com", sock.GrantRefused)
			held(t, "the peer refused", w, epP1, "pub.example.com")
			w.advance(proxyGrace)
			direct(t, "after the grace", w, epP1, "pub.example.com", pubTrue)
		})
	}
}
