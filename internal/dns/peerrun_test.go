package dns

// The pair peer's memory (p4b-proxy 4.5, T404-HARD-1), with both nodes' Grants real: its dns can
// restart, and another node can take its place, and neither says so to a holder.

import (
	"bytes"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	peerv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// told is the peer_run that the agent of p sends its dns when its stream shows the dns of node.
func (p *pnode) told(node [16]byte, run byte) {
	p.g.OnAgent(&sock.Msg{Type: sock.TypePeerRun, PeerRun: &sock.PeerRun{Node: node[:], Run: bytes.Repeat([]byte{run}, 16)}})
}

// forwards is how many forwards p has sent its agent, the queued ones included.
func (p *pnode) forwards() int {
	p.g.sendForwards()
	return len(p.rec.of(sock.TypeGrantOut))
}

// A restarted peer holds nothing. With the location up and the answer naming both nodes, nothing
// but the run tells it: the next query of the holder offers it again, and it has the copy when the
// answer is on its way. Also with our own proxy_blocked, where the answer rests on the peer. It
// fails when the epoch is not compared, and when the run is not taken from peer_run.
func TestARestartedPeerGetsTheCopyAtTheNextQuery(t *testing.T) {
	for _, blocked := range []bool{false, true} {
		a, b, later, restartPeer := twoNodes(t)
		want := []string{ownNode, peerProxyIP}
		if blocked {
			a.w.h.srv.Load().nodes[a.self].ProxyBlocked = true
			want = []string{peerProxyIP, ownNode}
		}
		src := "127.0.0." + itoa(int(epP1))
		ask := func(what string) {
			t.Helper()
			wantA(t, what, a.w.plain(epP1, pairName, dns.TypeA), want...)
		}
		a.told(b.self, 1)
		ask("up")
		a.pump(b)
		b = restartPeer()
		a.told(b.self, 2)
		later(time.Second)
		if n := len(b.holdersOf(src, pairName)); n != 0 {
			t.Fatalf("setup: the restarted peer holds %d", n)
		}
		ask("the query after the restart")
		a.pump(b)
		if n := len(b.holdersOf(src, pairName)); n != 1 {
			t.Fatalf("blocked=%v: the restarted peer holds %d holders after one query", blocked, n)
		}
		// Once for the run.
		n := a.forwards()
		later(time.Second)
		ask("the query after that")
		if a.forwards() != n {
			t.Fatalf("blocked=%v: offered twice for one run", blocked)
		}
	}
}

// Another node takes the peer's place in the served image, and no run has been told of it: the
// holder is offered to it at the next query. It fails when only a run moves the epoch.
func TestANewPairPeerGetsTheCopyAtTheNextQuery(t *testing.T) {
	a, b, later, _ := twoNodes(t)
	a.told(b.self, 1)
	a.w.plain(epP1, pairName, dns.TypeA)
	a.pump(b)
	c := newPNode(t, 2, func(in *image.Input) { in.Member.Pairs[0].Fallback = storetest.NodeID(2) })
	c.w.setNow(a.w.now())
	a.serve(func(s *shadowImage) {
		pt := proto.Clone(a.w.img.PairTable()).(*policyv1.PairTable)
		pt.Pairs[0].Fallback = storetest.NodeID(2)
		s.pt = pt
	})
	later(time.Second)
	c.w.advance(time.Second)
	a.w.plain(epP1, pairName, dns.TypeA)
	a.pump(c)
	if n := len(c.holdersOf("127.0.0."+itoa(int(epP1)), pairName)); n != 1 {
		t.Fatalf("the new pair peer holds %d", n)
	}
}

// The same run told again, the first run after none, and the run of a node the image does not pair
// move nothing: no holder is offered again. An answer of a stream to another node is not believed.
// It fails when every peer_run moves the epoch, and when an answer of the former peer counts.
func TestOnlyAnotherMemoryOfThePairPeerOffersAgain(t *testing.T) {
	a, b, later, _ := twoNodes(t)
	other := [16]byte(storetest.NodeID(2))
	ask := func() {
		t.Helper()
		later(time.Second)
		wantA(t, "up", a.w.plain(epP1, pairName, dns.TypeA), ownNode, peerProxyIP)
	}
	ask()
	a.pump(b)
	n := a.forwards()
	for _, step := range []func(){func() { a.told(b.self, 1) }, func() { a.told(b.self, 1) }, func() { a.told(other, 9) }} {
		step()
		ask()
		if a.forwards() != n {
			t.Fatal("offered again with nothing gone")
		}
	}

	// The stream goes to a node the image does not pair: its answer says nothing of the peer's.
	a.told(b.self, 2)
	ask()
	outs := a.rec.of(sock.TypeGrantOut)
	if a.forwards() != n+1 {
		t.Fatalf("not offered after a new run: %d forwards", len(outs))
	}
	var f peerv1.GrantForward
	if err := proto.Unmarshal(a.rec.of(sock.TypeGrantOut)[n].GrantOut.Forward, &f); err != nil {
		t.Fatal(err)
	}
	a.told(other, 9)
	a.g.OnAgent(&sock.Msg{Type: sock.TypeGrantSent, GrantSent: &sock.GrantSent{GrantID: f.GrantId, Result: sock.GrantAccepted}})
	h, ok := a.holder("127.0.0."+itoa(int(epP1)), pairName)
	if !ok || h.SentAt != 0 || !h.Alone {
		t.Fatalf("an answer of another node's stream was believed: %+v", h)
	}
}

// A UDP query with no cookie writes nothing and so cannot offer. After a restart of the peer it
// names our own node alone, or, when its answer would rest on the peer, goes to TCP. It fails when
// the old acceptance is still named.
func TestAnUnvalidatedQueryNamesNoRestartedPeer(t *testing.T) {
	for _, isDown := range []bool{false, true} {
		a, b, later, _ := twoNodes(t)
		a.told(b.self, 1)
		a.w.plain(epP1, pairName, dns.TypeA)
		a.pump(b)
		if isDown {
			a.g.OnLocations(downAt(5))
		}
		later(time.Second)
		a.told(b.self, 2)
		r := a.w.call(qopt{t: listen.UDP, src: "127.0.0." + itoa(int(epP1))}, pairName, dns.TypeA)
		if isDown {
			if r.Msg == nil || !r.Msg.Truncated || len(r.Msg.Answer) != 0 {
				t.Fatalf("a down answer over UDP: %v", r.Msg)
			}
			continue
		}
		wantA(t, "udp, up", r, ownNode)
	}
}

// Our proxy address is blocked, so the answer rests on the peer, and the release before names no
// run: a minute after the acceptance a query asks again, as it does with our own proxy down. A
// refused ask does not take the peer out of the answer. It fails when proxy_blocked does not make
// the node ask, and when the ask is an ordinary offer.
func TestWithOurProxyBlockedAnOldAcceptanceIsAskedAgain(t *testing.T) {
	a, b, later, restartPeer := twoNodes(t)
	a.w.h.srv.Load().nodes[a.self].ProxyBlocked = true
	src := "127.0.0." + itoa(int(epP1))
	ask := func(what string) {
		t.Helper()
		wantA(t, what, a.w.plain(epP1, pairName, dns.TypeA), peerProxyIP, ownNode)
	}
	ask("up")
	a.pump(b)
	b = restartPeer()
	later(59 * time.Second)
	n := a.forwards()
	ask("accepted 59 s ago")
	if a.forwards() != n {
		t.Fatal("asked before the acceptance is a minute old")
	}
	later(time.Second)
	ask("accepted a minute ago")
	a.pump(b)
	if got := len(b.holdersOf(src, pairName)); got != 1 {
		t.Fatalf("the peer did not get the copy back: %d holders", got)
	}
	b.revoke(policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT, eid(epP1))
	later(time.Minute)
	ask("the peer will refuse the ask")
	a.pump(b)
	later(time.Second)
	ask("a refused ask")
}
