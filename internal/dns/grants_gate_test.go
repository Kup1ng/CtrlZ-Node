package dns

import (
	"bytes"
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	peerv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// The P4b gate's missing tests for Grants (T-053, T-054, T-056 and the dns half of G1):
// what the node derives from the pair for an answer, what ends a holder and its
// connection, and two real Grants instances that forward to each other.

// pnode is one proxy node of the test world: a handler with Grants, the agent's side
// of the socket recorded, and the knobs of the node's own facts.
type pnode struct {
	t        testing.TB
	w        *world
	g        *Grants
	rec      *agentRec
	self     [16]byte
	peerDown atomic.Bool // this node's own probe of its pair peer says down
	shadow   *shadowImage
	sentN    int // grant_out messages already delivered to the peer
}

// newPNode is newProxyWorld for either node of the pair (0 is the primary, 1 the
// fallback). Its own address is the node's address in storetest.Table.
func newPNode(t testing.TB, node int, tune ...func(*image.Input)) *pnode {
	t.Helper()
	return newPNodeWith(t, node, nil, tune...)
}

// newPNodeWith is newPNode with a hook that adds profiles of its own, which needs put.
func newPNodeWith(t testing.TB, node int, more func(in *image.Input, put func(string, []byte, [32]byte)), tune ...func(*image.Input)) *pnode {
	t.Helper()
	p := &pnode{t: t, self: [16]byte(storetest.NodeID(node)), rec: &agentRec{}}
	p.w = newWorldTuned(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
		for _, e := range []struct {
			id  byte
			loc uint16
		}{{epP1, 5}, {epP2, 6}, {epP4, 5}} {
			d, h := redirectProfile(t, e.loc)
			put("P"+itoa(int(e.id)), d, h)
			r := record(e.id, h)
			r.AccountHash = bytes.Repeat([]byte{e.id}, 16)
			addEndpoint(in, r)
		}
		for _, e := range []struct{ id, page byte }{{epB1, 1}, {epB2, 2}, {epB3, 1}} {
			d, h := brandedProfile(t, e.page)
			put("B"+itoa(int(e.id)), d, h)
			r := record(e.id, h)
			r.AccountHash = bytes.Repeat([]byte{e.id}, 16)
			addEndpoint(in, r)
		}
		in.Member.Pairs[0].LocationBitmap = []byte{0x60}
		if more != nil {
			more(in, put)
		}
		for _, f := range tune {
			f(in)
		}
	})
	ip := netip.AddrFrom4([4]byte(storetest.Table(3, 0).Nodes[node].DnsIp))
	p.w.h.cfg.Self = func() sharedpolicy.SelfAddrs { return sharedpolicy.SelfAddrs{DNSIP: ip, ProxyIP: ip} }
	p.w.h.cfg.Geo = fakeGeo{}
	p.w.h.cfg.CachedA = p.w.res.CachedA
	p.g = newGrants(p.w.h, ProxyOptions{Send: p.rec.send, End: p.rec.end, Facts: func() ProxyFacts {
		return ProxyFacts{Self: p.self, ProxyBind: netip.MustParseAddr("127.0.0.1"), DNSBind: netip.MustParseAddr("127.0.0.2"),
			PeerDown: func([16]byte) bool { return p.peerDown.Load() }}
	}})
	p.w.h.grants = p.g
	p.g.linkUp.Store(true)
	p.g.listening.Store(true)
	p.g.OnLocations(locs(true, "127.0.0.20:20001"))
	p.g.imagePair() // the image was served before the Grants were there to be told
	return p
}

// shadowImage is the real image with what a test takes away or moves on: Endpoints
// and claims that are gone, a later seq, another pair table. The real image is
// read-only, so a test that needs "the record was deleted" serves this instead.
type shadowImage struct {
	*image.Image
	seq     uint64
	gone    map[[16]byte]bool
	noClaim map[[16]byte]bool
	pt      *policyv1.PairTable
}

func (s *shadowImage) Seq() uint64 {
	if s.seq != 0 {
		return s.seq
	}
	return s.Image.Seq()
}

func (s *shadowImage) ByEndpointID(id [16]byte) (*image.Endpoint, bool) {
	if s.gone[id] {
		return nil, false
	}
	return s.Image.ByEndpointID(id)
}

func (s *shadowImage) Claims() []image.Claim {
	var out []image.Claim
	for _, c := range s.Image.Claims() {
		if !s.noClaim[c.ID] && !s.gone[c.EndpointID] {
			out = append(out, c)
		}
	}
	return out
}

func (s *shadowImage) PairTable() *policyv1.PairTable {
	if s.pt != nil {
		return s.pt
	}
	return s.Image.PairTable()
}

// serve changes the shadow and serves it, as a new image does: the compiled
// Endpoints are built again from the (possibly edited) records.
func (p *pnode) serve(edit func(*shadowImage)) {
	if p.shadow == nil {
		p.shadow = &shadowImage{Image: p.w.img, gone: map[[16]byte]bool{}, noClaim: map[[16]byte]bool{}}
	}
	edit(p.shadow)
	p.w.h.SetImage(p.shadow)
}

func eid(b byte) [16]byte { return [16]byte(bytes.Repeat([]byte{b}, 16)) }

// recOf is the Endpoint record the handler judges, which a test edits in place to say
// what an image would say.
func (p *pnode) recOf(id byte) *policyv1.EndpointRecord {
	ep, ok := p.w.h.srv.Load().img.ByEndpointID(eid(id))
	if !ok {
		p.t.Fatalf("no Endpoint %d", id)
	}
	return ep.Record
}

func (p *pnode) revoke(kind policyv1.RevocationKind, ids ...[16]byte) {
	p.w.h.Revocations().Set([]Revocation{{Kind: kind, IDs: ids, RevSeq: 1000, ExpiresAt: p.w.now().Add(time.Hour)}})
}

// pump delivers what this node's agent would carry to the peer: each forward it has
// queued is judged by the peer's own Grants, and the answer goes back as grant_sent.
func (p *pnode) pump(to *pnode) {
	p.t.Helper()
	p.g.sendForwards()
	outs := p.rec.of(sock.TypeGrantOut)
	for _, m := range outs[p.sentN:] {
		var f peerv1.GrantForward
		if err := proto.Unmarshal(m.GrantOut.Forward, &f); err != nil {
			p.t.Fatal(err)
		}
		res := sock.GrantRefused
		if to.g.acceptForward(m.GrantOut.Forward, p.self) {
			res = sock.GrantAccepted
		}
		p.g.OnAgent(&sock.Msg{Type: sock.TypeGrantSent, GrantSent: &sock.GrantSent{GrantID: f.GrantId, Result: res}})
	}
	p.sentN = len(outs)
}

func (p *pnode) holder(src, name string) (grant.Holder, bool) {
	h, ok := p.g.Table().Lookup(netip.MustParseAddr(src), 64500, wn(name), grant.WidthExact)
	if !ok || len(h.Holders) == 0 {
		return grant.Holder{}, false
	}
	return h.Holders[0], true
}

func (p *pnode) holdersOf(src, name string) []grant.Holder {
	h, _ := p.g.Table().Lookup(netip.MustParseAddr(src), 64500, wn(name), grant.WidthExact)
	return h.Holders
}

// ---- T-056, T-053 (1): what the node derives from the pair for an answer

// fillSelf decides whether the peer's address may be in an answer: the peer is not
// proxy_blocked, has a key in the applied table and is not down by this node's own
// probe; and own goes last when this node is proxy_blocked and the peer is usable
// (4.4). Each derivation is flipped alone and the A answer of a Redirect is read.
func TestGrantsAnswerFollowsThePeersState(t *testing.T) {
	p := newPNode(t, 0)
	w := p.w
	sv := w.h.srv.Load()
	peer, me := sv.nodes[[16]byte(storetest.NodeID(1))], sv.nodes[[16]byte(storetest.NodeID(0))]
	const own, other = "8.8.8.8", "8.8.4.4"
	ask := func(label string, want ...string) {
		t.Helper()
		wantA(t, label, w.dot(epP1, "pub.example.com", dns.TypeA), want...)
	}
	ask("both usable: own first", own, other)

	peer.ProxyBlocked = true
	ask("the peer is proxy_blocked: its address is left out", own)
	peer.ProxyBlocked = false

	spki := peer.SpkiSha256
	peer.SpkiSha256 = nil // revoked: an empty key in the applied table
	ask("the peer's key is empty (revoked): left out", own)
	peer.SpkiSha256 = spki

	p.peerDown.Store(true)
	ask("the peer is down by this node's probe: left out", own)
	p.peerDown.Store(false)
	ask("and back when the probe says up", own, other)

	me.ProxyBlocked = true
	ask("this node is proxy_blocked and the peer usable: own last", other, own)

	peer.ProxyBlocked = true
	ask("this node is proxy_blocked and the peer is not usable: own stays", own)
	peer.ProxyBlocked = false
	me.ProxyBlocked = false

	// Neither address is usable: the proxy is down here and the peer is cut. The whole
	// name is the true answer, with no Grant behind it (4.4).
	before := p.g.Table().Holders()
	p.g.listening.Store(false)
	p.peerDown.Store(true)
	wantA(t, "no usable proxy address", w.dot(epP1, "pub2.example.com", dns.TypeA), "93.184.216.35")
	if p.g.Table().Holders() != before {
		t.Fatal("an answer with no proxy address wrote a Grant")
	}
}

// A Branded block names only this node while its own proxy may be named (5.7: a connection open
// at the peer would carry the blocked name), follows the derivation of 4.4 when it may not, and
// with no usable address it answers 0.0.0.0, never the true answer.
func TestGrantsBrandedAnswerFollowsThePeersState(t *testing.T) {
	p := newPNode(t, 0)
	w := p.w
	sv := w.h.srv.Load()
	peer, me := sv.nodes[[16]byte(storetest.NodeID(1))], sv.nodes[[16]byte(storetest.NodeID(0))]
	wantA(t, "both usable: this node alone", w.dot(epB1, "brand.example.com", dns.TypeA), "8.8.8.8")
	me.ProxyBlocked = true
	wantA(t, "this node is proxy_blocked: own last", w.dot(epB1, "brand.example.com", dns.TypeA), "8.8.4.4", "8.8.8.8")
	me.ProxyBlocked = false
	peer.ProxyBlocked = true
	wantA(t, "the peer is proxy_blocked", w.dot(epB1, "brand.example.com", dns.TypeA), "8.8.8.8")
	p.g.listening.Store(false)
	wantA(t, "no usable address", w.dot(epB1, "brand.example.com", dns.TypeA), "0.0.0.0")
}

// Only A carries PROXY_IPs. AAAA, HTTPS and SVCB of a Redirect name and of a Branded
// name are NODATA through the handler, and none of them writes a Grant: a client that
// asks for HTTPS first must not get a Grant it has no proxy address for (4.2).
func TestGrantsNoDataForOtherTypes(t *testing.T) {
	p := newPNode(t, 0)
	w := p.w
	for _, c := range []struct {
		label string
		ep    byte
		name  string
	}{{"redirect", epP1, "pub.example.com"}, {"branded", epB1, "brand.example.com"}} {
		for _, qt := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
			r := w.dot(c.ep, c.name, qt)
			if r.Msg == nil || r.Msg.Rcode != dns.RcodeSuccess || len(r.Msg.Answer) != 0 {
				t.Fatalf("%s %s: want NODATA, got %+v", c.label, dns.TypeToString[qt], r.Msg)
			}
		}
	}
	if n := p.g.Table().Holders(); n != 0 {
		t.Fatalf("a NODATA answer wrote %d Grants", n)
	}
	// The same names, asked for A, do write one: the check above tests something.
	w.dot(epP1, "pub.example.com", dns.TypeA)
	if p.g.Table().Holders() != 1 {
		t.Fatal("setup: an A query must write a Grant")
	}
}

// T-053 (1) and (3): the peer's key emptied, and the peer removed from the table, both
// refuse a forward from it and take its address out of the answer.
func TestGrantsPeerRemovedOrEmptiedIsRefusedAndLeftOut(t *testing.T) {
	forward := func(p *pnode) []byte {
		f := &peerv1.GrantForward{GrantId: bytes.Repeat([]byte{9}, 16), EndpointId: bytes.Repeat([]byte{epP2}, 16),
			SourcePrefix: append(netip.MustParseAddr("127.0.0.77").AsSlice(), 32), NameWire: wn("pub.example.com"), Location: 6, GrantKind: 1,
			ExpiresAt: p.w.now().Add(time.Hour).Unix(), SenderConfigSeq: 7}
		b, _ := proto.Marshal(f)
		return b
	}
	peerID := [16]byte(storetest.NodeID(1))
	for _, c := range []struct {
		label string
		cut   func(p *pnode)
	}{
		{"emptied", func(p *pnode) { p.w.h.srv.Load().nodes[peerID].SpkiSha256 = nil }},
		{"removed", func(p *pnode) {
			pt := proto.Clone(p.w.img.PairTable()).(*policyv1.PairTable)
			kept := pt.Nodes[:0]
			for _, n := range pt.Nodes {
				if [16]byte(n.NodeId) != peerID {
					kept = append(kept, n)
				}
			}
			pt.Nodes = kept
			p.serve(func(s *shadowImage) { s.pt = pt })
		}},
	} {
		t.Run(c.label, func(t *testing.T) {
			p := newPNode(t, 0)
			if !p.g.acceptForward(forward(p), peerID) {
				t.Fatal("setup: the peer's forward must be accepted while it is in the table")
			}
			wantA(t, "before", p.w.dot(epP1, "pub2.example.com", dns.TypeA), "8.8.8.8", "8.8.4.4")
			c.cut(p)
			if p.g.acceptForward(forward(p), peerID) {
				t.Fatal("a forward from a node that left the table was accepted")
			}
			wantA(t, "after", p.w.dot(epP1, "pub2.example.com", dns.TypeA), "8.8.8.8")
			p.g.pass()
			if n := p.g.Table().Holders(); n != 1 { // the Grant of P1 stays, the forwarded copy of the peer ended
				t.Fatalf("the peer's copy must end with the peer's key: %d holders", n)
			}
		})
	}
}

// ---- T-053 (2): a forward ahead of the image is decided again when the image gets there

// An offer taken while this node's image was behind the sender's is decided again once
// the image reaches the sender's config seq, in both directions: a copy kept for 60 s
// that the full image refuses is removed, and one that was refused and that the full
// image accepts is written (4.5).
func TestGrantsForwardIsDecidedAgainAtTheSendersSeq(t *testing.T) {
	p := newPNode(t, 0)
	w, g := p.w, p.g
	peer := [16]byte(storetest.NodeID(1))
	mk := func(src string, loc uint32) []byte {
		f := &peerv1.GrantForward{GrantId: bytes.Repeat([]byte{9}, 16), EndpointId: bytes.Repeat([]byte{epP2}, 16),
			SourcePrefix: append(netip.MustParseAddr(src).AsSlice(), 32), NameWire: wn("pub.example.com"), Location: loc, GrantKind: 1,
			ExpiresAt: w.now().Add(2 * time.Hour).Unix(), SenderConfigSeq: 99}
		b, _ := proto.Marshal(f)
		return b
	}
	const srcAcc, srcRef = "127.0.0.81", "127.0.0.82"
	// P2 decides location 6 today. The first forward (location 6) is accepted by the
	// image this node has; the second (location 5) is refused by it.
	if g.acceptForward(mk(srcAcc, 6), peer) || g.acceptForward(mk(srcRef, 5), peer) {
		t.Fatal("a copy kept short is never acked as accepted, and the refused one is not")
	}
	if _, ok := p.holder(srcAcc, "pub.example.com"); !ok {
		t.Fatal("the forward the behind image accepts is held")
	}
	if _, ok := p.holder(srcRef, "pub.example.com"); ok {
		t.Fatal("the forward the behind image refuses is not held")
	}

	// The full image says P2 now decides location 5: the first forward is refused, the
	// second accepted. The image of this node reaches the sender's seq.
	h := w.profile["P"+itoa(int(epP1))]
	p.recOf(epP2).Base = &policyv1.StackRecord{Profile1Hash: h[:]}
	g.pass()
	if _, ok := p.holder(srcRef, "pub.example.com"); ok {
		t.Fatal("decided again before the image got there")
	}
	p.serve(func(s *shadowImage) { s.seq = 99 })
	g.pass()
	rejudged(t, g)
	if _, ok := p.holder(srcAcc, "pub.example.com"); ok {
		t.Fatal("accepted became refused: the short copy must be removed")
	}
	got, ok := p.holder(srcRef, "pub.example.com")
	if !ok {
		t.Fatal("refused became accepted: the holder must be written")
	}
	if left := got.Expires - w.now().Unix(); left <= 3600 {
		t.Fatalf("the decided-again holder is written at its full life, got %d s", left)
	}
	g.pass() // a third pass has nothing waiting
	if _, ok := p.holder(srcRef, "pub.example.com"); !ok {
		t.Fatal("a later pass removed the holder it had decided")
	}
}

// ---- T-053 (4): two real instances forward to each other

// A holder decided on one node is forwarded to the other, which judges it with its own
// image and keeps it; the peer's own decision goes back the same way. Each node's
// answer then lists the other's address, and `alone` is clear on both.
func TestGrantsTwoNodesForwardToEachOther(t *testing.T) {
	a, b := newPNode(t, 0), newPNode(t, 1)
	base := time.Now().Truncate(time.Second)
	a.w.setNow(base)
	b.w.setNow(base)
	const src = "127.0.0.1"
	const name = "pub.example.com"

	wantA(t, "A: own, then peer", a.w.dot(epP1, name, dns.TypeA), "8.8.8.8", "8.8.4.4")
	a.pump(b)
	hs := b.holdersOf(src, name)
	if len(hs) != 1 || hs[0].Origin != a.self || hs[0].Endpoint != eid(epP1) {
		t.Fatalf("B holds A's forward: %+v", hs)
	}
	if h, _ := a.holder(src, name); h.Alone || h.SentAt == 0 {
		t.Fatalf("an accepted forward clears alone: %+v", h)
	}
	// B's own deciding query for the same Endpoint writes B's holder next to the copy,
	// and is forwarded back.
	wantA(t, "B: own, then peer", b.w.dot(epP1, name, dns.TypeA), "8.8.4.4", "8.8.8.8")
	b.pump(a)
	if n := len(a.holdersOf(src, name)); n != 2 {
		t.Fatalf("A holds its own holder and B's copy: %d", n)
	}

	// The 4 h of the holder end on both nodes together: the copy carries the sender's
	// expiry. A connection that was open is not cut by expiry (4.1), and goes only with
	// a cause of 4.6.
	for _, n := range []*pnode{a, b} {
		if v := n.g.Lookup(context.Background(), 1, srcLocal, wn(name), 443); v.Kind != sock.VerdictProxy {
			t.Fatalf("setup: %+v", v)
		}
		n.w.setNow(base.Add(grant.HolderLife + time.Second))
		n.g.pass()
		if n.g.Table().Holders() != 0 {
			t.Fatalf("holders after 4 h: %d", n.g.Table().Holders())
		}
		if _, ok := n.g.Conns().Get(1); !ok || len(n.rec.endedIDs()) != 0 {
			t.Fatal("an open connection is not ended by the expiry of its Grant")
		}
		n.recOf(epP1).AdminState = commonv1.AdminState_ADMIN_STATE_HARD_DISABLED
		n.g.pass()
		if got := n.rec.endedIDs(); len(got) != 1 || got[0] != 1 {
			t.Fatalf("a cause of 4.6 ends the connection that outlived its Grant: %v", got)
		}
	}
}

// Two forwards that cross: P1 decides location 5 on A, P2 decides location 6 on B for
// the same name and source. Each node refuses the other's, neither holder ends, and
// both are alone, so each answer lists only its own address (4.2, 4.5).
func TestGrantsCrossingForwardsAreRefusedAndBothAlone(t *testing.T) {
	a, b := newPNode(t, 0), newPNode(t, 1)
	const src, name = "127.0.0.1", "pub.example.com"
	a.w.dot(epP1, name, dns.TypeA)
	b.w.dot(epP2, name, dns.TypeA)
	a.pump(b)
	b.pump(a)
	for _, c := range []struct {
		n    *pnode
		ep   byte
		want string
	}{{a, epP1, "8.8.8.8"}, {b, epP2, "8.8.4.4"}} {
		hs := c.n.holdersOf(src, name)
		if len(hs) != 1 || hs[0].Endpoint != eid(c.ep) || !hs[0].Alone {
			t.Fatalf("each node keeps its own holder, alone: %+v", hs)
		}
		wantA(t, "alone: own only", c.n.w.dot(c.ep, name, dns.TypeA), c.want)
	}
}

// The peer cut out of the pair on one node ends the copy that node holds of it and
// takes its address out of the answers, while the other node is unaffected.
func TestGrantsPeerRevokedEndsTheForwardedCopy(t *testing.T) {
	a, b := newPNode(t, 0), newPNode(t, 1)
	const src, name = "127.0.0.1", "pub.example.com"
	a.w.dot(epP1, name, dns.TypeA)
	a.pump(b)
	if len(b.holdersOf(src, name)) != 1 {
		t.Fatal("setup: B holds A's copy")
	}
	b.w.h.srv.Load().nodes[a.self].SpkiSha256 = nil // A is revoked in B's applied table
	b.g.pass()
	if _, ok := b.holder(src, name); ok {
		t.Fatal("the copy of a revoked node survived on B")
	}
	if _, ok := a.holder(src, name); !ok {
		t.Fatal("A's own holder is B's business no more")
	}
	wantA(t, "B no longer lists A's address", b.w.dot(epP1, name, dns.TypeA), "8.8.4.4")
}

// 4.6 cause 5, its second half: the origin still has a key in the table but is no longer
// the pair peer of the Endpoint's pair. The copy ends at the next pass, a holder this
// node decided for another tenant on the same source and name stays. Each way of leaving the pair is run alone, so the test
// fails when the origin check of the judge is the only term lost.
func TestGrantsOriginNoLongerThePairPeerEndsTheCopy(t *testing.T) {
	for _, c := range []struct {
		label string
		move  func(b *pnode)
	}{
		{"endpoint moved to a pair this node is not in", func(b *pnode) {
			pt := proto.Clone(b.w.img.PairTable()).(*policyv1.PairTable)
			pt.Pairs = append(pt.Pairs, otherPair())
			b.recOf(epP1).PairId = otherPair().PairId
			b.serve(func(s *shadowImage) { s.pt = pt })
		}},
		{"another node took the origin's place in the pair", func(b *pnode) {
			pt := proto.Clone(b.w.img.PairTable()).(*policyv1.PairTable)
			other := bytes.Repeat([]byte{0xCD}, 16)
			for _, pr := range pt.Pairs {
				switch {
				case bytes.Equal(pr.Primary, b.self[:]):
					pr.Fallback = other
				case bytes.Equal(pr.Fallback, b.self[:]):
					pr.Primary = other
				}
			}
			b.serve(func(s *shadowImage) { s.pt = pt })
		}},
	} {
		t.Run(c.label, func(t *testing.T) {
			a, b := newPNode(t, 0), newPNode(t, 1)
			const src, name = "127.0.0.1", "pub.example.com"
			a.w.dot(epP1, name, dns.TypeA)
			a.pump(b)
			b.w.dot(epP4, name, dns.TypeA) // B's own holder of another tenant, same source and name
			if len(b.holdersOf(src, name)) != 2 {
				t.Fatalf("setup: B holds A's copy and its own holder: %+v", b.holdersOf(src, name))
			}
			if n := b.w.h.srv.Load().nodes[a.self]; n == nil || len(n.SpkiSha256) == 0 {
				t.Fatal("setup: the origin must keep its key in the table, or this is the other half of the cause")
			}
			c.move(b)
			b.g.pass()
			hs := b.holdersOf(src, name)
			if len(hs) != 1 || hs[0].Endpoint != eid(epP4) || hs[0].Origin != ([16]byte{}) {
				t.Fatalf("the copy of a node that left the pair must end and the own holder stand: %+v", hs)
			}
		})
	}
}

// ---- T-054: the causes of 4.6, through the dns judge with a real image

type endCause struct {
	name  string
	claim bool // the victim's holder was made by its Plain DNS claim
	// pre runs before the holders are written, for a state the holder is written under.
	pre   func(p *pnode)
	apply func(p *pnode)
	ends  bool // the holder of P1 ends
}

var claimOfP1 = eid(epP1 + 0x40)

func endCauses() []endCause {
	rec := func(p *pnode) *policyv1.EndpointRecord { return p.recOf(epP1) }
	return []endCause{
		{name: "hard_disabled", ends: true, apply: func(p *pnode) {
			rec(p).AdminState = commonv1.AdminState_ADMIN_STATE_HARD_DISABLED
		}},
		{name: "record deleted", ends: true, apply: func(p *pnode) {
			p.serve(func(s *shadowImage) { s.gone[eid(epP1)] = true })
		}},
		{name: "ident: resolver id rotated", ends: true, apply: func(p *pnode) {
			r := rec(p)
			r.RidHash = bytes.Repeat([]byte{0xee}, len(r.RidHash))
		}},
		{name: "ident: DoH token rotated", ends: true, apply: func(p *pnode) {
			r := rec(p)
			r.DohTokenHash = bytes.Repeat([]byte{0xee}, len(r.DohTokenHash))
		}},
		{name: "claim gone", claim: true, ends: true, apply: func(p *pnode) {
			p.serve(func(s *shadowImage) { s.noClaim[claimOfP1] = true })
		}},
		{name: "legacy_dns off with a claim", claim: true, ends: true, apply: func(p *pnode) { rec(p).LegacyDns = false }},
		{name: "revocation of the claim", claim: true, ends: true, apply: func(p *pnode) {
			p.revoke(policyv1.RevocationKind_REVOCATION_KIND_CLAIM, claimOfP1)
		}},
		{name: "revocation of the endpoint", ends: true, apply: func(p *pnode) {
			p.revoke(policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT, eid(epP1))
		}},
		{name: "revocation grants_by_endpoint", ends: true, apply: func(p *pnode) {
			p.revoke(policyv1.RevocationKind_REVOCATION_KIND_GRANTS_BY_ENDPOINT, eid(epP1))
		}},
		{name: "open holder, require_authorized_ips turned on, source in no prefix", ends: true, apply: func(p *pnode) {
			rec(p).RequireAuthorizedIps = true
		}},

		// What ends nothing.
		// legacy_dns ends only the holders made by a claim: an open or DoT/DoH holder is not Plain DNS.
		{name: "legacy_dns off, holder with no claim", apply: func(p *pnode) { rec(p).LegacyDns = false }},
		{name: "soft_disabled", apply: func(p *pnode) { rec(p).AdminState = commonv1.AdminState_ADMIN_STATE_SOFT_DISABLED }},
		{name: "policy edit", apply: func(p *pnode) {
			h := p.w.profile["P"+itoa(int(epP2))]
			rec(p).Base = &policyv1.StackRecord{Profile1Hash: h[:]}
		}},
		{name: "open holder, require_authorized_ips on, source in a prefix", apply: func(p *pnode) {
			r := rec(p)
			r.RequireAuthorizedIps, r.Authorized = true, []*commonv1.Prefix{prefix("127.0.0.0/8")}
		}},
		{name: "claim holder, require_authorized_ips on, no prefix", claim: true, apply: func(p *pnode) {
			rec(p).RequireAuthorizedIps = true
		}},
		{name: "authorized prefix lost, holder written under it", pre: func(p *pnode) {
			r := rec(p)
			r.RequireAuthorizedIps, r.Authorized = true, []*commonv1.Prefix{prefix("127.0.0.0/8")}
		}, apply: func(p *pnode) { rec(p).Authorized = nil }},
		{name: "revocation of another Endpoint", apply: func(p *pnode) {
			p.revoke(policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT, eid(epB1))
		}},
	}
}

// Every cause of 4.6 that the image or a revocation can name, judged through the dns
// judge over a real image: the holder of the Endpoint ends and a connection of it
// closes, while another tenant's holder of the same name stands and keeps a shared
// connection open until its own right ends too. The causes that end nothing leave both.
func TestGrantsEndsByCause(t *testing.T) {
	for _, c := range endCauses() {
		for _, two := range []bool{false, true} {
			label := c.name + "/one tenant"
			if two {
				label = c.name + "/two tenants"
			}
			t.Run(label, func(t *testing.T) {
				p := newPNode(t, 0)
				src := "127.0.0.1"
				if c.claim {
					src = "127.0.0." + itoa(int(epP1))
				}
				if c.pre != nil {
					c.pre(p)
				}
				const name = "pub.example.com"
				if c.claim {
					p.w.plain(epP1, name, dns.TypeA)
				} else {
					p.w.call(qopt{t: listen.DoT, sni: rid(epP1) + "." + testZone, src: src}, name, dns.TypeA)
				}
				if two {
					p.w.call(qopt{t: listen.DoT, sni: rid(epP4) + "." + testZone, src: src}, name, dns.TypeA)
				}
				want := 1
				if two {
					want = 2
				}
				if got := p.g.Table().Holders(); got != want {
					t.Fatalf("setup: %d holders, want %d", got, want)
				}
				if v := p.g.Lookup(context.Background(), 1, netip.MustParseAddr(src), wn(name), 443); v.Kind != sock.VerdictProxy {
					t.Fatalf("setup: no verdict: %+v", v)
				}
				if cn, _ := p.g.Conns().Get(1); len(cn.Holders) != want {
					t.Fatalf("setup: the connection records %d holders", len(cn.Holders))
				}

				c.apply(p)
				p.g.pass()

				left := want
				if c.ends {
					left--
				}
				if got := p.g.Table().Holders(); got != left {
					t.Fatalf("%d holders after the cause, want %d", got, left)
				}
				wantEnded := !two && c.ends
				if got := p.rec.endedIDs(); (len(got) == 1) != wantEnded || len(got) > 1 {
					t.Fatalf("connections ended %v, want ended=%v", got, wantEnded)
				}
				if two && c.ends {
					// The survivor is the other tenant's, and the shared connection goes
					// only when its right ends as well.
					hs := p.holdersOf(src, name)
					if len(hs) != 1 || hs[0].Endpoint != eid(epP4) {
						t.Fatalf("the other tenant's holder must stand alone: %+v", hs)
					}
					p.recOf(epP4).AdminState = commonv1.AdminState_ADMIN_STATE_HARD_DISABLED
					p.g.pass()
					if got := p.rec.endedIDs(); len(got) != 1 || got[0] != 1 || p.g.Table().Holders() != 0 {
						t.Fatalf("the shared connection ends with the last right: %v", got)
					}
				}
			})
		}
	}
}

// A link cut while a revocation arrives: the connection lives on at the proxy, and
// when the link is back the rebuilt table is judged against the image and the
// revocation, so the connection is ended with no query in between (4.6).
func TestGrantsLinkCutDuringARevocation(t *testing.T) {
	p := newPNode(t, 0)
	p.w.dot(epP1, "pub.example.com", dns.TypeA)
	p.g.look(1, "pub.example.com")
	cn, _ := p.g.Conns().Get(1)
	tag := cn.Tag(sock.MaxTag)

	p.g.LinkDown()
	p.revoke(policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT, eid(epP1))
	p.g.pass()
	if p.g.Table().Holders() != 0 {
		t.Fatal("the revocation ends the holder even while the link is down")
	}
	p.rec.mu.Lock()
	p.rec.ends = nil
	p.rec.mu.Unlock()

	// The proxy session that outlived the link reports its open connection.
	p.g.LinkUp(2, []grant.OpenItem{{ID: 7, Source: srcLocal, Socks: "127.0.0.20:20001", Tag: tag}})
	if got := p.rec.endedIDs(); len(got) != 1 || got[0] != 7 {
		t.Fatalf("the connection a revoked Endpoint opened must end at link-up: %v", got)
	}
}

// ---- 15.7: the judge over many holders

// BenchmarkGrantsJudgePass measures one pass of the dns judge over the Grant table: the
// cost of "every served image, at most once in 5 s" at a fixed number of holders (the
// target of 15.7 is 500,000 on the production machine; this is the same walk at a size
// that a development machine runs in a moment).
func BenchmarkGrantsJudgePass(b *testing.B) {
	p := newPNode(b, 0)
	const per = 20000
	for _, id := range []byte{epP1, epP2, epP4} {
		rec := p.recOf(id)
		for i := 0; i < per; i++ {
			name := "h" + itoa(i) + "-" + itoa(int(id)) + ".example.com"
			res := p.g.Table().Put(&grant.PutReq{Name: wn(name), Source: srcLocal, Validated: true,
				Out: grant.Outcome{Kind: grant.KindRedirect, Location: 5}, EndpointCap: 1 << 30, Privileged: true,
				Holder: grant.Holder{Endpoint: eid(id), Account: accountOf(rec, eid(id)), Ident: identOf(rec)}})
			if res.Verdict != grant.Ok {
				b.Fatalf("setup: %d %s", i, res.Reason)
			}
		}
	}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if n := p.g.Table().Sweep(p.g.judger()); n != 0 {
			b.Fatalf("the judge ended %d holders of live Endpoints", n)
		}
	}
}

// A forwarded grant whose source is the address of a node of the pair table gets no help
// from a claim that spans that address: the node address has no identity (SC 5.2a (b)),
// so it cannot pass Require Authorized IPs through the tenant's claim. Another address of
// the same claim still can, and a tenant that does not require authorized IPs is not
// touched by the rule.
func TestGrantsForwardFromANodeAddressDoesNotUseTheClaim(t *testing.T) {
	p := newPNode(t, 0, func(in *image.Input) {
		in.Endpoints[eid(epP2)].RequireAuthorizedIps = true
		cid := bytes.Repeat([]byte{0x77}, 16)
		in.Claims[[16]byte(cid)] = &policyv1.ClaimRecord{ClaimId: cid, EndpointId: bytes.Repeat([]byte{epP2}, 16), Prefix: prefix("8.8.8.0/24")}
	})
	peer := [16]byte(storetest.NodeID(1))
	fwd := func(ep byte, loc uint32, src string) []byte {
		f := &peerv1.GrantForward{GrantId: bytes.Repeat([]byte{9}, 16), EndpointId: bytes.Repeat([]byte{ep}, 16),
			SourcePrefix: append(netip.MustParseAddr(src).AsSlice(), 32), NameWire: wn("pub.example.com"), Location: loc, GrantKind: 1,
			ExpiresAt: p.w.now().Add(time.Hour).Unix(), SenderConfigSeq: 7}
		b, _ := proto.Marshal(f)
		return b
	}
	if p.g.acceptForward(fwd(epP2, 6, selfDNSIP), peer) {
		t.Fatal("a forward from a node address passed Require Authorized IPs through a claim")
	}
	if !p.g.acceptForward(fwd(epP2, 6, "8.8.8.77"), peer) {
		t.Fatal("setup: another address of the claim must still pass 4b")
	}
	// Tenant P1 requires nothing, so its forward from the node address is judged as before.
	if !p.g.acceptForward(fwd(epP1, 5, selfDNSIP), peer) {
		t.Fatal("a tenant with no Require Authorized IPs lost a forward from a node address")
	}
}
