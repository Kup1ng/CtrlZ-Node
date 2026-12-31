package querypath_test

// T-421 (p4-nodes 11.7, Plan.md D212 item 3), the four-node topology: nodes A, B, C and
// D with the pairs (A, B), (B, A), (C, D) and (D, C) and the global pair (A, B), all at
// once. D212 chose a Go test of four nodes over four machines, because the owner's zone
// has two; the same switch runs on machines before a third node joins a real zone.
//
// Each node is real from its applied log to its answers: its own agent and fake hub, the
// dns role with the query path, and real clients. The table of every log entry goes
// through wire.ValidatePairTable and zone.Build here, and again in the agent's Apply. A
// pushed table is judged by the node alone, with wire.ValidatePairTablePush and its own
// build from its membership and the push's flags. The hub is a stand-in: the test sends
// the entry and the push it would sign (SC 8a.6).
//
// A and B have IPv4 addresses and C and D IPv6 ones, so every hostname has a real A or
// AAAA record to give and NODATA for the other type. The listeners all bind loopback;
// the addresses of the table are only what the zone answers.
//
// Endpoint 1 is on the global pair the way v1 writes it, a zero pair_id (D30), and
// Endpoints 2 to 5 each name one of the four pairs, the fixture of T-022 that no route of
// v1 writes. Endpoints 1, 3 and 5 are one tenant's and 2 and 4 another's.
//
// Linux only, like the other end-to-end tests. upNode gives node i listeners from
// 5420+12i.

import (
	"bytes"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/dnsrole"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// The four nodes, by their index in storetest.Table; a node's slot is its index plus 1.
const (
	nodeA = iota
	nodeB
	nodeC
	nodeD
)

var topoIPs = [4]string{"8.8.8.8", "8.8.4.4", "2606:4700:4700::1111", "2620:fe::fe"}

var (
	pairAB = bytes.Repeat([]byte{0xb0}, 16)
	pairBA = bytes.Repeat([]byte{0xb1}, 16)
	pairCD = bytes.Repeat([]byte{0xb2}, 16)
	pairDC = bytes.Repeat([]byte{0xb3}, 16)
)

// The Endpoint numbers of the hostnames asked: 1 to 5 exist, and 9 is a resolver id that
// no Endpoint has.
const unknownRID = 9

// topoTable is the PairTable of the topology: the four nodes and the four pairs, less
// the node removed (-1 for none) and the pairs that name it. Only a push may name a
// node withdrawn.
func topoTable(version uint64, global []byte, removed int, withdrawn ...int) *policyv1.PairTable {
	pt := storetest.Table(4, version, withdrawn...)
	for i, ip := range topoIPs {
		pt.Nodes[i].DnsIp = netip.MustParseAddr(ip).AsSlice()
	}
	pt.GlobalPairId = global
	pt.Pairs = nil
	for _, p := range []struct {
		id                []byte
		primary, fallback int
	}{{pairAB, nodeA, nodeB}, {pairBA, nodeB, nodeA}, {pairCD, nodeC, nodeD}, {pairDC, nodeD, nodeC}} {
		if p.primary != removed && p.fallback != removed {
			pt.Pairs = append(pt.Pairs, &policyv1.Pair{PairId: p.id, Primary: storetest.NodeID(p.primary), Fallback: storetest.NodeID(p.fallback)})
		}
	}
	if removed >= 0 {
		pt.Nodes = append(pt.Nodes[:removed], pt.Nodes[removed+1:]...)
	}
	return pt
}

// validTable puts pt through the two judges of a table (SC 8a.4 Valid table).
func validTable(t *testing.T, pt *policyv1.PairTable) *policyv1.PairTable {
	t.Helper()
	if err := wire.ValidatePairTable(pt); err != nil {
		t.Fatalf("ValidatePairTable: %v", err)
	}
	if _, err := zone.Build(wire.ZoneInput(pt)); err != nil {
		t.Fatalf("zone.Build: %v", err)
	}
	return pt
}

func topoEntry(t *testing.T) ([][]byte, *policyv1.ConfigEntry) {
	d1, h1 := profile(t, blockedByOne)
	d2, h2 := profile(t, blockedByTwo)
	ent := &policyv1.ConfigEntry{PairTable: validTable(t, topoTable(1, pairAB, -1))}
	for i, pair := range [][]byte{make([]byte, 16), pairAB, pairBA, pairCD, pairDC} {
		id := byte(i + 1)
		h := h1
		if id%2 == 0 {
			h = h2
		}
		ep, cl := endpoint(id, h)
		ep.PairId = pair
		ent.PutEndpoints = append(ent.PutEndpoints, ep)
		ent.PutClaims = append(ent.PutClaims, cl)
	}
	return [][]byte{d1, d2}, ent
}

// drainObserver records in l only the closes that the listeners report as a drain's, so a
// client that closes its own connection is not counted there, and in peer the closes the
// clients made.
func (l *closeLog) drainObserver(peer *closeLog) listen.Observer {
	drains, peers := l.observer(), peer.observer()
	return listen.Observer{Closed: func(t listen.Transport, r listen.CloseReason) {
		switch r {
		case listen.CloseDrain:
			drains.Closed(t, r)
		case listen.ClosePeer:
			peers.Closed(t, r)
		}
	}}
}

// pushTable sends the push the hub would sign for pt.
func (f *fnode) pushTable(pt *policyv1.PairTable) {
	f.t.Helper()
	pt.ExpiresAt = time.Now().Unix() + 1800
	f.fresh()
	if err := f.s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_PairTable{PairTable: f.keys.Sign(f.t, pt)}}); err != nil {
		f.t.Fatal(err)
	}
}

// apply gives the node the next log entry, one that carries only a table.
func (f *fnode) apply(seq uint64, pt *policyv1.PairTable) {
	f.t.Helper()
	f.addEntry(nil, &policyv1.ConfigEntry{PairTable: validTable(f.t, pt)})
	f.fresh()
	if err := f.s.Send(headNotice(seq)); err != nil {
		f.t.Fatal(err)
	}
}

// isNoData is NODATA with the SOA of the zone.
func isNoData(r *dns.Msg) bool {
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) != 0 || len(r.Ns) != 1 {
		return false
	}
	_, ok := r.Ns[0].(*dns.SOA)
	return ok
}

// addrDiff asks name for both address types and says what differs from the one record of
// ip on the type of its family and NODATA on the other; with no ip both are NODATA. ""
// means nothing differs.
func (f *fnode) addrDiff(name, ip string, ttl uint32) string {
	f.t.Helper()
	for _, qt := range []uint16{dns.TypeA, dns.TypeAAAA} {
		r := f.zoneQ(name, qt)
		ok := r.Authoritative && echoes(r, name, qt)
		if ip != "" && netip.MustParseAddr(ip).Is4() == (qt == dns.TypeA) {
			var got net.IP
			if ok && r.Rcode == dns.RcodeSuccess && len(r.Answer) == 1 && r.Answer[0].Header().Ttl == ttl {
				switch rr := r.Answer[0].(type) {
				case *dns.A:
					if qt == dns.TypeA {
						got = rr.A
					}
				case *dns.AAAA:
					if qt == dns.TypeAAAA {
						got = rr.AAAA
					}
				}
			}
			ok = got != nil && got.Equal(net.ParseIP(ip))
		} else {
			ok = ok && isNoData(r)
		}
		if !ok {
			return fmt.Sprintf("%s %s: want %q, got %s %v", name, dns.TypeToString[qt], ip, dns.RcodeToString[r.Rcode], r.Answer)
		}
	}
	return ""
}

// nsDiff says what differs from the name servers being exactly the nodes named: the apex
// NS RRset in slot order, and ns1 to ns4 by slot (SC 8a.3).
func (f *fnode) nsDiff(nodes []int) string {
	f.t.Helper()
	r := f.zoneQ(zoneName+".", dns.TypeNS)
	var got, want []string
	for _, rr := range r.Answer {
		if ns, ok := rr.(*dns.NS); ok && ns.Hdr.Ttl == 3600 {
			got = append(got, ns.Ns)
		}
	}
	var held [4]string
	for _, n := range nodes {
		want = append(want, fmt.Sprintf("ns%d.%s.", n+1, zoneName))
		held[n] = topoIPs[n]
	}
	if !r.Authoritative || len(r.Answer) != len(want) || strings.Join(got, " ") != strings.Join(want, " ") {
		return fmt.Sprintf("the apex NS is %v, want %v", r.Answer, want)
	}
	for slot, ip := range held {
		if d := f.addrDiff(fmt.Sprintf("ns%d.%s.", slot+1, zoneName), ip, 3600); d != "" {
			return d
		}
	}
	return ""
}

// wantZone waits for the node's zone to give every Endpoint hostname in hosts the address
// of the node named, and the name servers to be exactly servers.
func (f *fnode) wantZone(why string, hosts map[byte]int, servers []int) {
	f.t.Helper()
	diff := func() string {
		f.t.Helper()
		for ep := byte(1); ep <= unknownRID; ep++ {
			if n, ok := hosts[ep]; ok {
				if d := f.addrDiff(ridHost(ep), topoIPs[n], 30); d != "" {
					return fmt.Sprintf("Endpoint %d: %s", ep, d)
				}
			}
		}
		return f.nsDiff(servers)
	}
	d := diff()
	for deadline := time.Now().Add(15 * time.Second); d != "" && time.Now().Before(deadline); d = diff() {
		time.Sleep(200 * time.Millisecond)
	}
	if d != "" {
		f.t.Fatalf("%s, node %c: %s", why, 'A'+f.idx, d)
	}
}

// servesBothTenants asks the node as each of the five Endpoints: its own tenant's name is
// blocked and the other tenant's is resolved (SC 8a.1 invariant 1: both nodes of a pair,
// advertised or not, serve every Endpoint).
func (f *fnode) servesBothTenants(why string) {
	f.t.Helper()
	for ep := 1; ep <= 5; ep++ {
		own, other := blockedByOne, blockedByTwo
		if ep%2 == 0 {
			own, other = other, own
		}
		src := fmt.Sprintf("127.0.0.%d", ep)
		for name, blocked := range map[string]bool{own: true, other: false} {
			r, err := f.c.tcp(src, q(name, dns.TypeA))
			if err != nil || r.Rcode != dns.RcodeSuccess || hasA(r, ipV1) == blocked {
				f.t.Fatalf("%s, node %c, Endpoint %d asked %s (blocked %v): %v %v", why, 'A'+f.idx, ep, name, blocked, r, err)
			}
		}
	}
}

// Mutants (mutants.yaml, rule topology): the zone ignores an Endpoint's pair_id; the
// table dns builds drops the withdrawals; dns keeps the old table of a push version when
// an entry changes it; a node that was never advertised drains; the drain never starts;
// ns<n> is the n-th name server and not the node of slot n.
func TestT421TheFourNodeTopology(t *testing.T) {
	for range 14 {
		t.Run("again", topologyOnce)
	}
}

func topologyOnce(t *testing.T) {
	// A node has at most one peer: with a fifth pair (A, C) both judges refuse the table.
	// All four addresses are IPv4 here, so it is not the mixed family that refuses it.
	two := storetest.Table(4, 1)
	two.Pairs = append(two.Pairs, &policyv1.Pair{PairId: pairCD, Primary: storetest.NodeID(nodeA), Fallback: storetest.NodeID(nodeC)})
	if err := wire.ValidatePairTable(two); err == nil || !strings.Contains(err.Error(), "two pair peers") {
		t.Fatalf("a node with two peers, ValidatePairTable: %v", err)
	}
	if _, err := zone.Build(wire.ZoneInput(two)); err == nil || !strings.Contains(err.Error(), "two pair peers") {
		t.Fatalf("a node with two peers, zone.Build: %v", err)
	}

	var closes, peerCloses [4]closeLog
	var nodes []*fnode
	for i := range closes {
		nodes = append(nodes, upNode(t, i, upOpts{probes: true, entry: topoEntry, adjust: func(c *dnsrole.Config) {
			c.Drain = &shortDrain
			c.Observer = closes[i].drainObserver(&peerCloses[i])
		}}))
	}
	all := []int{nodeA, nodeB, nodeC, nodeD}
	// Each pair answers its primary, and an unknown resolver id the global pair.
	start := map[byte]int{1: nodeA, 2: nodeA, 3: nodeB, 4: nodeC, 5: nodeD, unknownRID: nodeA}
	for _, f := range nodes {
		f.pushTable(topoTable(10, pairAB, -1))
		f.wantZone("no flags", start, all)
		f.servesBothTenants("no flags")
	}

	// The switch of the global pair comes first, while no node but A has ever been advertised
	// for it: a withdrawal would make B advertised for a while, and B would then drain when A
	// comes back, which is right but is not what is asked here.
	//
	// Every node holds one connection of each transport before the switch.
	var held [4][]*persistent
	for i, f := range nodes {
		held[i] = persistentClients(t, f)
		for _, p := range held[i] {
			p.ask()
			if p.fails != 0 {
				t.Fatalf("node %c, %s: the first query failed", 'A'+i, p.name)
			}
			defer func() { p.closeFn() }()
			p.redials = 0
		}
		if n := len(closes[i].of(listen.DoT)); n != 0 {
			t.Fatalf("node %c closed %d DoT connections for a drain before the switch", 'A'+i, n)
		}
	}

	// The global pair goes from (A, B) to the pair (C, D) that exists already. No node
	// changes its peer, so the hub runs no F0 and signs nothing (SC 8a.6, vector mem-019):
	// each node moves the answer as it applies the entry, and no push follows it here.
	peersBefore := map[listen.Transport]int{}
	for _, p := range held[nodeA] {
		peersBefore[p.tr] = len(peerCloses[nodeA].of(p.tr))
	}
	switched := map[byte]int{1: nodeC, 2: nodeA, 3: nodeB, 4: nodeC, 5: nodeD, unknownRID: nodeC}
	t0 := time.Now()
	for _, f := range nodes {
		f.apply(2, topoTable(2, pairCD, -1))
	}
	// A applied the entry between t0 and applied, the first moment it is seen to answer by
	// it, so its drain window of shortDrain lies between those two, however slow the apply.
	var applied time.Time
	for i, f := range nodes {
		f.wantZone("the global pair is (C, D)", switched, all)
		if i == nodeA {
			applied = time.Now()
		}
	}
	// The drain is over at 7 s; the clients keep asking past it.
	for time.Since(applied) < 8*time.Second {
		for i := range held {
			for _, p := range held[i] {
				p.ask()
			}
		}
		time.Sleep(80 * time.Millisecond)
	}
	// A drains: its DoT, DoH, DoH3 and DoQ connections are closed inside the window with no
	// failed question, and its Plain TCP connection is not. No other node closes any: B was
	// the fallback of the global pair and has left it, C and D have just entered it.
	//
	// (A, B) and (B, A) still have Endpoints of their own here, which v1 does not have: its
	// agent counts the global pair alone as in use (D30), so A drains all the same.
	for i := range held {
		for _, p := range held[i] {
			got := closes[i].of(p.tr)
			if p.fails != 0 {
				t.Errorf("node %c, %s: %d of %d queries failed", 'A'+i, p.name, p.fails, p.asked)
			}
			if i != nodeA || p.tr == listen.TCP {
				if len(got) != 0 || p.redials != 0 {
					t.Errorf("node %c, %s was drained: %d closes, %d redials", 'A'+i, p.name, len(got), p.redials)
				}
				continue
			}
			t.Logf("node A, %s: %d drain closes, %d by the client, %d redials in %d queries", p.name, len(got), len(peerCloses[i].of(p.tr))-peersBefore[p.tr], p.redials, p.asked)
			// On QUIC the node refuses the queries that come in the last moments before its
			// close, about 30 ms here. A client that asks in them opens another connection and
			// closes the first one itself, so the drain ended it and no close is a drain's.
			// Nothing else makes these clients close a connection before this check.
			if p.tr.QUIC() {
				got = append(got, peerCloses[i].of(p.tr)[peersBefore[p.tr]:]...)
				slices.SortFunc(got, time.Time.Compare)
			}
			if len(got) == 0 {
				t.Errorf("node A, %s: the held connection was never closed; %d redials in %d queries", p.name, p.redials, p.asked)
				continue
			}
			// DrainSince is in whole seconds, so a close may come up to a second before the
			// 2 s of the rule, never more.
			if first, last := got[0].Sub(t0), got[len(got)-1].Sub(applied); first < time.Second || last > 7500*time.Millisecond {
				t.Errorf("node A, %s: first close %v after the switch was sent, last %v after it was applied, outside 2 s to 7 s", p.name, first, last)
			}
		}
	}

	// A client that uses A by its address is served as before: Plain DNS, and new
	// connections, which the finished drain leaves alone.
	a := nodes[nodeA]
	a.servesBothTenants("after the drain")
	if r, err := a.c.udpCookie("127.0.0.1", q(allowedName, dns.TypeA)); err != nil || !hasA(r, ipV1) {
		t.Errorf("node A, Plain UDP after the drain: %v %v", r, err)
	}
	drained := map[listen.Transport]int{}
	for _, p := range held[nodeA] {
		if err := p.connect(); err != nil {
			t.Fatalf("node A, %s: no new connection after the drain: %v", p.name, err)
		}
		p.redials = 0
		p.ask()
		drained[p.tr] = len(closes[nodeA].of(p.tr))
	}
	time.Sleep(2 * time.Second)
	for _, p := range held[nodeA] {
		p.ask()
		if n := len(closes[nodeA].of(p.tr)) - drained[p.tr]; n != 0 || p.redials != 0 || p.fails != 0 {
			t.Errorf("node A, %s, a connection opened after the drain: %d closes, %d redials, %d failures", p.name, n, p.redials, p.fails)
		}
	}

	// The global pair goes back to (A, B), so that a withdrawal of A has the global pair to
	// move too.
	for _, f := range nodes {
		f.apply(3, topoTable(3, pairAB, -1))
		f.wantZone("the global pair is (A, B) again", start, all)
	}
	// A is withdrawn. Only what answered A moves: the global pair and (A, B). (B, A) holds
	// A too and still answers its primary B; (C, D) and (D, C) are not touched.
	withdrawn := map[byte]int{1: nodeB, 2: nodeB, 3: nodeB, 4: nodeC, 5: nodeD, unknownRID: nodeB}
	for _, f := range nodes {
		f.pushTable(topoTable(11, pairAB, -1, nodeA))
		f.wantZone("A withdrawn", withdrawn, all)
		f.servesBothTenants("A withdrawn")
	}
	for _, f := range nodes {
		f.pushTable(topoTable(12, pairAB, -1))
		f.wantZone("A cleared", start, all)
	}

	// C is removed, with the pairs that held it. It leaves the name servers, its slot is
	// NODATA and D stays ns4; the Endpoints that named (C, D) or (D, C) have no such pair any
	// more and get the global one (SC 8a.2 step 2). C itself is sent nothing: the hub no
	// longer serves it.
	after := map[byte]int{1: nodeA, 2: nodeA, 3: nodeB, 4: nodeA, 5: nodeA, unknownRID: nodeA}
	left := []int{nodeA, nodeB, nodeD}
	for _, n := range left {
		nodes[n].apply(4, topoTable(4, pairAB, nodeC))
		nodes[n].wantZone("C removed", after, left)
		nodes[n].servesBothTenants("C removed")
	}
}
