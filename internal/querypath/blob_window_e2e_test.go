package querypath_test

// End to end, NODESTATE: what dns still serves while it has not moved to the newest image,
// and what it stops serving once it has. The real agent, the real dns role and real clients,
// as in e2e_test.go, with one thing added: a relay on the agent socket that can keep the
// image messages from dns, so dns stays alive on an old image for as long as a test likes,
// and that sees every image_ack.
//
// Linux only, like e2e_test.go.

import (
	"context"
	"encoding/hex"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/dnsrole"
	"github.com/Kup1ng/CtrlZ-Node/internal/querypath"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// relay stands between dns and the agent on the agent socket. Every message passes, except
// that image messages are kept back while the relay holds.
type relay struct {
	path  string // where dns connects
	agent string // the agent's own socket
	ln    net.Listener

	mu     sync.Mutex
	held   bool
	kept   *sock.Msg // the newest image kept back
	keptOn net.Conn  // the connection of dns it was meant for
	down   net.Conn  // the current connection of dns
	acked  []string  // the names dns acknowledged, oldest first
	runs   map[uint64]bool
	conns  []net.Conn
	wg     sync.WaitGroup
}

func startRelay(t *testing.T, agentSock string) *relay {
	t.Helper()
	// Not t.TempDir(): a unix socket path is short and the test names are not.
	dir, err := os.MkdirTemp("", "relay")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{path: filepath.Join(dir, "r.sock"), agent: agentSock, runs: map[uint64]bool{}}
	if r.ln, err = net.Listen("unix", r.path); err != nil {
		t.Fatal(err)
	}
	r.wg.Add(1)
	go r.accept()
	t.Cleanup(func() {
		_ = r.ln.Close()
		r.mu.Lock()
		for _, c := range r.conns {
			_ = c.Close()
		}
		r.mu.Unlock()
		r.wg.Wait()
		_ = os.RemoveAll(dir)
	})
	return r
}

func (r *relay) accept() {
	defer r.wg.Done()
	for {
		down, err := r.ln.Accept()
		if err != nil {
			return
		}
		up, err := net.Dial("unix", r.agent)
		if err != nil {
			_ = down.Close() // the agent is restarting: dns tries again
			continue
		}
		r.mu.Lock()
		r.down = down
		r.conns = append(r.conns, down, up)
		r.mu.Unlock()
		r.wg.Add(2)
		go r.toDNS(up, down)
		go r.toAgent(down, up)
	}
}

func (r *relay) toDNS(up, down net.Conn) {
	defer r.wg.Done()
	defer down.Close()
	defer up.Close()
	for {
		m, err := sock.Read(up, sock.MaxFrameToDNS)
		if err != nil {
			return
		}
		r.mu.Lock()
		if m.Type == sock.TypeHello && m.Hello != nil {
			r.runs[m.Hello.RunID] = true
		}
		if m.Type == sock.TypeImage && r.held {
			r.kept, r.keptOn = m, down
		} else {
			err = sock.Write(down, m, sock.MaxFrameToDNS)
		}
		r.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (r *relay) toAgent(down, up net.Conn) {
	defer r.wg.Done()
	defer down.Close()
	defer up.Close()
	for {
		m, err := sock.Read(down, sock.MaxFrameFromDNS)
		if err != nil {
			return
		}
		if m.Type == sock.TypeImageAck && m.ImageAck != nil {
			r.mu.Lock()
			r.acked = append(r.acked, m.ImageAck.Name)
			r.mu.Unlock()
		}
		if sock.Write(up, m, sock.MaxFrameFromDNS) != nil {
			return
		}
	}
}

func (r *relay) hold() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.held = true
}

// release lets images through again and gives dns the newest one it was kept from.
func (r *relay) release(t *testing.T) {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	r.held = false
	if r.kept == nil {
		t.Fatal("the agent sent no image while the relay held")
	}
	if err := sock.Write(r.down, r.kept, sock.MaxFrameToDNS); err != nil {
		t.Fatal(err)
	}
	r.kept = nil
}

// ackedSeq reports whether dns has acknowledged an image of seq or later.
func (r *relay) ackedSeq(seq uint64) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, n := range r.acked {
		if s, _, ok := image.ParseDirName(n); ok && s >= seq {
			return true
		}
	}
	return false
}

// agentRuns is how many runs of the agent dns has been connected to.
func (r *relay) agentRuns() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.runs)
}

func (r *relay) current() net.Conn {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.down
}

// keptSince reports whether a connection of dns newer than old was sent an image that was
// kept from it.
func (r *relay) keptSince(old net.Conn) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.down != old && r.keptOn == r.down && r.kept != nil
}

// startDNSBehind starts dns on the relay instead of the agent's socket.
func (n *node) startDNSBehind(r *relay, local string, free string) {
	n.t.Helper()
	n.startDNSWith(local, func(c *dnsrole.Config) {
		c.SockPath = r.path
		if free != "" {
			c.Build = querypath.Factory(querypath.Options{
				LocalUnbound: netip.MustParseAddrPort(local), IntervalUnit: 200 * time.Millisecond,
				Free:    querypath.FreeOptions{Unbound: netip.MustParseAddrPort(free)},
				OnBuilt: func(j *querypath.Join) { n.join = j },
			})
		}
	})
}

func (n *node) stopDNS() {
	n.dnsCancel()
	<-n.dnsDone
}

// applied adds the entry to the hub's log and waits until the node has applied it.
func (n *node) applied(s *fakehub.Session, blobs [][]byte, ent *policyv1.ConfigEntry) uint64 {
	n.t.Helper()
	seq := n.addEntry(blobs, ent)
	_ = s.Send(headNotice(seq))
	if _, err := s.Wait(60*time.Second, func(m *hubv1.NodeMessage) bool {
		return m.GetApplyResult().GetSeq() == seq && m.GetApplyResult().GetOk()
	}); err != nil {
		n.t.Fatal(err)
	}
	return seq
}

// boot starts the agent on the first entry, which is in the hub's log already.
func (n *node) boot(cfg *hubv1.NodeConfig) *fakehub.Session {
	n.t.Helper()
	n.startAgent()
	s, err := n.hub.NextSession(15 * time.Second)
	if err != nil {
		n.t.Fatal(err)
	}
	_ = s.Send(serverTime())
	_ = s.Send(nodeConfigMsg(cfg))
	_ = s.Send(headNotice(1))
	if _, err := s.Wait(60*time.Second, func(m *hubv1.NodeMessage) bool { return m.GetApplyResult().GetSeq() == 1 && m.GetApplyResult().GetOk() }); err != nil {
		n.t.Fatal(err)
	}
	eventually(n.t, 30*time.Second, "the NodeConfig", func() bool { return lastNodeVersion(s) == cfg.Version })
	return s
}

func (n *node) hasBlobFile(h [32]byte) bool {
	_, err := os.Stat(filepath.Join(n.cfg.Root, "blobs", hex.EncodeToString(h[:])))
	return err == nil
}

// A blob file stays for as long as dns serves an image that lists it. Two Endpoints of one
// tenant change their profiles while dns is kept on the first image; a second tenant's
// Endpoint is how the test sees dns serve without touching theirs. Neither of the two is
// asked before its file would have gone, so dns has to read it from disk then.
//
// Mutations caught: the delete one commit after the blob left the state, a sweep of what the
// current image does not list at the agent's start, a delete on publishing an image.
func TestBlobStaysWhileDNSServesTheOldImage(t *testing.T) {
	n := newNode(t)
	n.cfg.BlobGrace = time.Second
	// Both loops run often, so anything that would delete has had its chance.
	n.cfg.RetryEvery, n.cfg.LogPoll = 200*time.Millisecond, 200*time.Millisecond
	fu := newFakeUnbound(t, "127.0.0.1", 0, ipV1)

	d1, h1 := profile(t, blockedName)
	d2, h2 := profile(t, "two.example.com")
	d3, h3 := profile(t, "three.example.com")
	ep1, cl1 := endpoint(1, h1)
	ep2, cl2 := endpoint(2, h2)
	ep3, cl3 := endpoint(3, h3)
	n.addEntry([][]byte{d1, d2, d3}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{ep1, ep2, ep3},
		PutClaims: []*policyv1.ClaimRecord{cl1, cl2, cl3}, PairTable: storetest.Table(3, 0)})
	s := n.boot(nodeConfig(1, commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE))
	r := startRelay(t, n.cfg.SockPath)
	n.startDNSBehind(r, fu.addr, "")
	c := &clients{n: n}
	// blocks reports whether the Endpoint's own rule acts on name: a Block answer carries the
	// proxy address, and an Endpoint served as degraded resolves the name instead.
	blocks := func(ep, name string) bool {
		t.Helper()
		m, err := c.tcp(ep, q(name, dns.TypeA))
		if err != nil {
			t.Fatalf("%s from %s: %v", name, ep, err)
		}
		return hasA(m, proxyIPText)
	}
	eventually(t, 90*time.Second, "tenant B answered and the first image acknowledged", func() bool {
		m, err := c.tcp("127.0.0.2", q("two.example.com", dns.TypeA))
		return err == nil && hasA(m, proxyIPText) && r.ackedSeq(1)
	})

	r.hold()
	n1, m1 := profile(t, "one-new.example.com")
	n3, m3 := profile(t, "three-new.example.com")
	new1, _ := endpoint(1, m1)
	new3, _ := endpoint(3, m3)
	n.applied(s, [][]byte{n1, n3}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{new1, new3}, DelBlobs: [][]byte{h1[:], h3[:]}})
	n.applied(s, nil, &policyv1.ConfigEntry{})
	n.applied(s, nil, &policyv1.ConfigEntry{})
	time.Sleep(3 * time.Second) // three graces
	if !blocks("127.0.0.1", blockedName) {
		t.Fatal("Endpoint 1 lost the profile of the image dns serves")
	}
	if !n.hasBlobFile(h1) || !n.hasBlobFile(h3) {
		t.Fatal("a file of the served image is gone")
	}

	// The agent restarts inside the window: its start must delete nothing either.
	n.stopAgent()
	n.startAgent()
	s2, err := n.hub.NextSession(15 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = s2.Send(serverTime())
	eventually(t, 30*time.Second, "dns on the new agent", func() bool { return r.agentRuns() == 2 })
	time.Sleep(3 * time.Second)
	if !blocks("127.0.0.3", "three.example.com") {
		t.Fatal("Endpoint 3 lost the profile of the image dns serves when the agent restarted")
	}
	if r.ackedSeq(2) {
		t.Fatal("dns acknowledged an image the relay kept from it")
	}

	// A dns that stops inside the window starts again on the current image, from disk. It has
	// acknowledged nothing to the agent, so the old files still wait.
	n.stopDNS()
	stopped := r.current()
	n.startDNSBehind(r, fu.addr, "")
	eventually(t, 60*time.Second, "the restarted dns on the current image", func() bool {
		m, err := c.tcp("127.0.0.1", q("one-new.example.com", dns.TypeA))
		return err == nil && hasA(m, proxyIPText)
	})
	if !blocks("127.0.0.3", "three-new.example.com") || blocks("127.0.0.1", blockedName) {
		t.Fatal("the restarted dns does not serve the current image")
	}
	if !n.hasBlobFile(h1) {
		t.Fatal("a file was deleted without an acknowledgement")
	}

	eventually(t, 30*time.Second, "an image kept from the restarted dns", func() bool { return r.keptSince(stopped) })
	r.release(t)
	eventually(t, 30*time.Second, "the old files deleted", func() bool { return !n.hasBlobFile(h1) && !n.hasBlobFile(h3) })
	if !n.hasBlobFile(m1) || !n.hasBlobFile(m3) || !n.hasBlobFile(h2) {
		t.Fatal("a file that is in use was deleted")
	}
	if !blocks("127.0.0.1", "one-new.example.com") || !blocks("127.0.0.2", "two.example.com") {
		t.Fatal("an Endpoint lost its policy after the delete")
	}
}

// A deleted claim (T-355): once dns has acknowledged the image without it, its former source
// is a stranger on every way in, and nothing more is done or recorded in the tenant's name.
// The second tenant is untouched. No Revocation is sent, so the image alone does it.
//
// Mutations caught: the image keeps the claim, the prefix table is handed over from the old
// image, a claim cached per connection.
func TestDeletedClaimIsNotServedAsItsTenant(t *testing.T) {
	n := newNode(t)
	n.cfg.BlobGrace = time.Second
	idU := newFakeUnbound(t, "127.0.0.1", 0, ipV1)
	freeU := newFakeUnbound(t, "127.0.0.1", 0, ipFree)

	d1, h1 := profile(t, blockedName)
	d2, h2 := profile(t, "two.example.com")
	ep1, cl1 := endpoint(1, h1)
	ep2, cl2 := endpoint(2, h2)
	n.addEntry([][]byte{d1, d2}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{ep1, ep2},
		PutClaims: []*policyv1.ClaimRecord{cl1, cl2}, PairTable: storetest.Table(3, 0),
		FreeDns: &policyv1.FreeDns{Enabled: true, Qps: 1000, Version: 5}})
	cfg := freeNodeConfig(1, commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE)
	s := n.boot(cfg)
	// A node with a third address starts held; the hub's RoleHold for its addresses ends it.
	_ = s.Send(clearRoleMsg(cfg))
	r := startRelay(t, n.cfg.SockPath)
	n.startDNSBehind(r, idU.addr, freeU.addr)
	c := &clients{n: n}
	const former, other, stranger = "127.0.0.1", "127.0.0.2", "127.0.0.9"

	ask := func(f func() (*dns.Msg, error)) *dns.Msg {
		t.Helper()
		m, err := f()
		if err != nil {
			t.Fatal(err)
		}
		return m
	}
	tcp := func(src, name string) *dns.Msg {
		t.Helper()
		return ask(func() (*dns.Msg, error) { return c.tcp(src, q(name, dns.TypeA)) })
	}
	eventually(t, 90*time.Second, "both tenants and the free path", func() bool {
		a, errA := c.tcp(former, q(blockedName, dns.TypeA))
		b, errB := c.tcp(other, q("two.example.com", dns.TypeA))
		f, errF := c.free().tcp(stranger, q("free-first.example.net", dns.TypeA))
		return errA == nil && errB == nil && errF == nil && hasA(a, proxyIPText) && hasA(b, proxyIPText) && hasA(f, ipFree)
	})
	// named reports whether a batch from index from on names the claim or the Endpoint.
	named := func(from int, claim, endpointID []byte) bool {
		for _, b := range n.hub.Activity()[from:] {
			for _, e := range b.Entries {
				if string(e.ClaimId) == string(claim) || (endpointID != nil && string(e.EndpointId) == string(endpointID)) {
					return true
				}
			}
		}
		return false
	}
	eventually(t, 30*time.Second, "activity of the claim, so its absence later means something", func() bool {
		return named(0, cl1.ClaimId, nil)
	})

	// A TCP connection opened while the claim stood.
	held, err := (&net.Dialer{Timeout: 3 * time.Second, LocalAddr: &net.TCPAddr{IP: net.ParseIP(former)}}).
		DialContext(context.Background(), "tcp", c.addr(listen.TCP))
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	onHeld := func(name string) *dns.Msg {
		t.Helper()
		return ask(func() (*dns.Msg, error) { return framedAsk(held, q(name, dns.TypeA)) })
	}
	if m := onHeld(blockedName); !hasA(m, proxyIPText) {
		t.Fatalf("the held connection before: %v", m)
	}

	seq := n.applied(s, nil, &policyv1.ConfigEntry{DelClaims: [][]byte{cl1.ClaimId}})
	// Asking while waiting keeps the listener from closing the connection as idle.
	eventually(t, 30*time.Second, "the ack of the image without the claim", func() bool {
		onHeld(blockedName)
		return r.ackedSeq(seq)
	})

	// From the acknowledgement on, with no retry: it means dns serves that image.
	refused := func(how string, m *dns.Msg) {
		t.Helper()
		if m.Rcode != dns.RcodeRefused || len(m.Answer) != 0 {
			t.Fatalf("%s from the former source: rcode %d, %v", how, m.Rcode, m.Answer)
		}
	}
	refused("the connection opened before", onHeld("after-held.example.net"))
	refused("TCP", tcp(former, "after-tcp.example.net"))
	refused("UDP with a cookie", ask(func() (*dns.Msg, error) { return c.udpCookie(former, q("after-udp.example.net", dns.TypeA)) }))
	refused("TCP for the blocked name", tcp(former, blockedName))
	for _, name := range []string{"after-held.example.net", "after-tcp.example.net", "after-udp.example.net"} {
		if idU.asked(name) != 0 || freeU.asked(name) != 0 {
			t.Fatalf("a refused query for %s reached a resolver", name)
		}
	}
	// On FREE_IP the source is anybody: the name its tenant blocks resolves.
	if m := ask(func() (*dns.Msg, error) { return c.free().tcp(former, q(blockedName, dns.TypeA)) }); !hasA(m, ipFree) {
		t.Fatalf("FREE_IP from the former source: %v", m)
	}

	// A claim is recorded once an hour for each protocol, and neither tenant used UDP before
	// the delete. So a served UDP query of the former source would be recorded now, and
	// tenant B's shows that the path to the hub still works.
	time.Sleep(3 * time.Second) // what was recorded before the delete is flushed
	mark := len(n.hub.Activity())
	refused("UDP with a cookie", ask(func() (*dns.Msg, error) { return c.udpCookie(former, q(blockedName, dns.TypeA)) }))
	if m := ask(func() (*dns.Msg, error) { return c.udpCookie(other, q("two.example.com", dns.TypeA)) }); !hasA(m, proxyIPText) {
		t.Fatalf("tenant B after the delete: %v", m)
	}
	if m := tcp(other, allowedName); !hasA(m, ipV1) {
		t.Fatalf("tenant B after the delete: %v", m)
	}
	eventually(t, 30*time.Second, "activity of tenant B after the delete", func() bool { return named(mark, cl2.ClaimId, nil) })
	time.Sleep(2 * time.Second)
	if named(mark, cl1.ClaimId, ep1.EndpointId) {
		t.Fatal("activity names the deleted claim or its Endpoint")
	}
}
