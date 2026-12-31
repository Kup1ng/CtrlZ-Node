package querypath_test

// SC 8a.11 L8, the node's side (Plan.md D212 item 4, T-541): a relay on the panel's path,
// between a real agent and a test hub, that works on the real TCP bytes. In each of the
// three variants of L8's test the primary is then lost, and what is judged is the
// contract's: every answer for an Endpoint name is one address of its pair (SC 8a.1
// invariant 2), no accepted version falls (invariant 6), PanelStale and local mode come
// and go by the bounds of 8a.5, and once the relay passes again one push brings the node
// to the hub's table. How late such a relay makes a move is a recorded risk (8a.9) and
// not judged: here it is shown.
//
// The node is the fallback of the pair, the only one local mode can move, real from its
// applied log to its answers. The agent dials with the production gRPC options and mutual
// TLS (hubconn.Identity.Dial), each of its three connections through a relay of its own,
// which ends TCP and never TLS: it sees only ciphertext, as a device on the path does.
// The hub is the fake hub behind TLS on a real socket. What the real hub's evaluator
// would decide is not here: the test sends the pushes and entries the hub would sign.
//
// Time. The node's clock is the test clock of failover_test.go at a tenth of real speed,
// and the test moves it on; no case waits out a real bound. A clock that is stepped back
// leaves Go's monotonic timers alone, which a test clock cannot do (its Now carries the
// one monotonic reading), so "the node's clock moved back by the delay" is written from
// the hub's side: a ServerTime and a push that the relay will hold are stamped with what
// the node's clock reads when they are let through, which is all a node with such a clock
// sees. The step itself against the agent's timers is held one level lower, by
// TestAStepOfTheNodeClockIsNotTimeWithoutTheHub (internal/agent) and
// TestServerTimeIsKeptWithItsMonotonicReading (internal/agent/control).
//
// Not driven here: gRPC's keepalive pings, the control client's send timeout and its
// reconnect backoff run on real timers and are not reached or only waited out; and a
// filter that drops packets also stops TCP's own acks, which this relay, ending TCP,
// still gives. That one is the lab's (`panelpath`, design).
//
// Linux only, like the other end-to-end tests (upNode skips).

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math"
	"math/big"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hubconn"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// ---- the relay

// The two directions of a relayed connection.
const (
	relayDown = iota // hub to node
	relayUp          // node to hub
)

// tcpRelay passes the bytes of every connection it accepts on to one target, and can hold
// either direction without ending TCP. Bytes keep their order, so letting them through late
// is a delay. It reads even while it holds: what is held waits here.
type tcpRelay struct {
	ln     net.Listener
	target string
	wg     sync.WaitGroup

	mu      sync.Mutex
	changed *sync.Cond
	held    [2]bool // a connection made now starts held in these directions
	conns   []*relayedConn
	closed  bool
}

type relayedConn struct {
	node, hub net.Conn
	dir       [2]relayDir
	since     time.Time // when the relay took the connection
}

type relayDir struct {
	buf           []byte // read and not yet written
	read, written int64
	gate          int64 // bytes of this direction that may be written
	eof           bool
}

// relayMark is a place in one direction of one connection.
type relayMark struct {
	c   *relayedConn
	dir int
	n   int64
}

func newTCPRelay(t *testing.T, target string) *tcpRelay {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &tcpRelay{ln: ln, target: target}
	r.changed = sync.NewCond(&r.mu)
	r.wg.Add(1)
	go r.accept()
	t.Cleanup(r.close)
	return r
}

func (r *tcpRelay) accept() {
	defer r.wg.Done()
	for {
		node, err := r.ln.Accept()
		if err != nil {
			return
		}
		hub, err := net.Dial("tcp", r.target)
		if err != nil {
			_ = node.Close()
			continue
		}
		c := &relayedConn{node: node, hub: hub, since: time.Now()}
		r.mu.Lock()
		if r.closed {
			r.mu.Unlock()
			_, _ = node.Close(), hub.Close()
			return
		}
		for d := range c.dir {
			if !r.held[d] {
				c.dir[d].gate = math.MaxInt64
			}
		}
		r.conns = append(r.conns, c)
		r.wg.Add(4)
		go r.read(c, relayDown, hub)
		go r.write(c, relayDown, node)
		go r.read(c, relayUp, node)
		go r.write(c, relayUp, hub)
		r.changed.Broadcast()
		r.mu.Unlock()
	}
}

func (r *tcpRelay) read(c *relayedConn, dir int, src net.Conn) {
	defer r.wg.Done()
	b := make([]byte, 32<<10)
	for {
		n, err := src.Read(b)
		r.mu.Lock()
		d := &c.dir[dir]
		d.buf = append(d.buf, b[:n]...)
		d.read += int64(n)
		d.eof = err != nil
		r.changed.Broadcast()
		r.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (r *tcpRelay) write(c *relayedConn, dir int, dst net.Conn) {
	defer r.wg.Done()
	r.mu.Lock()
	defer r.mu.Unlock()
	d := &c.dir[dir]
	for !r.closed {
		if n := min(int64(len(d.buf)), d.gate-d.written); n > 0 {
			chunk := d.buf[:n]
			r.mu.Unlock()
			_, err := dst.Write(chunk)
			r.mu.Lock()
			d.buf, d.written = d.buf[n:], d.written+n
			r.changed.Broadcast()
			if err != nil {
				break
			}
			continue
		}
		if d.eof {
			break
		}
		r.changed.Wait()
	}
	// One side is gone: the connection goes, and with it what was held.
	_, _ = c.node.Close(), c.hub.Close()
}

// hold stops the directions named, on every connection and on those made later. What has
// arrived still passes; nothing after it does. The connections stay open.
func (r *tcpRelay) hold(dirs ...int) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, dir := range dirs {
		r.held[dir] = true
		for _, c := range r.conns {
			c.dir[dir].gate = c.dir[dir].read
		}
	}
}

// pass lets every byte through again, the held ones first.
func (r *tcpRelay) pass() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.held = [2]bool{}
	for _, c := range r.conns {
		c.dir[relayDown].gate, c.dir[relayUp].gate = math.MaxInt64, math.MaxInt64
	}
	r.changed.Broadcast()
}

// mark is how far a direction of the newest connection has arrived.
func (r *tcpRelay) mark(dir int) relayMark {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.conns) == 0 {
		return relayMark{dir: dir}
	}
	c := r.conns[len(r.conns)-1]
	return relayMark{c: c, dir: dir, n: c.dir[dir].read}
}

// release lets a held direction through as far as m.
func (r *tcpRelay) release(m relayMark) {
	r.mu.Lock()
	defer r.mu.Unlock()
	m.c.dir[m.dir].gate = m.n
	r.changed.Broadcast()
}

// waiting is how many bytes of a direction of the newest connection are held here.
func (r *tcpRelay) waiting(dir int) int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.conns) == 0 {
		return 0
	}
	d := r.conns[len(r.conns)-1].dir[dir]
	return max(0, d.read-d.gate)
}

func (r *tcpRelay) accepted() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.conns)
}

// acceptedAt is when the relay took its i-th connection, counted from 0: a time read where
// the dial arrived, so a test goroutine that runs late does not make a dial look late.
func (r *tcpRelay) acceptedAt(i int) time.Time {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.conns[i].since
}

func (r *tcpRelay) close() {
	r.mu.Lock()
	r.closed = true
	_ = r.ln.Close()
	for _, c := range r.conns {
		_, _ = c.node.Close(), c.hub.Close()
	}
	r.changed.Broadcast()
	r.mu.Unlock()
	r.wg.Wait()
}

// arrival waits for what the hub has just sent to reach the relay: more than at before,
// and nothing further for 30 ms.
func (r *tcpRelay) arrival(t *testing.T, before relayMark) relayMark {
	t.Helper()
	var m relayMark
	last, since := int64(-1), time.Now()
	waitFor(t, "the hub's bytes at the relay", func() bool {
		if m = r.mark(before.dir); m.n != last {
			last, since = m.n, time.Now()
			return false
		}
		return m.n > before.n && time.Since(since) > 30*time.Millisecond
	})
	return m
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	waitWithin(t, 30*time.Second, what, f)
}

func waitWithin(t *testing.T, d time.Duration, what string, f func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !f(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("timed out waiting for %s", what)
		}
	}
}

// ---- the node behind the relays

// l8node is the fallback of the global pair (node 1 of storetest.Table) behind the relays.
type l8node struct {
	*fnode
	relays   map[hubconn.Role]*tcpRelay
	sessions []*fakehub.Session // every Control stream the node has opened, in order
	lost     chan struct{}      // closed when the primary is lost
	dials    atomic.Int64       // probe dials that failed since then
}

// relayedHub serves the fake hub of n over mutual TLS on a real socket, and gives n an
// identity that trusts it by the chain and by the pin, as an installed node does.
func relayedHub(t *testing.T, n *node) (*hubconn.Identity, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ctmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "node ca"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(10 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cder, err := x509.CreateCertificate(rand.Reader, ctmpl, ctmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(cder)
	leaf := func(cn string, usage x509.ExtKeyUsage, ips ...net.IP) ([]byte, *ecdsa.PrivateKey) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(int64(usage) + 2), Subject: pkix.Name{CommonName: cn},
			IPAddresses: ips, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(10 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{usage}}, ca, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		return der, k
	}
	nder, nkey := leaf(hex.EncodeToString(storetest.NodeID(n.idx)), x509.ExtKeyUsageClientAuth)
	hder, hkey := leaf("hub", x509.ExtKeyUsageServerAuth, net.IPv4(127, 0, 0, 1))
	hubLeaf, _ := x509.ParseCertificate(hder)
	kder, _ := x509.MarshalPKCS8PrivateKey(nkey)
	id, err := hubconn.NewIdentity(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: nder}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cder}), hubconn.SPKIHash(hubLeaf), "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	n.nodeKey = nkey // the zone key of the CertBundle is sealed to it

	pool := x509.NewCertPool()
	pool.AddCert(ca)
	srv := grpc.NewServer(
		grpc.Creds(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"},
			Certificates: []tls.Certificate{{Certificate: [][]byte{hder}, PrivateKey: hkey}}, ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool})),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{MinTime: 5 * time.Second, PermitWithoutStream: true}),
		grpc.StatsHandler(n.hub))
	hubv1.RegisterNodeHubServer(srv, n.hub)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(srv.Stop)
	return id, ln.Addr().String()
}

// upRelayed brings the fallback up behind the relays and gives it the hub's first table,
// so that it answers the primary. The primary's probes do not complete until lose.
func upRelayed(t *testing.T, adjust func(*node)) *l8node {
	t.Helper()
	l := &l8node{relays: map[hubconn.Role]*tcpRelay{}, lost: make(chan struct{})}
	l.fnode = upNode(t, 1, upOpts{prepare: func(n *node) {
		id, hub := relayedHub(t, n)
		for _, role := range []hubconn.Role{hubconn.RoleControl, hubconn.RoleTransfer, hubconn.RoleUpload} {
			l.relays[role] = newTCPRelay(t, hub)
		}
		n.cfg.Identity = id
		n.cfg.Dial = func(role hubconn.Role) (*grpc.ClientConn, error) {
			return id.Dial(l.relays[role].ln.Addr().String(), role)
		}
		n.cfg.ServerTimeTimeout = 0 // the production 30 s
		n.clock.setRate(0.1)
		n.cfg.ProbeEvery = 100 * time.Millisecond
		n.cfg.ProbeTimeout = 200 * time.Millisecond
		n.cfg.ProbeDial = func(context.Context, string, string) (net.Conn, error) {
			// While the primary lives no round ends, so none can count against it.
			select {
			case <-l.lost:
			case <-t.Context().Done():
			}
			l.dials.Add(1)
			return nil, &net.OpError{Op: "dial", Err: syscallRefused{}}
		}
		if adjust != nil {
			adjust(n)
		}
	}})
	l.sessions = []*fakehub.Session{l.s}
	l.tick(50)
	l.wantAddr("the hub's first table", primaryIP)
	return l
}

// hubNow is the hub's clock: the node's, as nothing here sets one of them wrong.
func (l *l8node) hubNow() int64 { return l.clock.Now().Unix() }

func (l *l8node) send(m *hubv1.HubMessage) {
	l.t.Helper()
	if err := l.s.Send(m); err != nil {
		l.t.Fatalf("the hub cannot send, the node's Control stream is gone: %v", err)
	}
}

// tickAt is what the hub sends every 10 s (SC 8a.4 Publication): a ServerTime and right
// behind it the table, both stamped now.
func (l *l8node) tickAt(now int64, version uint64, withdrawn ...int) {
	l.t.Helper()
	pt := storetest.Table(3, version, withdrawn...)
	pt.ExpiresAt = now + 1800
	l.send(&hubv1.HubMessage{Body: &hubv1.HubMessage_ServerTime{ServerTime: &hubv1.ServerTime{Now: now}}})
	l.send(&hubv1.HubMessage{Body: &hubv1.HubMessage_PairTable{PairTable: l.keys.Sign(l.t, pt)}})
}

func (l *l8node) tick(version uint64, withdrawn ...int) {
	l.t.Helper()
	l.tickAt(l.hubNow(), version, withdrawn...)
}

// advance moves the node's clock on by d in steps the prober can follow: once the primary
// is lost, probe rounds run after each step, or the run of failed rounds would be broken
// by the gap (15 s).
func (l *l8node) advance(d time.Duration) {
	l.t.Helper()
	for ; d > 0; d -= 8 * time.Second {
		l.clock.Advance(min(d, 8*time.Second))
		l.rounds()
	}
}

// rounds waits for a few probe rounds: two targets, DoT and DoH, are four dials a round.
func (l *l8node) rounds() {
	l.t.Helper()
	select {
	case <-l.lost:
	default:
		return
	}
	want := l.dials.Load() + 12
	waitFor(l.t, "probe rounds", func() bool { return l.dials.Load() >= want })
}

func (l *l8node) lose() {
	l.t.Helper()
	close(l.lost)
	l.rounds()
}

// answers judges the hostname's answer as it stands now: advance has given the agent's
// table loop (every 50 ms) and dns several of their turns.
func (l *l8node) answers(why, ip string) {
	l.t.Helper()
	if r := l.zoneQ(ridHost(1), dns.TypeA); len(r.Answer) != 1 || addrOf(r) != ip {
		l.t.Fatalf("%s: want %s, got %s %v", why, ip, dns.RcodeToString[r.Rcode], r.Answer)
	}
}

// peerView is what the newest Heartbeat of the current stream reports of the pushes.
func (l *l8node) peerView() (version, refusals uint64, last hubv1.PushRefusal) {
	msgs := l.s.Messages()
	for i := len(msgs) - 1; i >= 0; i-- {
		if hb := msgs[i].GetHeartbeat(); hb != nil {
			pv, err := wire.ValidatePeerView(hb.PeerView)
			if err != nil {
				return 0, 0, 0
			}
			return pv.PairTableVersion, pv.Refusals, pv.LastRefusal
		}
	}
	return 0, 0, 0
}

// taken waits for the node to report the version as the one it uses.
func (l *l8node) taken(version uint64) {
	l.t.Helper()
	waitFor(l.t, fmt.Sprintf("version %d in the node's Heartbeat", version), func() bool {
		v, _, _ := l.peerView()
		return v == version
	})
}

// newSession waits for the node to open another Control stream.
func (l *l8node) newSession() {
	l.t.Helper()
	s, err := l.hub.NextSession(30 * time.Second)
	if err != nil {
		l.t.Fatal(err)
	}
	l.s, l.sessions = s, append(l.sessions, s)
}

// sameStream fails when the node has opened another Control stream.
func (l *l8node) sameStream(why string) {
	l.t.Helper()
	if _, err := l.hub.NextSession(time.Millisecond); err == nil {
		l.t.Fatalf("%s: the node cut its Control stream", why)
	}
}

// versionsNeverFell reads every Heartbeat of every stream in order: the version a node
// uses only rises (SC 8a.1 invariant 6).
func (l *l8node) versionsNeverFell() {
	var last uint64
	for i, s := range l.sessions {
		for _, m := range s.Messages() {
			hb := m.GetHeartbeat()
			if hb == nil {
				continue
			}
			pv, err := wire.ValidatePeerView(hb.PeerView)
			if err != nil {
				l.t.Errorf("stream %d: a Heartbeat whose PeerView does not read: %v", i+1, err)
				return
			}
			if pv.PairTableVersion < last {
				l.t.Errorf("stream %d: the version in use fell from %d to %d", i+1, last, pv.PairTableVersion)
				return
			}
			last = pv.PairTableVersion
		}
	}
}

// watch asks for both tenants' hostnames until the returned stop, and judges every answer:
// one address of the pair for A, NODATA for AAAA, never empty, NXDOMAIN or REFUSED (SC
// 8a.1 invariant 2). A query with no reply judges nothing and is only counted.
func (l *l8node) watch() (stop func()) {
	done, finished := make(chan struct{}), make(chan struct{})
	var good, silent int
	var wrong []string
	go func() {
		defer close(finished)
		for {
			for _, c := range []struct {
				name string
				qt   uint16
			}{{ridHost(1), dns.TypeA}, {ridHost(2), dns.TypeA}, {ridHost(1), dns.TypeAAAA}} {
				r, err := l.c.udp("", q(c.name, c.qt))
				if err != nil {
					silent++
					continue
				}
				ok := r.Authoritative && echoes(r, c.name, c.qt)
				if c.qt == dns.TypeA {
					ok = ok && r.Rcode == dns.RcodeSuccess && len(r.Answer) == 1 && r.Answer[0].Header().Ttl == 30 &&
						(addrOf(r) == primaryIP || addrOf(r) == fallbackIP)
				} else {
					ok = ok && isNoData(r)
				}
				if ok {
					good++
				} else if len(wrong) < 5 {
					wrong = append(wrong, fmt.Sprintf("%s %s: %s %v", c.name, dns.TypeToString[c.qt], dns.RcodeToString[r.Rcode], r.Answer))
				}
			}
			select {
			case <-done:
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}()
	return func() {
		close(done)
		<-finished
		if len(wrong) > 0 || good < 30 {
			l.t.Errorf("the pair's hostnames: %d good answers, %d queries with no reply, wrong: %v", good, silent, wrong)
		}
	}
}

// tenantDiff asks as the tenant of Endpoint ep, over its Plain DNS claim, a name its
// profile blocks and one it lets through, and says what differs. "" is as it should be.
func (l *l8node) tenantDiff(ep int, blocked, resolved string) string {
	src := fmt.Sprintf("127.0.0.%d", ep)
	for name, want := range map[string]bool{blocked: false, resolved: true} {
		r, err := l.c.tcp(src, q(name, dns.TypeA))
		if err != nil || r.Rcode != dns.RcodeSuccess || hasA(r, ipV1) != want {
			return fmt.Sprintf("tenant %d asked %s, resolved wanted %v: %v %v", ep, name, want, r, err)
		}
	}
	return ""
}

// ---- (a) the hub's bytes late

// The relay delays what the hub sends by a growing amount while less than 30 s of the
// node's clock passes between the ServerTimes it lets through, and the node's clock is back
// by the delay. The node cannot tell: it sets no PanelStale, so it keeps the primary it has
// lost until the hub's late withdrawal reaches it. Past 30 s the stream is cut, local mode
// moves the answer, and the relay passing again, one push restores the hub's table.
//
// Mutants: the control client cuts a stream sooner than 30 s without a ServerTime; a new
// stream alone ends PanelStale; local mode applies with the panel fresh; a lower version is
// taken.
func TestT541L8DelayedHubBytes(t *testing.T) {
	l := upRelayed(t, nil)
	defer l.watch()()
	defer l.versionsNeverFell()
	ctl := l.relays[hubconn.RoleControl]
	skew := l.alerts.Count(alert.Skew)

	ctl.hold(relayDown)
	l.lose()

	// The hub goes on, a ServerTime and a table every 10 s; its table number 5 withdraws
	// the primary. The node gets table k only 25 s of its clock after table k-1, so each
	// is 15 s older than the last when it arrives: 90 s by the sixth. Each is stamped
	// with what the node's clock, moved back by that delay, reads then: the clock of
	// the round that lets it through. That is counted from the clock of the round that
	// sends it, not from the start, because the node's clock also runs with real time,
	// and on a slow runner that drift, added up over the whole test, would pass the
	// 2 s of the skew alert.
	withdraws := func(k int) []int {
		if k == 5 {
			return []int{0}
		}
		return nil
	}
	var marks []relayMark // marks[k-1] is where table k ends
	want := primaryIP
	for k := 1; k <= 6; k++ {
		l.advance(25 * time.Second)
		l.answers(fmt.Sprintf("table %d not yet here, %d s behind", k, 15*k), want)
		for j := len(marks) + 1; j*10 <= 25*k; j++ {
			before := ctl.mark(relayDown)
			l.tickAt(l.hubNow()+int64(25*(j-k)), uint64(50+j), withdraws(j)...)
			marks = append(marks, ctl.arrival(t, before))
		}
		if ctl.waiting(relayDown) == 0 {
			t.Fatal("the relay holds nothing: nothing is delayed")
		}
		ctl.release(marks[k-1])
		l.taken(uint64(50 + k))
		want = primaryIP
		if k == 5 {
			want = fallbackIP
		}
		l.wantAddr(fmt.Sprintf("table %d", k), want)
	}
	// The hub had sent the withdrawal 50 s after the loss, and the node, its probes of the
	// primary failing for well over 90 s, stayed by the table it had: that is the recorded
	// risk of 8a.9, and it holds only while no two ServerTimes are 30 s apart.
	l.sameStream("gaps of 25 s")
	if got := l.alerts.Count(alert.Skew); got != skew {
		t.Fatalf("the skew alert fired %d times with the clock back by the delay", got-skew)
	}

	// The gap passes 30 s: PanelStale, and with the primary down for over 90 s in its own
	// view, local mode. The stream is cut and the one after it is held too.
	l.advance(31 * time.Second)
	l.wantAddr("31 s with no ServerTime", fallbackIP)

	// The relay passes again. A new stream alone changes nothing; the first ServerTime and
	// the push behind it bring the node to the hub's table.
	ctl.pass()
	l.newSession()
	waitFor(t, "two Heartbeats on the new stream", func() bool { return len(l.s.Messages()) >= 2 })
	l.answers("a new stream with no ServerTime yet", fallbackIP)
	l.tick(70)
	l.wantAddr("one push after the relay", primaryIP)
	l.taken(70)

	// A table from before the delay, arriving last, is refused and moves nothing.
	l.tick(51, 0)
	waitFor(t, "the refusal in the Heartbeat", func() bool {
		v, n, why := l.peerView()
		return v == 70 && n == 1 && why == hubv1.PushRefusal_PUSH_REFUSAL_LOWER_VERSION
	})
	l.advance(time.Second)
	l.answers("an older table", primaryIP)
}

// ---- (b) the node's bytes held

// The relay holds what the node sends, once its stream is open: the hub reads nothing for
// far more than the 15 s after which it counts the node silent, while the node hears every
// ServerTime and push. The node is not PanelStale, takes each table at once, and keeps the
// primary it has lost until the hub's table withdraws it: its own view moves nothing while
// it hears the hub. When the relay passes, the held Heartbeats arrive and one push brings
// the node to the hub's table.
//
// Mutant: local mode applies with the panel fresh.
func TestT541L8HeldNodeBytes(t *testing.T) {
	l := upRelayed(t, nil)
	defer l.watch()()
	defer l.versionsNeverFell()
	ctl := l.relays[hubconn.RoleControl]

	ctl.hold(relayUp)
	l.lose()
	// A Heartbeat that was on its way is read, and the next one waits in the relay.
	heard, since := -1, time.Now()
	waitFor(t, "the hub to hear nothing more", func() bool {
		if n := len(l.s.Messages()); n != heard {
			heard, since = n, time.Now()
			return false
		}
		return ctl.waiting(relayUp) > 0 && time.Since(since) > 300*time.Millisecond
	})

	version := uint64(50)
	for range 12 {
		l.advance(10 * time.Second)
		l.answers("the hub hears nothing, the node hears the hub", primaryIP)
		version++
		l.tick(version)
	}
	if n := len(l.s.Messages()); n != heard {
		t.Fatalf("the relay let %d of the node's messages through", n-heard)
	}
	// The hub's withdrawal arrives and is followed at once, and so is its failback.
	version++
	l.tick(version, 0)
	l.wantAddr("the hub's table withdraws the primary", fallbackIP)
	version++
	l.tick(version)
	l.wantAddr("the hub's table restores it", primaryIP)

	ctl.pass()
	l.taken(version)
	if n := len(l.s.Messages()); n <= heard {
		t.Fatal("the held Heartbeats did not arrive")
	}
	version++
	l.tick(version, 0)
	l.wantAddr("one push after the relay", fallbackIP)
	l.taken(version)
	version++
	l.tick(version)
	l.wantAddr("cleared", primaryIP)
	l.sameStream("the node's bytes held")

	// What the node's own view would have done all along, had the panel been gone: the
	// primary is down for it, and 31 s without a ServerTime move the answer.
	l.advance(31 * time.Second)
	l.wantAddr("31 s with no ServerTime", fallbackIP)
}

// ---- (c) only the transfer connection filtered

// A filter passes nothing on the transfer connection, and on those the node dials after it,
// while Control goes on. The hub writes an entry that revokes a node and changes one
// tenant's policy. The node learns the head and cannot fetch it: it goes on by the old
// entry with no PanelStale (SC 8a.9), takes each push at once, the withdrawal of its lost
// primary included, and cuts and dials again the transfer connection. When the filter ends
// the entry applies, and the pushed withdrawal outlives it.
//
// Mutants: transfers go on the Control connection; a stalled transfer keeps its connection;
// the membership of an applied entry drops the pushed flags.
func TestT541L8FilteredTransferConnection(t *testing.T) {
	const later = "later.example.com"
	// The idle limit of a transfer is a real timer: 2 s here, 30 s in production.
	l := upRelayed(t, func(n *node) { n.cfg.TransferIdle = 2 * time.Second })
	defer l.watch()()
	defer l.versionsNeverFell()
	xfer := l.relays[hubconn.RoleTransfer]
	servers := func() int { return len(l.zoneQ(zoneName+".", dns.TypeNS).Answer) }
	if d := l.tenantDiff(1, blockedByOne, later) + l.tenantDiff(2, blockedByTwo, later); d != "" {
		t.Fatal(d)
	}

	dialled := xfer.accepted()
	xfer.hold(relayDown, relayUp)
	held := time.Now()
	d3, h3 := profile(t, later)
	ep1, _ := endpoint(1, h3)
	pt := storetest.Table(3, 1)
	pt.Nodes[2].SpkiSha256 = nil // the third node is revoked
	seq := l.addEntry([][]byte{d3}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{ep1}, PairTable: validTable(t, pt)})
	l.tick(51)
	l.send(headNotice(seq))
	l.taken(51)
	// gRPC's keepalive closes a silent connection by itself, 10 to 20 s after the hold (Time
	// and Timeout of 10 s in hubconn.Options, counted from the last byte read, which may be
	// 10 s old at the hold). What is asked is that the transfer's own idle limit does: 2 s
	// here and a backoff of at most 2 s, so the next dial comes well inside 8 s.
	waitFor(t, "the node to cut the filtered connection and dial another", func() bool { return xfer.accepted() > dialled })
	if d := xfer.acceptedAt(dialled).Sub(held); d > 8*time.Second {
		t.Fatalf("the node dialled another transfer connection %v after the hold: the idle limit of the transfer did not cut the filtered one", d)
	}

	l.lose()
	version := uint64(51)
	for range 10 {
		l.advance(10 * time.Second)
		l.answers("only the transfer connection is filtered", primaryIP)
		version++
		l.tick(version)
	}
	l.taken(version)
	behind := func(why string) {
		t.Helper()
		msgs := l.s.Messages()
		for i := len(msgs) - 1; i >= 0; i-- {
			if hb := msgs[i].GetHeartbeat(); hb != nil {
				if hb.AppliedSeq != seq-1 {
					t.Fatalf("%s: applied_seq %d through a filtered transfer connection", why, hb.AppliedSeq)
				}
				break
			}
		}
		if n := servers(); n != 3 {
			t.Fatalf("%s: %d name servers, the revocation is not here yet", why, n)
		}
		if d := l.tenantDiff(1, blockedByOne, later) + l.tenantDiff(2, blockedByTwo, later); d != "" {
			t.Fatalf("%s: %s", why, d)
		}
	}
	behind("100 s behind")
	version++
	l.tick(version, 0)
	l.wantAddr("the withdrawal comes by Control", fallbackIP)
	l.taken(version)
	behind("after the push")

	// The filter ends, the hub sends nothing new, and the node catches up by itself.
	xfer.pass()
	waitFor(t, "the entry to apply", func() bool {
		msgs := l.s.Messages()
		for i := len(msgs) - 1; i >= 0; i-- {
			if hb := msgs[i].GetHeartbeat(); hb != nil {
				return hb.AppliedSeq == seq
			}
		}
		return false
	})
	eventually(t, 30*time.Second, "the new policy and the revocation", func() bool {
		return servers() == 2 && l.tenantDiff(1, later, blockedByOne) == ""
	})
	if d := l.tenantDiff(2, blockedByTwo, later); d != "" {
		t.Fatalf("tenant 1's change reached tenant 2: %s", d)
	}
	l.advance(time.Second)
	l.answers("the entry keeps the pushed withdrawal", fallbackIP)
	version++
	l.tick(version)
	l.wantAddr("one push after the filter", primaryIP)
	l.taken(version)
	l.sameStream("a filtered transfer connection")

	// The primary has been down in this node's view all along.
	l.advance(31 * time.Second)
	l.wantAddr("31 s with no ServerTime", fallbackIP)
}
