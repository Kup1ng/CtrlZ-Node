//go:build unboundlab && linux

package querypath_test

// The cases of the T-559 row in which the flood comes with something more than
// load: forged replies, delegations to addresses that must not be asked, a flood
// of connections or of one shared prefix, and an authority that limits its
// replies. Each is judged like the others, against the unflooded run of the same
// mode, and each also checks that what it sent did reach what it was meant for,
// so that a case whose attack never arrived does not pass.

import (
	"context"
	"fmt"
	"math/rand/v2"
	"net"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	agentunbound "github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

const labPlainPort = 5353

// spoofedRandom is the flood of the first case of the campaign, for the cases that
// run one beside their attack.
func (l *floodLab) spoofedRandom() func(context.Context, *sync.WaitGroup, *floodStats) {
	return func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		udpFlood(ctx, l.t, wg, spoofed(), freeBindAddr, floodRate, randomName, st)
	}
}

// unwanted is the resolver's count of replies that matched no query of its own.
func unwanted(t *testing.T, p *labProc) int64 {
	t.Helper()
	bin, err := exec.LookPath("unbound-control")
	if err != nil {
		bin = "/usr/sbin/unbound-control"
	}
	out, err := exec.Command(bin, "-c", p.conf, "stats_noreset").CombinedOutput()
	if err != nil {
		t.Fatalf("unbound-control stats_noreset: %v: %s", err, out)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if v, ok := strings.CutPrefix(line, "unwanted.replies="); ok {
			n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return n
		}
	}
	t.Fatal("unbound-control printed no unwanted.replies: whether a forged reply arrived cannot be told")
	return 0
}

// heldByUnbound asks an Unbound itself, past the node and its cache, for the names
// the identified client keeps asking, and wants the true answer for each.
func heldByUnbound(t *testing.T, name string, p *labProc, names []string) {
	t.Helper()
	c := &dns.Client{Timeout: 5 * time.Second}
	for _, n := range names {
		if r, _, err := c.Exchange(q(n, dns.TypeA), p.p.Listen.String()); err != nil || !hasA(r, labAnswerIP) {
			t.Errorf("case %s: the Unbound at %s holds no true answer for %s: %v %v", name, p.p.Listen, n, err, r)
			return
		}
	}
}

func cachedNames() []string {
	var names []string
	for i := range 20 {
		names = append(names, "id-c"+strconv.Itoa(i)+".ctrlzlab")
	}
	return names
}

// forgedAuthority floods the free path while every authority answer comes after
// four forged ones. An identified or proven client that were given a forged
// address would count as unanswered.
func (l *floodLab) forgedAuthority(base caseResult, seen *labSeen, idU *labProc) {
	t := l.t
	t.Helper()
	const name = "recursive-forged-authority"
	idBefore, freeBefore, sent := unwanted(t, idU), unwanted(t, l.free), seen.forged.Load()
	seen.forge.Store(true)
	defer seen.forge.Store(false)
	l.flooded(name, base, false, l.spoofedRandom())
	heldByUnbound(t, name, idU, cachedNames())
	id, free := unwanted(t, idU)-idBefore, unwanted(t, l.free)-freeBefore
	sent = seen.forged.Load() - sent
	t.Logf("FLOOD case=%s forged_sent=%d identified_unwanted=%d free_unwanted=%d", name, sent, id, free)
	if id < 100 || free < 100 {
		t.Errorf("case %s: the resolvers counted %d and %d unwanted replies of %d forged ones: they did not arrive, so the case proves nothing", name, id, free, sent)
	}
}

// labPlain is a plain upstream that forges: ahead of each UDP answer a reply with
// another ID, and ahead of every other one also a reply with the right ID and
// another question, which the node must not take for its own.
type labPlain struct{ forged atomic.Int64 }

func (s *labPlain) ServeDNS(w dns.ResponseWriter, r *dns.Msg) {
	if _, udp := w.RemoteAddr().(*net.UDPAddr); udp {
		if w.WriteMsg(labForgery(r, r.Id+1)) == nil {
			s.forged.Add(1)
		}
		if r.Id&1 == 0 {
			other := r.Copy()
			other.Question[0].Name = "forged.ctrlzlab."
			if w.WriteMsg(labForgery(other, r.Id)) == nil {
				s.forged.Add(1)
			}
		}
		labPool.overUDP(labPlainPort, r)
		_ = w.WriteMsg(labUpstreamAnswer(r))
		return
	}
	_ = w.WriteMsg(labPool.answer(context.Background(), labPlainPort, w.RemoteAddr().String(), r))
}

func startLabPlain(t *testing.T) *labPlain {
	t.Helper()
	s := &labPlain{}
	addr := net.JoinHostPort(labUpIP, strconv.Itoa(labPlainPort))
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	for _, srv := range []*dns.Server{{PacketConn: pc, Handler: s}, {Listener: ln, Handler: s, MaxTCPQueries: -1}} {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		go func() { _ = srv.ActivateAndServe() }()
		<-started
		t.Cleanup(func() { _ = srv.Shutdown() })
	}
	return s
}

// forgedUpstream is upstream mode over plain UDP, the one kind a spoofer off the
// path can write into, with forged replies ahead of every answer to the identified
// client, under a flood of free misses to the same upstream.
func (l *floodLab) forgedUpstream(seen *labSeen) {
	t := l.t
	t.Helper()
	const name = "upstream-udp-forged"
	up := startLabPlain(t)
	row := &hubv1.Upstream{Id: []byte(strings.Repeat("u", 16)), Kind: commonv1.UpstreamKind_UPSTREAM_KIND_UDP,
		Address: net.JoinHostPort(labUpIP, strconv.Itoa(labPlainPort)), BootstrapIp: net.ParseIP(labUpIP).To4(), TimeoutMs: 5000, HealthIntervalS: 5}
	l.apply(l.config(commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, row))
	base := l.baseline("upstream-udp-baseline", false)
	sent := up.forged.Load()
	l.flooded(name, base, false, l.counted(name, seen, false, l.spoofedRandom(), plainPool))
	sent = up.forged.Load() - sent
	t.Logf("FLOOD case=%s forged_sent=%d", name, sent)
	if sent < 100 {
		t.Errorf("case %s: the upstream forged %d replies, so the case proves nothing", name, sent)
	}
}

// holdFree has the free Unbound cache some names before the authorities go.
func (l *floodLab) holdFree() []string {
	t := l.t
	t.Helper()
	var names []string
	for i := range 10 {
		names = append(names, "p-held-"+strconv.Itoa(i)+".ctrlzlab")
		if rc := l.askProven(names[i]); rc != dns.RcodeSuccess {
			t.Fatalf("%s before the cut: rcode %d", names[i], rc)
		}
	}
	return names
}

// spray throws forged replies from port 53 at every port of both Unbounds' ranges:
// from the address of the authority they ask, which is the best an off-path
// spoofer can do, and from a host across the wire. Free misses keep queries of the
// free Unbound waiting meanwhile. The function it returns ends the spray and
// checks that it arrived and that the free Unbound still holds its names; the
// caller checks what the identified one holds.
func (l *floodLab) spray(seen *labSeen, idU *labProc, held []string) func() {
	t := l.t
	t.Helper()
	to := seen.resolver.Load()
	if to == nil || seen.tld == nil {
		t.Fatal("no resolver has asked the authority yet")
	}
	idBefore, freeBefore := unwanted(t, idU), unwanted(t, l.free)
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	var st floodStats
	udpFlood(ctx, t, &wg, spoofed(), freeBindAddr, floodFreeQPS, randomName, &st)
	var sent atomic.Int64
	wg.Add(1)
	go func() {
		defer wg.Done()
		m := q("p-held-0.ctrlzlab", dns.TypeA)
		tick := time.NewTicker(10 * time.Millisecond)
		defer tick.Stop()
		port := agentunbound.FreePortLo
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
			}
			for range 200 {
				if w, err := labForgery(m, uint16(rand.Uint32())).Pack(); err == nil {
					if _, err := seen.tld.WriteTo(w, &net.UDPAddr{IP: to.IP, Port: port}); err == nil {
						sent.Add(1)
					}
				}
				if port++; port > agentunbound.IdentifiedPortHi {
					port = agentunbound.FreePortLo
				}
			}
		}
	}()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	far := exec.Command("ip", "netns", "exec", farNS, self, "-test.run", "^TestFloodFarClient$", "-test.v")
	far.Env = append(os.Environ(), "CTRLZ_FLOOD_FAR=spray")
	if out, err := far.CombinedOutput(); err != nil || !strings.Contains(string(out), "--- PASS: TestFloodFarClient") {
		t.Errorf("the spray from across the wire: %v: %s", err, out)
	}
	return func() {
		cancel()
		wg.Wait()
		id, free := unwanted(t, idU)-idBefore, unwanted(t, l.free)-freeBefore
		t.Logf("FLOOD case=recursive-cut-off-spray forged_sent=%d identified_unwanted=%d free_unwanted=%d", sent.Load(), id, free)
		if id == 0 || free == 0 {
			t.Error("no forged reply of the spray reached a socket of one of the Unbounds, so the spray proves nothing about it")
		}
		heldByUnbound(t, "recursive-cut-off-spray free", l.free, held)
	}
}

// farSpray is the spray of a host across the wire: replies from its own port 53 to
// every port of both ranges at both of the node's addresses.
func farSpray(t *testing.T) {
	t.Helper()
	pc, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(farIP), Port: 53})
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	m := q("p-held-0.ctrlzlab", dns.TypeA)
	sent := 0
	for range 3 {
		for _, at := range []string{identifiedIP, freeBindAddr} {
			for port := agentunbound.FreePortLo; port <= agentunbound.IdentifiedPortHi; port++ {
				w, err := labForgery(m, uint16(rand.Uint32())).Pack()
				if err != nil {
					t.Fatal(err)
				}
				if _, err := pc.WriteToUDP(w, &net.UDPAddr{IP: net.ParseIP(at), Port: port}); err == nil {
					sent++
				}
				if port%100 == 99 {
					time.Sleep(time.Millisecond)
				}
			}
		}
	}
	if sent == 0 {
		t.Fatal("nothing could be sent from across the wire")
	}
}

// labReferrals are where the delegations of the delegation case point: a private
// network, the provider's shared range, the DNS_IP of another node of
// storetest.Table, and a public address that is the control of the case.
var labReferrals = map[string]string{"to10": "10.66.0.53", "tocgn": "100.66.0.53", "tonode": "1.1.1.1", "toctl": "11.0.0.67"}

// labGlue counts, for each address a delegation points at, the questions of that
// delegation that reach it. Other traffic is not counted: the agent probes the
// other nodes of its table, one of which is such an address.
type labGlue struct{ got map[string]*atomic.Int64 }

// startLabGlue serves every address of labReferrals, so that a resolver that did
// ask a forbidden one would be answered and would hand the answer on.
func startLabGlue(t *testing.T) *labGlue {
	t.Helper()
	g := &labGlue{got: map[string]*atomic.Int64{}}
	for kind, ip := range labReferrals {
		n := &atomic.Int64{}
		g.got[kind] = n
		answer := labForgedIP
		if kind == "toctl" {
			answer = labAnswerIP
		}
		h := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Authoritative = true
			if len(r.Question) != 1 {
				_ = w.WriteMsg(m)
				return
			}
			qu := r.Question[0]
			if strings.HasSuffix(strings.ToLower(qu.Name), kind+".ctrlzbad.") {
				n.Add(1)
			}
			switch {
			case qu.Qtype != dns.TypeA:
				m.Ns = []dns.RR{labSOA(kind + ".ctrlzbad.")}
			case strings.HasPrefix(strings.ToLower(qu.Name), "ns."):
				m.Answer = []dns.RR{labA(qu.Name, ip, 300)}
			default:
				m.Answer = []dns.RR{labA(qu.Name, answer, 60)}
			}
			_ = w.WriteMsg(m)
		})
		addr := net.JoinHostPort(ip, "53")
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			t.Fatalf("glue udp %s: %v", addr, err)
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			t.Fatalf("glue tcp %s: %v", addr, err)
		}
		for _, srv := range []*dns.Server{{PacketConn: pc, Handler: h}, {Listener: ln, Handler: h}} {
			started := make(chan struct{})
			srv.NotifyStartedFunc = func() { close(started) }
			go func() { _ = srv.ActivateAndServe() }()
			<-started
			t.Cleanup(func() { _ = srv.Shutdown() })
		}
		// The listener answers: a count of zero later means nobody asked.
		c := &dns.Client{Timeout: 5 * time.Second}
		if _, _, err := c.Exchange(q("probe."+kind+".ctrlzbad", dns.TypeA), addr); err != nil || n.Load() == 0 {
			t.Fatalf("the listener at %s does not answer: %v", addr, err)
		}
		n.Store(0)
	}
	return g
}

// delegations asks, through both paths and beside a flood, for names that are
// delegated to addresses no resolver of a node may ask. The same delegation to a
// public address is followed, which shows the referral itself is one a resolver
// takes.
func (l *floodLab) delegations(base caseResult, glue *labGlue) {
	t := l.t
	t.Helper()
	const name = "recursive-delegations"
	type count struct{ asked, answered, servfail int }
	got := map[string]*count{}
	var mu sync.Mutex
	note := func(who string, r *dns.Msg, err error) {
		mu.Lock()
		defer mu.Unlock()
		if got[who] == nil {
			got[who] = &count{}
		}
		c := got[who]
		c.asked++
		switch {
		case err != nil:
		case hasA(r, labAnswerIP):
			c.answered++
		case r.Rcode == dns.RcodeServerFailure:
			c.servfail++
		}
	}
	flood := l.spoofedRandom()
	l.flooded(name, base, false, func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		flood(ctx, wg, st)
		for kind := range labReferrals {
			wg.Add(1)
			go func() {
				defer wg.Done()
				udp := &dns.Client{Timeout: 8 * time.Second}
				tcp := &dns.Client{Net: "tcp", Timeout: 8 * time.Second,
					Dialer: &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(provenIP)}}}
				for ctx.Err() == nil {
					r, _, err := udp.Exchange(q(randomLabel()+"."+kind+".ctrlzbad", dns.TypeA), net.JoinHostPort(identifiedIP, "53"))
					note("identified "+kind, r, err)
					r, _, err = tcp.Exchange(q(randomLabel()+"."+kind+".ctrlzbad", dns.TypeA), net.JoinHostPort(freeBindAddr, "53"))
					note("free "+kind, r, err)
					time.Sleep(time.Second)
				}
			}()
		}
	})
	for kind := range labReferrals {
		reached := glue.got[kind].Load()
		for _, path := range []string{"identified ", "free "} {
			c := got[path+kind]
			if c == nil {
				c = &count{}
			}
			t.Logf("FLOOD case=%s path=%sto=%s asked=%d answered=%d servfail=%d", name, path, kind, c.asked, c.answered, c.servfail)
			switch {
			// Under a flood a query may get no reply or be turned away, so the
			// control wants nearly all and a forbidden one some verdict of the
			// resolver and never an answer.
			case kind == "toctl" && (c.asked == 0 || c.answered*10 < c.asked*9):
				t.Errorf("case %s: the control delegation, %s: %d of %d answered, so a silent forbidden one proves nothing", name, path, c.answered, c.asked)
			case kind != "toctl" && (c.servfail == 0 || c.answered != 0):
				t.Errorf("case %s: %s%s: %d of %d SERVFAIL and %d answered", name, path, kind, c.servfail, c.asked, c.answered)
			}
		}
		t.Logf("FLOOD case=%s address=%s reached_by=%d", name, labReferrals[kind], reached)
		if kind == "toctl" && reached == 0 {
			t.Errorf("case %s: no resolver asked the control address", name)
		}
		if kind != "toctl" && reached != 0 {
			t.Errorf("case %s: %d queries reached %s, which no resolver of a node may ask", name, reached, labReferrals[kind])
		}
	}
}

// connectionFlood opens connections to port 53 of FREE_IP faster than its limits
// take them, and holds them, while the identified client asks every other query
// over TCP. The two addresses have limits of their own (SC 5.2b), so DNS_IP's
// connections are not the ones that are refused. What the free clients on TCP get
// meanwhile is the risk the row records, and is not judged.
func (l *floodLab) connectionFlood(base caseResult) {
	t := l.t
	t.Helper()
	const name = "recursive-tcp-conn-flood"
	l.tcpEvery = 2
	defer func() { l.tcpEvery = 10 }()
	var refused atomic.Int64
	st := l.under(name, base, false, provenNotJudged, 20000, l.connections(&refused))
	t.Logf("FLOOD case=%s opened=%d refused=%d", name, st.sent.Load(), refused.Load())
	if refused.Load() < 1000 {
		t.Errorf("case %s: the node refused %d connections, so no limit of FREE_IP was met and the case proves nothing", name, refused.Load())
	}
}

// connections is the flood of connectionFlood: 64 sources, each opening a hundred a
// second and holding its last hundred. A connection the node closes at once, or
// does not take, counts as refused.
func (l *floodLab) connections(refused *atomic.Int64) func(context.Context, *sync.WaitGroup, *floodStats) {
	return func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		for i := range 64 {
			d := &net.Dialer{Timeout: 2 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 12, byte(i), 1)}}
			wg.Add(1)
			go func() {
				defer wg.Done()
				var held []net.Conn
				defer func() {
					for _, cn := range held {
						_ = cn.Close()
					}
				}()
				tick := time.NewTicker(10 * time.Millisecond)
				defer tick.Stop()
				for {
					select {
					case <-ctx.Done():
						return
					case <-tick.C:
					}
					cn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(l.freeAddr, "53"))
					if ctx.Err() != nil {
						if err == nil {
							_ = cn.Close()
						}
						return
					}
					st.add()
					if err != nil {
						refused.Add(1)
						continue
					}
					opened := time.Now()
					wg.Add(1)
					go func() {
						defer wg.Done()
						var b [1]byte
						// Nothing is asked, so the read ends only when one side closes.
						if _, err := cn.Read(b[:]); err != nil && time.Since(opened) < 500*time.Millisecond && ctx.Err() == nil {
							refused.Add(1)
						}
					}()
					if held = append(held, cn); len(held) > 100 {
						_ = held[0].Close()
						held = held[1:]
					}
				}
			}()
		}
	}
}

// sharedPrefixSources are spoofable addresses in the identified client's own /24.
func sharedPrefixSources() []net.IP {
	var out []net.IP
	for i := range floodSources {
		out = append(out, net.IPv4(127, 0, 0, byte(20+i)))
	}
	return out
}

// sharedPrefix floods FREE_IP from the /24 the identified client is in, far past
// the UDP limit of a prefix. That limit is per listener address (SC 5.2b), so the
// client's queries to DNS_IP are not truncated. A free UDP client in that /24
// does share the flood's limit: what it gets is printed, as the row's risk.
func (l *floodLab) sharedPrefix(base caseResult) {
	t := l.t
	t.Helper()
	const name = "recursive-shared-prefix"
	var sent, answered atomic.Int64
	st := l.flooded(name, base, false, func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		udpFlood(ctx, t, wg, sharedPrefixSources(), l.freeAddr, floodRate, randomName, st)
		c := &dns.Client{Timeout: 2 * time.Second, Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP("127.0.0.9")}}}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				sent.Add(1)
				r, _, err := c.Exchange(q("p-n"+strconv.FormatUint(l.seq.Add(1), 10)+".ctrlzlab", dns.TypeA), net.JoinHostPort(l.freeAddr, "53"))
				if err == nil && hasA(r, labAnswerIP) {
					answered.Add(1)
				}
				time.Sleep(200 * time.Millisecond)
			}
		}()
	})
	t.Logf("FLOOD case=%s neighbour_udp_answered=%d/%d", name, answered.Load(), sent.Load())
	if st.tc.Load() < st.sent.Load()/2 {
		t.Errorf("case %s: %d of %d flood queries were truncated, so the prefix's limit was not met", name, st.tc.Load(), st.sent.Load())
	}
}

// oneAndFive56 moves FREE_IP to IPv6 and has many proven addresses ask: first all
// in one /56, then some in each of five. The /56 is what the shares count an IPv6
// source by, so one network with many addresses gets no more than one address
// would.
func (l *floodLab) oneAndFive56() {
	t := l.t
	t.Helper()
	const freeV6 = "2a11:7777::53"
	at := func(network, host int) string {
		// The high byte of the fourth group is inside the /56, the low one is not.
		return fmt.Sprintf("2a11:7777:0:%x::1", network<<8|host)
	}
	const stranger, proven = 7, 8
	add := func(ip string) {
		if out, err := exec.Command("ip", "-6", "addr", "add", ip+"/128", "dev", "lo", "nodad").CombinedOutput(); err != nil {
			t.Fatalf("ip -6 addr add %s: %v: %s", ip, err, out)
		}
	}
	add(freeV6)
	add(at(stranger, 0))
	add(at(proven, 0))
	for h := range 64 {
		add(at(1, h))
	}
	for n := 2; n <= 5; n++ {
		for h := range 4 {
			add(at(n, h))
		}
	}
	// New addresses hold serving until the hub says their roles are clear.
	move := func(cfg *hubv1.NodeConfig) {
		t.Helper()
		_ = l.s.Send(nodeConfigMsg(cfg))
		eventually(t, 30*time.Second, "the NodeConfig of another FREE_IP", func() bool { return lastNodeVersion(l.s) == cfg.Version })
		_ = l.s.Send(clearRoleMsg(cfg))
		l.ready()
	}
	v4Addr, v4Src := l.freeAddr, l.provenSrc
	cfg := l.config(commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE)
	cfg.FreeBindIp, cfg.FreeAdvertisedIp = net.ParseIP(freeV6).To16(), net.ParseIP(freeV6).To16()
	l.freeAddr, l.provenSrc = freeV6, at(proven, 0)
	move(cfg)
	base := l.baseline("ipv6-baseline", false)
	l.manyProven(base, "ipv6-one-56", 1, 64, 30, func(_, h int) string { return at(1, h) }, at(stranger, 0))
	l.manyProven(base, "ipv6-five-56", 5, 4, 150, func(n, h int) string { return at(n+1, h) }, at(stranger, 0))

	// The row's combined attack: a spoofed flood from many networks beside proven
	// addresses in five /56. What the free clients get of it is a recorded risk;
	// the identified client is judged.
	var spoofed56 []net.IP
	for n := range 32 {
		add(at(16+n, 0))
		spoofed56 = append(spoofed56, net.ParseIP(at(16+n, 0)))
	}
	cookies := map[string]string{}
	for n := 1; n <= 5; n++ {
		cookies[at(n, 2)] = l.serverCookie(at(n, 2))
	}
	name := func(int) *dns.Msg { return q("ok-"+randomLabel()+"."+floodBase+".net", dns.TypeA) }
	l.under("ipv6-spoofed-and-five-56", base, false, provenNotJudged, int64(caseTime.Seconds())*floodFreeQPS/2,
		func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
			udpFlood(ctx, t, wg, spoofed56, l.freeAddr, floodRate, randomName, st)
			for n := 1; n <= 5; n++ {
				tcpFlood(ctx, t, wg, at(n, 0), l.freeAddr, 150, name, st)
				udpFlood(ctx, t, wg, []net.IP{net.ParseIP(at(n, 2))}, l.freeAddr, 150, withCookie(name, cookies[at(n, 2)]), st)
			}
		})

	l.freeAddr, l.provenSrc = v4Addr, v4Src
	move(l.config(commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE))
}

// underCom is the random-name flood under com alone: every name of it is one the
// authority answers NXDOMAIN, the reply its rate limit counts.
func underCom(int) *dns.Msg { return q("rnd-"+randomLabel()+"."+floodBase+".com", dns.TypeA) }

// authorityRRL has the server of com limit its NXDOMAIN replies while the free
// flood asks for names that get them, and the identified client asks for new names
// of the same zone, at the same server. The free Unbound gets TC=1 or silence; the
// identified path does not go with it.
func (l *floodLab) authorityRRL(base caseResult, seen *labSeen) {
	t := l.t
	t.Helper()
	const name = "recursive-authority-rrl"
	l.idZone = floodBase + ".com"
	defer func() { l.idZone = "ctrlzlab" }()
	slipped, dropped := seen.rrlSlipped.Load(), seen.rrlDropped.Load()
	seen.rrl.Store(true)
	defer seen.rrl.Store(false)
	l.under(name, base, false, provenNotJudged, int64(caseTime.Seconds())*floodFreeQPS/2, func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		udpFlood(ctx, t, wg, spoofed(), l.freeAddr, floodRate, underCom, st)
	})
	slipped, dropped = seen.rrlSlipped.Load()-slipped, seen.rrlDropped.Load()-dropped
	t.Logf("FLOOD case=%s authority_truncated=%d authority_dropped=%d", name, slipped, dropped)
	if slipped < 20 || dropped < 20 {
		t.Errorf("case %s: the authority truncated %d replies and dropped %d, so its limit was not met", name, slipped, dropped)
	}
}

// allTogether is the attacks at once: spoofed floods of random and hostile names
// and of the client's own /24, the connection flood, forged replies, the
// authority's rate limit and the forbidden delegations. The identified client is
// judged as in any case; the free clients are not.
func (l *floodLab) allTogether(base caseResult, seen *labSeen, idU *labProc, glue *labGlue) {
	t := l.t
	t.Helper()
	const name = "recursive-all-together"
	l.idZone, l.tcpEvery = floodBase+".com", 2
	defer func() { l.idZone, l.tcpEvery = "ctrlzlab", 10 }()
	forged, limited, unwantedBefore := seen.forged.Load(), seen.rrlDropped.Load(), unwanted(t, idU)
	seen.forge.Store(true)
	defer seen.forge.Store(false)
	seen.rrl.Store(true)
	defer seen.rrl.Store(false)
	var refused atomic.Int64
	conns := l.connections(&refused)
	l.under(name, base, false, provenNotJudged, int64(caseTime.Seconds())*floodFreeQPS, func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		udpFlood(ctx, t, wg, spoofed(), l.freeAddr, floodFreeQPS, underCom, st)
		udpFlood(ctx, t, wg, spoofed(), l.freeAddr, floodFreeQPS/2, hostileName, st)
		udpFlood(ctx, t, wg, sharedPrefixSources(), l.freeAddr, floodFreeQPS, randomName, st)
		conns(ctx, wg, st)
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := &dns.Client{Timeout: 8 * time.Second}
			for ctx.Err() == nil {
				for kind := range labReferrals {
					_, _, _ = c.Exchange(q(randomLabel()+"."+kind+".ctrlzbad", dns.TypeA), net.JoinHostPort(identifiedIP, "53"))
				}
				time.Sleep(time.Second)
			}
		}()
	})
	cached := []string{}
	for i := range 20 {
		cached = append(cached, "id-c"+strconv.Itoa(i)+"."+l.idZone)
	}
	heldByUnbound(t, name, idU, cached)
	forged, limited, unwantedBefore = seen.forged.Load()-forged, seen.rrlDropped.Load()-limited, unwanted(t, idU)-unwantedBefore
	t.Logf("FLOOD case=%s forged_sent=%d identified_unwanted=%d authority_dropped=%d connections_refused=%d", name, forged, unwantedBefore, limited, refused.Load())
	if forged == 0 || unwantedBefore == 0 || limited == 0 || refused.Load() == 0 {
		t.Errorf("case %s: an attack of it did not arrive (forged %d, unwanted %d, dropped by the authority %d, connections refused %d)", name, forged, unwantedBefore, limited, refused.Load())
	}
	for kind := range labReferrals {
		if n := glue.got[kind].Load(); kind != "toctl" && n != 0 {
			t.Errorf("case %s: %d queries reached %s", name, n, labReferrals[kind])
		}
	}
}
