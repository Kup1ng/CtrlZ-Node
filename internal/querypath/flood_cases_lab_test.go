//go:build unboundlab && linux

package querypath_test

// The cases of the flood lab whose flood is not the spoofed one of flood_lab_test.go:
// a second tenant, proven sources, the system names, DoT with the apex name, a cut
// link, and the count of the node's connections after a flood.

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

const (
	// The system names of the sweep, which have no wildcard, and the zone of the
	// wildcard row (SC 8).
	labCheckName  = "connectivitycheck.gstatic.com"
	labPanelName  = "panel.example.net"
	labMetricZone = "metric.gstatic.com"
)

// withCookie is next with a server cookie on each query, which proves its source.
func withCookie(next func(int) *dns.Msg, cookie string) func(int) *dns.Msg {
	return func(i int) *dns.Msg {
		m := next(i)
		m.SetEdns0(1232, false)
		m.IsEdns0().Option = append(m.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: cookie})
		return m
	}
}

// otherTenantSlow is a second account's Endpoint asking slow names 1600 a second,
// which would hold every stream of the upstream within a second. The first
// Endpoint's names are all answered all the same, because one account holds at most
// half of the streams and its share (p4-nodes 7.7), and the upstream stays healthy.
func (l *floodLab) otherTenantSlow(name string, base caseResult) {
	t := l.t
	t.Helper()
	const conns, each = 4, 400
	st := l.under(name, base, false, provenAnswered, int64(caseTime.Seconds())*conns*each/2, func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		for range conns {
			tcpFlood(ctx, t, wg, otherTenantIP, identifiedIP, each, slowName, st)
		}
	})
	if got := st.rcodes[dns.RcodeServerFailure].Load(); got < 1000 {
		t.Errorf("case %s: the other Endpoint got %d SERVFAIL, so it never reached its share: %s", name, got, st.codes())
	}
}

// manyProven is many proven sources at once: hosts addresses in each of nets
// prefixes (a /24, or a /56), half over TCP and half over UDP with a server
// cookie, each asking each a second. Every prefix may have a tenth of free_qps and
// all of them together half, and a stranger on UDP with no cookie, whose half is
// another, is answered.
func (l *floodLab) manyProven(base caseResult, caseName string, nets, hosts, each int, src func(n, h int) string, stranger string) {
	t := l.t
	t.Helper()
	name := func(i int) *dns.Msg { return q(fmt.Sprintf("ok-%d-%s.%s.net", i, randomLabel(), floodBase), dns.TypeA) }
	cookies := map[string]string{}
	for i := range nets {
		for h := hosts / 2; h < hosts; h++ {
			cookies[src(i, h)] = l.serverCookie(src(i, h))
		}
	}
	perNet := make([]floodStats, nets)
	var sent, answered atomic.Int64
	start := time.Now()
	st := l.under(caseName, base, false, provenNotJudged, int64(caseTime.Seconds())*floodFreeQPS/2, func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		for i := range nets {
			perNet[i].total = st
			for h := range hosts {
				from := src(i, h)
				if h < hosts/2 {
					tcpFlood(ctx, t, wg, from, l.freeAddr, each, name, &perNet[i])
				} else {
					udpFlood(ctx, t, wg, []net.IP{net.ParseIP(from)}, l.freeAddr, each, withCookie(name, cookies[from]), &perNet[i])
				}
			}
		}
		// The stranger with no cookie.
		c := &dns.Client{Timeout: 2 * time.Second, Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(stranger)}}}
		wg.Add(1)
		go func() {
			defer wg.Done()
			tick := time.NewTicker(50 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-tick.C:
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					sent.Add(1)
					r, _, err := c.Exchange(q(fmt.Sprintf("p-u%d.ctrlzlab", l.seq.Add(1)), dns.TypeA), net.JoinHostPort(l.freeAddr, "53"))
					if err == nil && hasA(r, labAnswerIP) {
						answered.Add(1)
					}
				}()
			}
		}()
	})
	// The shares count by wall-clock second, and this time is longer than the flood.
	secs := int64(time.Since(start).Seconds()) + 2
	all, half, tenth := st.passed(), int64(floodFreeQPS/2)*secs, int64(floodFreeQPS/10)*secs
	t.Logf("FLOOD case=%s passed_the_shares=%d limit=%d prefix_limit=%d cookieless_udp=%d/%d", caseName, all, half, tenth, answered.Load(), sent.Load())
	if all == 0 || all > half {
		t.Errorf("proven sources got %d answers past the shares, want some and at most %d", all, half)
	}
	for i := range perNet {
		if got := perNet[i].passed(); got == 0 || got > tenth {
			t.Errorf("case "+caseName+": the prefix number %d got %d answers past the shares, want some and at most %d: %s", i, got, tenth, perNet[i].codes())
		}
	}
	if sent.Load() == 0 || answered.Load()*100 < sent.Load()*98 {
		t.Errorf("the stranger with no cookie: %d of %d answered", answered.Load(), sent.Load())
	}
}

// floodStart starts the floods of one case.
type floodStart = func(context.Context, *sync.WaitGroup, *floodStats)

// provenMix is the random flood of a proven source: new names under com, net, org and
// metric.gstatic.com (randomName), hostile ones (hostileName), ones of a zone that
// answers slowly, and ones under com that a group's or every upstream answers slowly
// (in recursive mode the last are only more names under com).
func provenMix(i int) *dns.Msg {
	switch i % 4 {
	case 0:
		return randomName(i / 4)
	case 1:
		return hostileName(i / 4)
	case 2:
		return q("slow-f-"+randomLabel()+"."+labSlowZone, dns.TypeA)
	}
	return q("slow-f-"+randomLabel()+"."+floodBase+".com", dns.TypeA)
}

// provenRandom floods provenMix from proven sources, sixteen addresses each in a /24
// of its own, half over TCP and half over UDP with a server cookie (SC 5.2a, T-559).
// The identified client keeps all its answers and its p99 within the bound of judge.
// The flood is held to the proven sources' half of free_qps and of free_inflight.
//
// families are the ones the free Unbound must have asked the authorities for, and
// leastHeld is how many free misses the flood must have held at once: without both,
// a free path that refused everything would pass the case.
//
// Mutations it catches: a free miss that waits for or shares the identified client's
// resolver or streams (identified answers are lost or late); shares or a miss cap that
// do not bound proven sources (more than half of either).
func (l *floodLab) provenRandom(name string, base caseResult, comToo bool, seen *labSeen, families []int, leastHeld int, wrap func(floodStart) floodStart) {
	t := l.t
	t.Helper()
	const sources, each = 16, floodRate / 16
	src := func(i int) string { return fmt.Sprintf("127.70.%d.1", i) }
	cookies := map[int]string{}
	for i := sources / 2; i < sources; i++ {
		cookies[i] = l.serverCookie(src(i))
	}
	var before [famCount]int64
	for f := range before {
		before[f] = seen.family[f].Load()
	}
	// The UDP sources are also counted apart: their TC=1 says whether the cookie
	// proved them.
	var udp floodStats
	start := time.Now()
	st := l.under(name, base, comToo, provenNotJudged, int64(caseTime.Seconds())*floodRate/4, wrap(func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		udp.total = st
		for i := range sources {
			if i < sources/2 {
				tcpFlood(ctx, t, wg, src(i), l.freeAddr, each, provenMix, st)
			} else {
				udpFlood(ctx, t, wg, []net.IP{net.ParseIP(src(i))}, l.freeAddr, each, withCookie(provenMix, cookies[i]), &udp)
			}
		}
	}))
	// The shares count by wall-clock second, and this time is longer than the flood.
	secs := int64(time.Since(start).Seconds()) + 2
	passed, half := st.passed(), int64(floodFreeQPS/2)*secs
	var asked strings.Builder
	for f := range famCount {
		fmt.Fprintf(&asked, " %s=%d", famNames[f], seen.family[f].Load()-before[f])
	}
	t.Logf("FLOOD case=%s passed_the_shares=%d limit=%d authority_asked%s", name, passed, half, asked.String())
	if passed == 0 || passed > half {
		t.Errorf("case %s: proven sources got %d answers past the shares, want some and at most %d", name, passed, half)
	}
	// A spoofable source over its share is answered TC=1, half of what these send
	// if the node did not take the cookie. An answer too large for UDP is TC=1 too.
	if tc, sent := udp.tc.Load(), udp.sent.Load(); tc > sent/10 {
		t.Errorf("case %s: %d TC=1 for %d queries with a server cookie, so the node took them for spoofable ones", name, tc, sent)
	}
	if held := l.last.missesMax; held > 128 || held < leastHeld {
		t.Errorf("case %s: %d free misses held at once, want at least %d and at most half of free_inflight (128)", name, held, leastHeld)
	}
	for _, f := range families {
		if seen.family[f].Load() == before[f] {
			t.Errorf("case %s: the free Unbound asked no name of the family %s, so the flood did not reach it", name, famNames[f])
		}
	}
}

// sweep is strangers walking through every qtype, with and without CD, on the system
// names that have no wildcard, on DNS_IP. Only A, AAAA and HTTPS may reach the
// identified resolver (SC 8, p4n-W7-r3-4): anything else would be a lookup there that
// anyone can have at no cost. No heartbeat may report a path unhealthy.
func (l *floodLab) sweep(base caseResult, seen *labSeen) {
	t := l.t
	t.Helper()
	names := []string{labCheckName, labPanelName}
	var srcs []net.IP
	for i := range 256 {
		srcs = append(srcs, net.IPv4(127, 70, byte(i), 1))
	}
	// Each name with CD clear and set, each pass over the 65535 qtypes.
	const total, qps = 4 * 65535, 14000
	next := func(i int) *dns.Msg {
		k := i % total
		pass := k / 65535
		m := q(names[pass%2], uint16(k%65535+1))
		m.CheckingDisabled = pass >= 2
		return m
	}
	l.under("recursive-sweep", base, false, provenAnswered, total, func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		udpFlood(ctx, t, wg, srcs, identifiedIP, qps, next, st)
	})

	// The control: a stranger's A query is answered, so the sweep was of a live path.
	c := &dns.Client{Timeout: 3 * time.Second, Dialer: &net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP("127.90.0.1")}}}
	if r, _, err := c.Exchange(q(labCheckName, dns.TypeA), net.JoinHostPort(identifiedIP, "53")); err != nil || r.Rcode != dns.RcodeSuccess {
		t.Errorf("a stranger's A query for %s: %v %v", labCheckName, r, err)
	}
	asked, other := 0, 0
	for k, n := range seen.questions() {
		if k.name != labCheckName+"." && k.name != labPanelName+"." {
			continue
		}
		asked += n
		switch {
		case k.free:
			other++
		case k.qtype != dns.TypeA && k.qtype != dns.TypeAAAA && k.qtype != dns.TypeHTTPS && k.qtype != dns.TypeNS:
			other++
		default:
			continue
		}
		if other <= 5 {
			t.Errorf("an authority was asked %s type %d (by the free Unbound: %v)", k.name, k.qtype, k.free)
		}
	}
	t.Logf("FLOOD case=recursive-sweep authority_queries=%d unwanted_kinds=%d", asked, other)
	if other > 0 {
		t.Errorf("%d kinds of question reached the authorities for the sweep", other)
	}
	if asked == 0 {
		t.Error("no authority was asked for a system name: the check of the sweep proves nothing")
	}
}

// apexDoT is a flood of random names under metric.gstatic.com over DoT with the apex
// name, which names no Endpoint: every one is REFUSED, nothing is looked up, and no
// heartbeat reports a path unhealthy.
func (l *floodLab) apexDoT(base caseResult, seen *labSeen) {
	t := l.t
	t.Helper()
	conf := (&clients{n: l.n}).tlsConf(zoneName, "dot")
	const conns, each = 40, 90
	// A prefix of its own: the free floods ask for names of this zone too, and are
	// answered.
	next := func(int) *dns.Msg { return q("apex-"+randomLabel()+"."+labMetricZone, dns.TypeA) }
	st := l.under("recursive-apex-dot", base, false, provenAnswered, int64(caseTime.Seconds())*conns*each/2, func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		for i := range conns {
			d := &net.Dialer{Timeout: 5 * time.Second, LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 80, byte(i), 1)}}
			cn, err := tls.DialWithDialer(d, "tcp", net.JoinHostPort(identifiedIP, strconv.Itoa(int(l.n.ports.TLS))), conf)
			if err != nil {
				t.Fatal(err)
			}
			streamFlood(ctx, wg, cn, each, next, st)
		}
	})
	if refused := st.rcodes[dns.RcodeRefused].Load(); refused < 1000 || st.passed() != 0 {
		t.Errorf("the apex DoT flood: %d REFUSED, %d other answers (%s), want REFUSED alone", refused, st.passed(), st.codes())
	}
	for k, n := range seen.questions() {
		if strings.HasPrefix(k.name, "apex-") && strings.HasSuffix(k.name, "."+labMetricZone+".") {
			t.Errorf("%d questions for %s reached an authority", n, k.name)
			break
		}
	}
}

// cutOff fills the free Unbound and the free cache with names of their own, then
// takes every authority away. The identified Unbound still answers what it held,
// expired: what the free path stored took nothing of it (serve-expired, SC 5.2a).
func (l *floodLab) cutOff(seen *labSeen, idU *labProc) {
	t := l.t
	t.Helper()
	var names []string
	for i := range 20 {
		names = append(names, fmt.Sprintf("id-exp-%d.ctrlzlab", i))
	}
	for _, n := range names {
		if !l.askIdentified(n, false) {
			t.Fatalf("%s before the cut", n)
		}
	}

	st := &floodStats{}
	ctx, cancel := context.WithCancel(context.Background())
	var wg sync.WaitGroup
	udpFlood(ctx, t, &wg, spoofed(), freeBindAddr, floodRate, func(i int) *dns.Msg {
		if i%2 == 0 {
			return randomName(i / 2)
		}
		return q("ok-"+randomLabel()+".ctrlzlab", dns.TypeA)
	}, st)
	time.Sleep(10 * time.Second)
	cancel()
	wg.Wait()
	if st.rcodes[dns.RcodeSuccess].Load() == 0 {
		t.Errorf("the free flood got no positive answer, so it filled no cache: %s", st.codes())
	}
	eventually(t, 30*time.Second, "the flood's misses to end", func() bool { return l.n.join.LabFreeMisses() == 0 })

	held := l.holdFree()
	seen.cut.Store(true)
	defer seen.cut.Store(false)
	// Forged replies over both port ranges for as long as the held names are asked
	// about, with free misses waiting for them to hit.
	sprayed := l.spray(seen, idU, held)
	// Past the names' TTL.
	time.Sleep((labShortTTL + 2) * time.Second)
	if l.askIdentified(fmt.Sprintf("id-cut%d.ctrlzlab", l.seq.Add(1)), false) {
		t.Error("a new name was answered with every authority away: the cut is not in force")
	}
	viaNode, inUnbound := 0, 0
	c := &dns.Client{Timeout: 5 * time.Second}
	for _, n := range names {
		if l.askIdentified(n, false) {
			viaNode++
		}
		if r, _, err := c.Exchange(q(n, dns.TypeA), idU.p.Listen.String()); err == nil && hasA(r, labAnswerIP) {
			inUnbound++
		}
	}
	sprayed()
	// Once more: what the spray left behind, after it has ended.
	for _, n := range names {
		if r, _, err := c.Exchange(q(n, dns.TypeA), idU.p.Listen.String()); err != nil || !hasA(r, labAnswerIP) {
			t.Errorf("after the spray the identified Unbound no longer holds %s: %v %v", n, err, r)
			break
		}
	}
	t.Logf("FLOOD case=recursive-cut-off node=%d/%d identified_unbound=%d/%d", viaNode, len(names), inUnbound, len(names))
	if viaNode != len(names) || inUnbound != len(names) {
		t.Errorf("with the authorities away: the node answered %d and the identified Unbound %d of %d names it held", viaNode, inUnbound, len(names))
	}
}

// checkSockets counts the TCP connections to the lab's encrypted upstreams right
// after a flood. A client that dialled for each query it could not place would leave
// them by the thousand.
func checkSockets(t *testing.T, name string) {
	t.Helper()
	b, err := os.ReadFile("/proc/net/tcp")
	if err != nil {
		t.Fatal(err)
	}
	port := func(addr string) int {
		_, p, _ := strings.Cut(addr, ":")
		n, _ := strconv.ParseInt(p, 16, 32)
		return int(n)
	}
	open, waiting := map[int]int{}, map[int]int{}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		f := strings.Fields(line)
		if len(f) < 4 {
			continue
		}
		local, remote := port(f[1]), port(f[2])
		for _, p := range []int{labDoHPort, labDoTPort} {
			switch {
			case f[3] == "01" && remote == p: // established, the client's end
				open[p]++
			case f[3] == "06" && (local == p || remote == p): // TIME_WAIT, either end
				waiting[p]++
			}
		}
	}
	t.Logf("FLOOD case=%s-sockets doh_open=%d doh_time_wait=%d dot_open=%d dot_time_wait=%d",
		name, open[labDoHPort], waiting[labDoHPort], open[labDoTPort], waiting[labDoTPort])
	for _, p := range []int{labDoHPort, labDoTPort} {
		// Eight connections of the identified client, one for its check, two of the
		// free pool, and room for those of a router just replaced.
		if open[p] > 16 || waiting[p] > 200 {
			t.Errorf("port %d: %d connections open and %d in TIME_WAIT", p, open[p], waiting[p])
		}
	}
	if open[labDoHPort]+open[labDoTPort] == 0 {
		t.Error("no connection to an encrypted upstream is seen: the count proves nothing")
	}
}
