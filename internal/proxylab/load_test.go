//go:build linux && ctrlz_xraylab

package proxylab

import (
	"fmt"
	"net"
	"os"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// The load of p4b-proxy 15.7, at the figures a runner carries truthfully. Every case runs beside
// the normal tenant, whose DNS and connections are judged, and holds every unit to its MemoryMax.

// loadFinish ends a case of load. The two figures that need hardware of the target size are judged
// only when the run says it is on such hardware.
func (k *kase) loadFinish() {
	k.t.Helper()
	p := k.tn.report(k.t)
	p.judge(k.r, k.lab.baseline)
	if os.Getenv(EnvTarget) == "1" {
		p99 := time.Duration(p.DNSP99us) * time.Microsecond
		k.r.check(p99 <= k.lab.baseline+k.lab.baseline/10, "DNS p99 %v is over 110%% of the baseline %v", p99, k.lab.baseline)
	}
	k.mem.judge(k.r)
	k.r.done()
}

func targetRun(t *testing.T) bool {
	if os.Getenv(EnvTarget) != "1" {
		return false
	}
	if runtime.NumCPU() < 8 {
		t.Fatalf("%s needs at least 8 processors, this host has %d", EnvTarget, runtime.NumCPU())
	}
	// The load gets half, the node the rest.
	runtime.GOMAXPROCS(runtime.NumCPU() / 2)
	return true
}

// freedAfterClientClose opens n connections of account 0 to name, closes them from the client's
// side and says how long open_proxy takes to come down to what it was before them, up to 60 s. The
// normal tenant opens and closes one a second beside it, and whatever its closed ones still hold is
// in that base: a bound of a fixed few could never be met while each keeps its place for seconds,
// and run 2 reported the lab's own cap of 30 s as the figure. When the cap is reached the places
// still counted are reported, so that it cannot read as a measurement.
func (k *kase) freedAfterClientClose(n int, name string) time.Duration {
	k.t.Helper()
	open := func(st map[string]uint64) int { return others(st["open_proxy"], tenantOpen) }
	base := open(settledStats(k.t))
	conns, failed, first := k.openMany(n, n, func(int) (string, string, byte) { return accountSrc(0), name, cmdIdle })
	if failed != 0 {
		closeAll(conns)
		k.t.Fatalf("%d of %d connections did not open: %v", failed, n, first)
	}
	if got := open(settledStats(k.t)) - base; got < n-5 {
		closeAll(conns)
		k.t.Fatalf("%d connections are counted of %d opened", got, n)
	}
	closeAll(conns)
	began := time.Now()
	if !eventually(60*time.Second, 250*time.Millisecond, func() bool { return open(grantsStats(k.t)) <= base+5 }) {
		k.r.add("still_open_after_close", open(grantsStats(k.t))-base)
	}
	return time.Since(began)
}

// 18,400 connections through one exit, then 1000 new a second for 120 s with a fifth of the
// clients closing first. The load is on location 2 and the normal tenant on location 1: a tenant
// with 200 connections holds more than any of these accounts, so on a nearly full pool 5.4 would
// rightly refuse its next one.
//
// 400 equal accounts may hold 19,607 of exit_open 20,000 (5.4). A client that closed first keeps
// its place for 2.5 to 2.75 s (5.5), so 200 such closes a second hold about 550 places beside the
// open ones: 46 an account leaves room for them and for the ones being opened, 48 did not.
//
// Mutations it catches: exit_open below 18,400 (refusals); a close that does not give its place
// back (the pool fills and the new ones are refused); accepting or dialling one connection after
// another (first bytes fall behind); a change that rebuilds the slot under load.
func TestLoadOne(t *testing.T) {
	targetRun(t)
	const accounts, per, names, rate, churn = 400, 46, 8, 1000, 120 * time.Second
	k := newCase(t, "load", "one", nodeConfig(configSet(nLocations)))
	k.ownFlood() // 18,400 connections opened as fast as they go
	k.grantAccounts(0, accounts, func(a int) []string { return namesAt("o", a, names, 2) })
	name := func(a, j int) string { return fmt.Sprintf("o%d-%d.l2.site.lab", a, j%names) }

	// How long a place stays counted after its client closed first. 5.5 frees it after 2.5 s of
	// silence on the leg; the 99% below stands on that, so the figure is in the line.
	freed := k.freedAfterClientClose(50, name(0, 0))
	k.r.add("freed_after_client_close", freed)
	k.r.check(freed <= 4*time.Second, "the places of clients that had gone were still counted after %v", freed)

	held := make([][]net.Conn, accounts)
	mu := make([]sync.Mutex, accounts)
	var failed atomic.Int64
	start := time.Now()
	parallel(accounts*per, 256, func(i int) {
		a := i % accounts
		c, _, err := openProxied(k.lab.dialer, accountSrc(a), name(a, i/accounts), cmdIdle, 10*time.Second)
		if err != nil {
			failed.Add(1)
			return
		}
		mu[a].Lock()
		held[a] = append(held[a], c)
		mu[a].Unlock()
	})
	k.r.add("fill", time.Since(start))
	t.Cleanup(func() {
		for _, h := range held {
			closeAll(h)
		}
	})
	st := settledStats(t)
	open := others(st["open_proxy"], tenantOpen)
	k.r.add("open", open)
	k.r.add("fill_failed", failed.Load())
	k.r.add("refusals", refusals(st))
	k.r.check(open >= 18_200, "%d connections are open through the exit, under 91%% of exit_open 20,000", open)
	k.r.check(refusals(st) == "none", "a refusal under the pool's share: %s", refusals(st))
	k.r.check(int(k.lab.far.byPort[1].Load()) >= 18_200, "the exit of location 2 holds %d connections: the load did not arrive", k.lab.far.byPort[1].Load())

	var offered, served atomic.Int64
	var first latencies
	var wg sync.WaitGroup
	pace := newPacer(rate)
	began := time.Now()
	for n := 0; time.Since(began) < churn; n++ {
		pace.wait()
		a := n % accounts
		wg.Add(1)
		go func() {
			defer wg.Done()
			mu[a].Lock()
			var old net.Conn
			if len(held[a]) > 0 {
				old, held[a] = held[a][0], held[a][1:]
			}
			mu[a].Unlock()
			if old != nil {
				if n%5 == 0 {
					_ = old.Close() // the client goes first
				} else {
					serverCloses(old)
				}
			}
			offered.Add(1)
			c, took, err := openProxied(k.lab.dialer, accountSrc(a), name(a, n/accounts), cmdIdle, 5*time.Second)
			if err != nil {
				return
			}
			served.Add(1)
			first.add(took)
			mu[a].Lock()
			held[a] = append(held[a], c)
			mu[a].Unlock()
		}()
	}
	elapsed := time.Since(began)
	wg.Wait()
	perSecond := float64(offered.Load()) / elapsed.Seconds()
	k.r.add("offered_per_s", perSecond)
	k.r.add("first_byte", fmt.Sprintf("%d/%d", served.Load(), offered.Load()))
	k.r.add("first_byte_p99", first.q(0.99))
	k.r.check(perSecond >= 950, "the generator offered only %.0f new connections a second: its own fault, nothing is proven about the node", perSecond)
	after := settledStats(t)
	// 5.5 frees the place of a client that closed first within seconds, and the 99% stands on that:
	// 200 such closes a second, each held for the 10 s of a FIN at Xray, fill what 400 accounts
	// may hold.
	k.r.check(served.Load()*100 >= offered.Load()*99, "%d of %d new connections got their first byte, under 99%% (refusals: %s): "+
		"exit_open here is a fault of the product, places of clients that had gone still counted (5.5, freed_after_client_close)",
		served.Load(), offered.Load(), refusals(after))
	st = after
	k.r.add("open_after", others(st["open_proxy"], tenantOpen))
	k.r.add("refusals_after", refusals(st))
	k.r.check(xrayPIDs() == k.pids, "a slot was rebuilt or restarted during the load (%s, was %s)", xrayPIDs(), k.pids)
	k.loadFinish()
}

// spread opens 28,000 connections over the four locations. With the normal tenant's 201 that is
// 94% of node_open, the most at which 5.4 still gives an account with 200 its next one.
func (k *kase) spread() {
	t := k.t
	t.Helper()
	const accounts, per, names = 400, 70, 8
	k.grantAccounts(0, accounts, func(a int) []string { return accountNames(a, names) })
	conns, failed, first := k.openMany(accounts*per, 256, func(i int) (string, string, byte) {
		a, j := i%accounts, (i/accounts)%names
		return accountSrc(a), fmt.Sprintf("h%d-%d.l%d.site.lab", a, j, 1+j%nLocations), cmdIdle
	})
	t.Cleanup(func() { closeAll(conns) })
	time.Sleep(30 * time.Second)
	st := settledStats(t)
	open := others(st["open_proxy"], tenantOpen)
	k.r.add("open", open)
	k.r.add("failed", failed)
	k.r.add("refusals", refusals(st))
	k.r.check(failed == 0 && open >= 27_700, "%d connections are open over four exits, %d did not open (first: %v); want 27,700 of 28,000", open, failed, first)
	k.r.check(refusals(st) == "none", "a refusal under the pools' shares: %s", refusals(st))
	for p := range nLocations {
		n := k.lab.far.byPort[p].Load()
		k.r.add(fmt.Sprintf("exit%d", p+1), n)
		k.r.check(n >= 6000, "exit %d holds %d connections: the load was not spread", p+1, n)
	}
}

// Mutations it catches: node_open or exit_open lowered; one exit taking every location's traffic;
// a holder or socket kept for longer than its connection (memory).
func TestLoadSpread(t *testing.T) {
	targetRun(t)
	k := newCase(t, "load", "spread", nodeConfig(configSet(nLocations)))
	k.ownFlood() // 28,000 connections opened as fast as they go
	k.spread()
	k.loadFinish()
}

// The spread again with all 64 configs a node may have, four of them carrying it.
//
// Mutations it catches: a cap under 64 configs; probes of 64 exits that starve the query path.
func TestLoadConfigs(t *testing.T) {
	targetRun(t)
	cfg := nodeConfig(configSet(exitPorts))
	k := newCase(t, "load", "configs", cfg)
	k.ownFlood() // the spread again
	// What a node with 64 new configs takes until all are healthy: 7.5 applies them one at a time.
	k.r.add("ready_after", k.lab.readyAfter)
	want := healthyWanted(cfg)
	k.spread()
	n := healthy(k.lab.hub.heartbeat(), want)
	k.r.add("healthy", n)
	k.r.check(n == exitPorts, "%d of %d configs are healthy under load", n, exitPorts)
	k.loadFinish()
}

// lookups times 10,000 lookups against the full table, twice. The first pass is where names whose A
// record was never cached, or was, meet the lab's resolver: a lookup then waits for the upstream,
// up to the 300 ms that 5.3 allows, which no bound on a lookup of 1 ms can hold. It leaves every A
// record it asked for in the cache, so the second pass is the one judged. The same names, at once
// again: what is left in its tail is the node's.
func (k *kase) lookups(accounts, per int) {
	t := k.t
	t.Helper()
	us := func(v int64) time.Duration { return time.Duration(v) * time.Microsecond }
	pass := func() (lookupReport, int64) {
		before := k.lab.far.resolver.stats(t).Lookups
		l := timeLookups(t, accounts, per, 1000, 10)
		k.r.check(l.Sent == 10_000 && l.Answered == l.Sent && l.Proxy*100 >= l.Sent*99,
			"of %d lookups %d were answered and %d found their Grant", l.Sent, l.Answered, l.Proxy)
		return l, k.lab.far.resolver.stats(t).Lookups - before
	}
	cold, coldAsked := pass()
	k.r.add("lookup_cold_p99", us(cold.P99us))
	k.r.add("lookup_cold_max", us(cold.MaxUs))
	k.r.add("lookup_cold_resolver_queries", coldAsked)
	since := time.Now()
	l, asked := pass()
	k.r.add("lookups", fmt.Sprintf("%d/%d", l.Proxy, l.Sent))
	k.r.add("lookup_p50", us(l.P50us))
	k.r.add("lookup_p90", us(l.P90us))
	k.r.add("lookup_p99", us(l.P99us))
	k.r.add("lookup_max", us(l.MaxUs))
	k.r.add("lookup_resolver_queries", asked)
	// Asks of `source` on the same link, between the lookups: dns answers them in the loop that
	// reads the link, with no table and no A record. A figure only.
	k.r.add("source_asks", fmt.Sprintf("%d/%d", l.SourceAnswered, l.SourceSent))
	k.r.add("source_p99", us(l.SourceP99us))
	k.r.add("source_max", us(l.SourceMaxUs))
	k.gcLines("gc_in_judged_lookups", since, time.Now())
	// One lookup in a hundred may have waited for the resolver before the p99 says anything of it.
	if asked*100 > int64(l.Sent) {
		k.r.check(false, "the lab's own fault, lookups are not judged: %d of the %d names of the judged pass were still "+
			"asked of the resolver", asked, l.Sent)
		return
	}
	bound := lookupBound(k.lab.baseline, os.Getenv(EnvTarget) == "1")
	k.r.add("lookup_bound", bound)
	k.r.check(us(l.P99us) < bound, "lookup p99 %v is not under %v, with every A record cached (baseline %v)", us(l.P99us), bound, k.lab.baseline)
}

// The drop-in that has dns say each of its collections, for what is left of a slow answer or lookup:
// a heap of 1.8 GiB is one guess at it. The runtime writes those lines to standard error, which the
// packaged unit drops, so the drop-in of the lab sends it to the journal. scripts/proxy-lab.sh takes
// the file away between cases and the directory on exit.
const gcTraceDropIn = "/etc/systemd/system/ctrlz-dns.service.d/20-lab-gctrace.conf"

func traceDNSCollections(t testing.TB) {
	t.Helper()
	if err := os.WriteFile(gcTraceDropIn, []byte("[Service]\nEnvironment=GODEBUG=gctrace=1\nStandardError=journal\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = os.Remove(gcTraceDropIn)
		_, _ = systemctl("daemon-reload")
	})
	if _, err := systemctl("daemon-reload"); err != nil {
		t.Fatal(err)
	}
}

// gcLines prints the collections of dns between the two times: the runtime's own lines, which hold
// times and heap sizes and nothing of a client. A count of 0 means something only where the trace
// is known to arrive, which the fill of the case grants shows: its heap grows to over 1 GiB.
func (k *kase) gcLines(key string, from, to time.Time) {
	out, err := run("journalctl", "-u", unitDNS, "--since", fmt.Sprintf("@%d", from.Unix()),
		"--until", fmt.Sprintf("@%d", to.Unix()+1), "--no-pager", "-o", "cat")
	if err != nil {
		k.t.Logf("the journal of dns: %v", err)
		return
	}
	var gc []string
	for line := range strings.Lines(out) {
		if strings.HasPrefix(line, "gc ") {
			gc = append(gc, strings.TrimSpace(line))
		}
	}
	k.r.add(key, len(gc))
	if len(gc) > 0 {
		k.t.Logf("the collections of dns, %s:\n%s", key, tail(strings.Join(gc, "\n"), 60))
	}
}

// The Grants of the two cases that fill the table: 800 accounts of 600 names, 480,000 of the node's
// 500,000.
const fillPer = 600

// grantFill is a fill of the table as the client that sent it saw it, by its own clock.
type grantFill struct {
	took    time.Duration // the whole fill, to the last answer
	sending time.Duration // from its first question to its last
	sent    int64
	bad     int64 // names that were not answered with the proxy's address
}

// fillGrants has every account ask for its names over a DoT connection of its own, 16 questions
// outstanding. rate is the new names a second of the whole fill, held by the client; 0 is as fast as
// the client sends within the 100 a second of one source: 96 accounts at a time, each 150 names at
// once and then 90 a second.
func (k *kase) fillGrants(rate int) grantFill {
	width, burst := 96, 150
	var whole *pacer
	if rate > 0 {
		// 800 accounts are 8 times 100: they end together, and none is left to go alone at its own
		// 90 a second, which would end the fill under its rate.
		width, burst, whole = 100, 0, newPacer(rate)
	}
	var sent, bad, last atomic.Int64
	var once sync.Once
	var first time.Duration
	start := time.Now()
	parallel(nAccounts, width, func(a int) {
		d, err := dialDoT(k.lab.dialer, accountSrc(a), a, k.lab.roots)
		if err != nil {
			bad.Add(fillPer)
			return
		}
		defer d.close()
		pace := newPacer(90)
		parallel(fillPer, 16, func(j int) {
			if j >= burst {
				pace.wait()
			}
			if whole != nil {
				whole.wait()
			}
			at := int64(time.Since(start))
			once.Do(func() { first = time.Duration(at) })
			sent.Add(1)
			for was := last.Load(); at > was && !last.CompareAndSwap(was, at); was = last.Load() {
			}
			if ip, _, err := d.ask(grantName(a, j), 10*time.Second); err != nil || ip.String() != proxyIP {
				bad.Add(1)
			}
		})
	})
	f := grantFill{took: time.Since(start), sent: sent.Load(), bad: bad.Load()}
	if f.sent > 0 {
		f.sending = time.Duration(last.Load()) - first
	}
	return f
}

// grantsCase fills the table of a fresh node at rate, or as fast as the client sends when rate is 0,
// and holds what a runner carries truthfully at either: every name answered with the proxy's address,
// the holders there, no refusal, and the rate reached where one was asked. It returns the tenant's
// window over the fill, whose lines each case judges.
func grantsCase(t *testing.T, name string, rate int) (*kase, tenantReport) {
	t.Helper()
	setup(t)
	traceDNSCollections(t)
	k := newCase(t, "load", name, nodeConfig(configSet(nLocations)))
	if rate == 0 {
		k.ownFlood()
	}
	// Both for the fill alone, to say what its slow answers wait for.
	k.startEcho()
	k.tn.mark(t)
	trace := k.traceFill()
	start := time.Now()
	f := k.fillGrants(rate)
	k.r.add("fill", f.took)
	trace.stop()
	k.gcLines("gc_in_fill", start, time.Now())
	perSecond, reached := fillReached(f.sent, f.sending, rate)
	k.r.add("fill_names_per_s", perSecond)
	if rate > 0 {
		k.r.add("fill_rate_asked", rate)
		k.r.check(reached, "the paced fill reached %.0f names a second of %d: the node was loaded less than 15.7 says, "+
			"so its DNS line proves nothing (%d questions in %v)", perSecond, rate, f.sent, f.sending)
	}
	st := settledStats(t)
	holders := st["holders"]
	k.r.add("holders", holders)
	k.r.add("unanswered", f.bad)
	k.r.add("refusals", refusals(st))
	k.r.check(f.bad == 0, "%d names were not answered with the proxy's address", f.bad)
	k.r.check(holders >= 475_000, "%d holders, under 475,000", holders)
	k.r.check(refusals(st) == "none", "a refusal under the caps: %s", refusals(st))
	if m, ok := readMemory(unitDNS); ok {
		k.r.add("dns_mib_full", m.used>>20)
	}
	// The tenant's window ends here: stopping proxy to take its place cuts every connection.
	p := k.tn.report(t)
	trace.say(t, p.SlowSecs)
	return k, p
}

// 480,000 Grants from 800 accounts of 600 names at the rate of 15.7, then the lookup time against
// that table.
//
// Mutations it catches: the node's holder cap below 480,000; an Endpoint cap below 600; a lookup
// that walks the table or takes one lock for all of it (p99); a holder that costs several times
// its size (the memory of ctrlz-dns); a Put that costs so much that the node's own answers or its
// misses fall behind at the rate of the fill.
func TestLoadGrants(t *testing.T) {
	targetRun(t)
	k, p := grantsCase(t, "grants", fillRate)
	p.judge(k.r, k.lab.baseline)
	// The same lines once more with the table full and the asking over. The window above holds
	// the fill; this one says what 480,000 Grants cost alone.
	k.tn.mark(t)
	time.Sleep(20 * time.Second)
	k.tn.report(t).judgeAs(k.r, "tenant_full_", k.lab.baseline)
	k.tn.stop()
	if _, err := systemctl("stop", unitProxy); err != nil {
		t.Fatal(err)
	}
	k.lookups(nAccounts, fillPer)
	k.mem.judge(k.r)
	k.r.done()
}

// The same fill as fast as the client sends it, 8,500 to 20,000 new names a second on a runner, which
// takes all of its four processors. The latency of the tenant's DNS in that window then measures the
// queue of a full machine, so a runner prints it and hardware of the target size judges it (15.7).
//
// Mutations it catches: a query left unanswered, a name refused or a connection of the normal tenant
// lost while the table fills at full speed; on target hardware, the DNS line in that window.
func TestLoadGrantsUnpaced(t *testing.T) {
	target := targetRun(t)
	k, p := grantsCase(t, "unpaced", 0)
	broken := p.countDNS(k.r, "tenant_", k.lab.baseline)
	switch {
	case target:
		for _, b := range broken {
			k.r.check(false, "tenant_the tenant's DNS line: %s (baseline %v)", b, k.lab.baseline)
		}
	case len(broken) == 0:
		k.r.add("tenant_dns_line", "held,_not_judged_here")
	default:
		k.r.add("tenant_dns_line", "over,_not_judged_here")
		t.Logf("not judged on this host, the tenant's DNS line: %s", strings.Join(broken, "; "))
	}
	p.judgeConns(k.r, "tenant_")
	k.mem.judge(k.r)
	k.r.done()
}

// Spliced throughput through a SOCKS exit and through a real vless exit over TLS. The figure is
// printed; 2 Gbit/s is judged on hardware of the target size only.
//
// Mutations it catches: a connection starved by others (one of the 64 delivers nothing); a memory
// check that closes connections that are being read.
func TestLoadSplice(t *testing.T) {
	target := targetRun(t)
	s := setup(t)
	s.far.startVless(t, false)
	k := newCase(t, "load", "splice", nodeConfig(withExits(map[int]string{3: s.far.vlessExit()})))
	k.ownFlood() // senders that go as fast as they are read
	for _, leg := range []struct {
		key      string
		location int
		conns    int
	}{{"gbit_socks", 2, 64}, {"gbit_vless", 3, 16}} {
		k.grantAccounts(0, 16, func(a int) []string { return namesAt("s", a, 4, leg.location) })
		conns, failed, first := k.openMany(leg.conns, 16, func(i int) (string, string, byte) {
			a := i % 16
			return accountSrc(a), fmt.Sprintf("s%d-%d.l%d.site.lab", a, i/16, leg.location), cmdFirehose
		})
		k.r.check(failed == 0, "%s: %d connections did not open: %v", leg.key, failed, first)
		began := time.Now()
		rd := readAll(conns)
		time.Sleep(20 * time.Second)
		elapsed := time.Since(began)
		total, least, ended := rd.finish(conns)
		gbit := float64(total) * 8 / elapsed.Seconds() / 1e9
		k.r.add(leg.key, gbit)
		k.r.add(leg.key+"_least_mib", least>>20)
		k.r.check(least >= 1<<20 && ended == 0, "%s: a connection got %d bytes and %d ended by themselves", leg.key, least, ended)
		if target && leg.location == 2 {
			k.r.check(gbit >= 2, "%.2f Gbit/s spliced through one exit, under 2", gbit)
		}
	}
	k.loadFinish()
}

// Dials that outlive their connection (5.5): to an address that drops SYNs, and to a vless exit
// that takes the request and says nothing. The places stay counted for dial_hold, the memory and
// the connection-tracking entries of one pending dial are measured. A `direct` dial needs the
// GeoIP pair of a signed bundle, which the lab's hub does not serve: that part is not built.
//
// Mutations it catches: dial_hold removed (the Endpoint opens past its cap at once); a hold that
// is never dropped (nothing opens after 90 s); more than three connection-tracking entries a dial.
func TestLoadPending(t *testing.T) {
	targetRun(t)
	const dials = 2000
	s := setup(t)
	s.far.startVless(t, true)
	k := newCase(t, "load", "pending", nodeConfig(withExits(map[int]string{2: socksAt(deadIP), 3: s.far.vlessExit()})))
	k.r.add("direct", "not_built")

	// ask gives a source of the Endpoint of account ep its Grants for ten names at location.
	ask := func(ep, src, location int) []string {
		names := namesAt(fmt.Sprintf("p%d-", src), ep, 10, location)
		d := k.dot(attackSrc(src), ep)
		k.grant(d, names)
		d.close()
		return names
	}
	abandon := func(ep, firstSrc, location int) {
		names := make([][]string, 4)
		for i := range names {
			names[i] = ask(ep, firstSrc+i, location)
		}
		var sent atomic.Int64
		parallel(dials, 128, func(n int) {
			c, err := helloOnly(k.lab.dialer, attackSrc(firstSrc+n%4), names[n%4][n%10])
			if err != nil {
				return
			}
			sent.Add(1)
			time.Sleep(300 * time.Millisecond)
			// An abort, so that the proxy ends the connection at once and not at its next write.
			_ = c.(*net.TCPConn).SetLinger(0)
			_ = c.Close()
		})
		k.r.check(sent.Load() >= dials*95/100, "only %d of %d ClientHellos were sent", sent.Load(), dials)
	}
	xrayMem := func() uint64 {
		var n uint64
		for _, u := range []string{unitXrayA, unitXrayB} {
			if m, ok := readMemory(u); ok {
				n += m.used
			}
		}
		return n
	}
	perDial := func(what, dst string) {
		n, err := conntrackCount(dst)
		if err != nil {
			t.Fatal(err)
		}
		k.r.add(what+"_conntrack_per_dial", float64(n)/dials)
		k.r.check(n <= 3*dials, "%s: %d connection-tracking entries for %d pending dials, over three each", what, n, dials)
		k.r.check(n >= dials/2, "%s: only %d connection-tracking entries: the dials are not pending", what, n)
	}

	// The dead exit. The config was probed healthy; from here its address swallows every SYN, and
	// the probes take 60 s more to say so, long enough for the dials.
	live := ask(0, 154, 1)
	undrop := dropSYNs(t, deadIP)
	defer undrop()
	before := xrayMem()
	abandon(0, 150, 2)
	dialled := time.Now()
	time.Sleep(3 * time.Second)
	k.r.add("dead_kib_per_dial", float64(int64(xrayMem())-int64(before))/1024/dials)
	perDial("dead", deadIP)
	open := func() int {
		conns, _, _ := k.openMany(300, 16, func(i int) (string, string, byte) { return attackSrc(154), live[i%10], cmdIdle })
		defer closeAll(conns)
		return len(conns)
	}
	whileHeld := open()
	k.r.add("opened_while_held", whileHeld)
	// endpoint_open is 2048: the 2000 held places leave the Endpoint 48.
	k.r.check(whileHeld <= 150, "%d more connections of the Endpoint opened while its %d pending dials should hold its places", whileHeld, dials)
	time.Sleep(time.Until(dialled.Add(105 * time.Second)))
	afterHold := open()
	k.r.add("opened_after_hold", afterHold)
	k.r.check(afterHold >= 290, "%d of 300 opened 105 s after the dials: the places were not given back after dial_hold", afterHold)

	// The silent exit.
	ct, err := conntrackCount(vlessIP)
	if err != nil {
		t.Fatal(err)
	}
	silentBefore := s.far.silent.Load()
	before = xrayMem()
	abandon(1, 155, 3)
	time.Sleep(3 * time.Second)
	k.r.add("silent_kib_per_dial", float64(int64(xrayMem())-int64(before))/1024/dials)
	after, err := conntrackCount(vlessIP)
	if err != nil {
		t.Fatal(err)
	}
	k.r.add("silent_conntrack_per_dial", float64(after-ct)/dials)
	k.r.add("silent_reached_exit", s.far.silent.Load()-silentBefore)
	k.r.check(after-ct <= 3*dials, "silent: %d connection-tracking entries for %d pending dials, over three each", after-ct, dials)
	k.r.check(s.far.silent.Load()-silentBefore >= dials/2, "only %d connections reached the silent exit's far end", s.far.silent.Load()-silentBefore)
	k.loadFinish()
}

// The sockets one place holds on an xhttp exit over HTTP/1.1, from which 5.5 sets the cap of 12
// for that kind. A measure: what is judged is that the connections work and are counted.
func TestLoadXHTTP(t *testing.T) {
	targetRun(t)
	const places = 1000
	s := setup(t)
	s.far.startXHTTP(t)
	cfg := nodeConfig(withExits(map[int]string{2: xhttpFragment(xhttpIP, xhttpPort, xhttpName, labUUID, s.far.ca.pin())}))
	k := newCase(t, "load", "xhttp", cfg)
	k.grantAccounts(0, 10, func(a int) []string { return namesAt("x", a, 4, 2) })
	conns, failed, first := k.openMany(places, 64, func(i int) (string, string, byte) {
		a := i % 10
		return accountSrc(a), fmt.Sprintf("x%d-%d.l2.site.lab", a, (i/10)%4), cmdIdle
	})
	t.Cleanup(func() { closeAll(conns) })
	time.Sleep(15 * time.Second)
	sockets := ssCount("state", "established", fmt.Sprintf("( dst %s and dport = :%d )", xhttpIP, xhttpPort))
	each := float64(sockets) / float64(places)
	k.r.add("places", len(conns))
	k.r.add("sockets", sockets)
	k.r.add("sockets_per_place", each)
	if sockets > 0 {
		k.r.add("places_at_exit_open_28000", int(28_000/each))
	}
	k.r.check(failed == 0, "%d of %d connections did not open through xhttp: %v", failed, places, first)
	if sockets < places {
		// Where the traffic went instead: the SOCKS exits, the far side, or nowhere.
		t.Logf("SOCKS exits hold %d %d %d %d; %d places are counted\n%s", k.lab.far.byPort[0].Load(), k.lab.far.byPort[1].Load(),
			k.lab.far.byPort[2].Load(), k.lab.far.byPort[3].Load(), others(grantsStats(t)["open_proxy"], tenantOpen), establishedReport(xhttpPort))
	}
	k.r.check(sockets >= places, "%d sockets for %d places: the exit does not carry one each, so nothing was measured", sockets, places)
	n := healthy(k.lab.hub.heartbeat(), healthyWanted(cfg))
	k.r.check(n == nLocations, "%d of %d configs stayed healthy", n, nLocations)
	k.loadFinish()
}
