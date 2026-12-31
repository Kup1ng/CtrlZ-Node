//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bufio"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// The attacks of p4b-proxy 15.7. Each runs beside the normal tenant, whose two lines are judged in
// every case, as is the memory of every unit. Each also proves that its attack arrived, at the node
// or at the far side: an attack that never got there would leave every line green.

const attackFor = 60 * time.Second

func quantileInt(v []int, q float64) int {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	return s[int(q*float64(len(s)-1))]
}

// watchHeld samples, once a second, what each attacking source holds at the proxy's port.
func watchHeld(sources []string, port int) (stop func() (perSource, total []int)) {
	var mu sync.Mutex
	var each, sum []int
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			select {
			case <-quit:
				return
			case <-tick.C:
			}
			held := perPeer(port)
			all := 0
			mu.Lock()
			for _, s := range sources {
				each = append(each, held[s])
				all += held[s]
			}
			sum = append(sum, all)
			mu.Unlock()
		}
	}()
	return func() ([]int, []int) {
		close(quit)
		<-done
		mu.Lock()
		defer mu.Unlock()
		return each, sum
	}
}

// ---- sources with no Grant, and sources with one that stall

type stalled struct {
	opened, over atomic.Int64
	held         latencies
}

// redialRate is how often an attacking source opens again: over the node's 200 new a second of one
// source, so that its caps and its rate are both reached, and bounded, so that the generator does
// not take the processors the node is judged on.
const redialRate = 250

// stallFrom keeps width connections a source open to the proxy's port 443, each sending first
// (which may be empty) and then nothing, for d. Each is replaced once the node has closed it.
func (k *kase) stallFrom(sources []string, width int, first []byte, limit, d time.Duration) *stalled {
	s := &stalled{}
	end := time.Now().Add(d)
	var wg sync.WaitGroup
	for _, src := range sources {
		pace := newPacer(redialRate)
		for range width {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for time.Now().Before(end) {
					pace.wait()
					c, err := k.lab.dialer.dial(src, proxyIP+":443", 5*time.Second)
					if err != nil {
						time.Sleep(10 * time.Millisecond)
						continue
					}
					if len(first) > 0 {
						_, _ = c.Write(first)
					}
					s.opened.Add(1)
					held, _ := waitClosed(c, limit+8*time.Second)
					_ = c.Close()
					s.held.add(held)
					if held > limit {
						s.over.Add(1)
					}
				}
			}()
		}
	}
	wg.Wait()
	return s
}

// silent is n sources with no Grant that connect and say nothing.
//
// Mutations it catches: the cap of 64 a source or 2048 a node for a source with no Grant removed
// (it then holds what its width offers); the 1 s first byte of such a source removed.
//
// One connection in a thousand may read as late: that is the generator's own goroutine waiting for a
// processor, and with the 1 s removed every one of them is late.
func silent(t *testing.T, name string, n int) {
	const width = 128 // twice the cap, so that an uncapped source is seen
	k := newCase(t, "attacks", name, nodeConfig(configSet(nLocations)))
	var sources []string
	for i := range n {
		sources = append(sources, attackSrc(i))
	}
	stop := watchHeld(sources, 443)
	s := k.stallFrom(sources, width, nil, 2*time.Second, attackFor)
	each, total := stop()
	k.r.add("opened", s.opened.Load())
	k.r.add("held_p90_per_source", quantileInt(each, 0.9))
	k.r.add("held_max_per_source", quantileInt(each, 1))
	k.r.add("held_p90_node", quantileInt(total, 0.9))
	k.r.add("held_longest", s.held.q(1))
	k.r.add("over_2s", s.over.Load())
	k.r.check(s.opened.Load() >= int64(n*width*10), "only %d silent connections were made: the attack did not arrive", s.opened.Load())
	// Its own cap, or its part of the node's when more sources than that fill it.
	full := min(64, 2048/n) * 3 / 4
	k.r.check(quantileInt(each, 0.9) >= full, "a source holds %d, under %d: the attack did not fill its pool", quantileInt(each, 0.9), full)
	// A connection in the accept queue or on its way out is still "established" to ss.
	k.r.check(quantileInt(each, 0.9) <= 64+8, "a source with no Grant holds %d connections, over the 64 of a source", quantileInt(each, 0.9))
	k.r.check(quantileInt(total, 0.9) <= 2048+64, "sources with no Grant hold %d connections, over the 2048 of the node", quantileInt(total, 0.9))
	k.r.check(s.over.Load()*1000 <= s.opened.Load(), "%d of %d silent connections lived over 2 s", s.over.Load(), s.opened.Load())
	k.finish()
}

func TestAttackSilent16(t *testing.T) { silent(t, "silent16", 16) }
func TestAttackSilent64(t *testing.T) { silent(t, "silent64", 64) }

// 16 sources with a Grant that each send one byte and stall.
//
// Mutations it catches: the 512 a source of the main pool removed; the 5 s to sniff removed (a
// stalled connection then lives to the idle time).
func TestAttackOneByte(t *testing.T) {
	const n, width = 16, 768
	k := newCase(t, "attacks", "onebyte", nodeConfig(configSet(nLocations)))
	k.grantAccounts(0, n, func(a int) []string { return namesAt("b", a, 2, 2) })
	var sources []string
	for i := range n {
		sources = append(sources, accountSrc(i))
	}
	stop := watchHeld(sources, 443)
	s := k.stallFrom(sources, width, []byte{0x16}, 7*time.Second, attackFor)
	each, _ := stop()
	k.r.add("opened", s.opened.Load())
	k.r.add("held_p90_per_source", quantileInt(each, 0.9))
	k.r.add("held_longest", s.held.q(1))
	k.r.add("over_7s", s.over.Load())
	k.r.check(quantileInt(each, 0.9) >= 256, "a source holds %d: the attack did not fill its pool", quantileInt(each, 0.9))
	k.r.check(quantileInt(each, 0.9) <= 512+16, "a source with a Grant holds %d stalled connections, over its 512", quantileInt(each, 0.9))
	k.r.check(s.over.Load()*1000 <= s.opened.Load(), "%d of %d stalled connections lived over 7 s", s.over.Load(), s.opened.Load())
	k.finish()
}

// ---- the SYN flood

// inSegs is the host's count of TCP segments received.
func inSegs() uint64 { return procCounters("/proc/net/snmp", "Tcp:")["InSegs"] }

func onesum(b []byte, start uint32) uint32 {
	for i := 0; i+1 < len(b); i += 2 {
		start += uint32(binary.BigEndian.Uint16(b[i:]))
	}
	return start
}

// synPacket is an IPv4 SYN; the kernel fills the IP checksum of a packet sent with its header.
func synPacket(p []byte, src, dst netip.Addr, sport, dport uint16, seq uint32) {
	clear(p)
	p[0], p[8], p[9] = 0x45, 64, unix.IPPROTO_TCP
	binary.BigEndian.PutUint16(p[2:], 40)
	s, d := src.As4(), dst.As4()
	copy(p[12:], s[:])
	copy(p[16:], d[:])
	tcp := p[20:]
	binary.BigEndian.PutUint16(tcp[0:], sport)
	binary.BigEndian.PutUint16(tcp[2:], dport)
	binary.BigEndian.PutUint32(tcp[4:], seq)
	tcp[12], tcp[13] = 5<<4, 0x02
	binary.BigEndian.PutUint16(tcp[14:], 65535)
	sum := onesum(p[12:20], uint32(unix.IPPROTO_TCP)+20)
	sum = onesum(tcp, sum)
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	binary.BigEndian.PutUint16(tcp[16:], ^uint16(sum))
}

// SYNs to PROXY_IP from spoofed sources, ports 80 and 443.
//
// Mutations it catches: PROXY_IP's ports taken out of the raw chains' notrack (the flood fills the
// connection-tracking table); SYN cookies off (the tenant's new connections stop opening).
func TestAttackSynFlood(t *testing.T) {
	k := newCase(t, "attacks", "synflood", nodeConfig(configSet(nLocations)))
	var fd int
	if err := inNS(nsClient, func() (err error) {
		fd, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
		return err
	}); err != nil {
		t.Fatalf("the raw socket: %v", err)
	}
	defer unix.Close(fd)
	dst := netip.MustParseAddr(proxyIP)
	to := &unix.SockaddrInet4{Addr: dst.As4()}
	var sent, tracked, samples int
	before := inSegs()
	start := time.Now()
	tick := time.NewTicker(10 * time.Millisecond)
	defer tick.Stop()
	p := make([]byte, 40)
	next := 10 * time.Second
	for time.Since(start) < attackFor {
		<-tick.C
		for range 130 {
			r := rand.Uint32()
			src := netip.AddrFrom4([4]byte{11, 91, 200 + byte(r%4), byte(r >> 8)})
			port := uint16(80)
			if r&(1<<31) != 0 {
				port = 443
			}
			synPacket(p, src, dst, uint16(1024+rand.IntN(60000)), port, rand.Uint32())
			if unix.Sendto(fd, p, 0, to) == nil {
				sent++
			}
		}
		if time.Since(start) >= next {
			next += 20 * time.Second
			n, err := conntrackCount(proxyIP)
			if err != nil {
				t.Fatal(err)
			}
			tracked, samples = max(tracked, n), samples+1
		}
	}
	rate := float64(sent) / time.Since(start).Seconds()
	got := inSegs() - before
	k.r.add("syn_per_s", rate)
	k.r.add("segments_received", got)
	k.r.add("conntrack_entries", tracked)
	k.r.check(rate >= 10_000, "the generator sent only %.0f SYNs a second: its own fault", rate)
	k.r.check(got >= uint64(sent)*9/10, "the node received %d segments of %d SYNs: the flood did not arrive", got, sent)
	k.r.check(samples >= 3 && tracked == 0, "%d connection-tracking entries for PROXY_IP (%d samples)", tracked, samples)
	k.finish()
}

// ---- one tenant at all its caps

// The share of one account of the other pools, as ninthHolders is of the Grant pool.
const (
	ninthExit   = 20_000 / 9
	ninthOpened = 60_000 / 9
)

// One account with 20 Endpoints takes every cap it can reach: holders, open connections, opened in
// 30 s and lookups. No source and no Endpoint asks up to a cap of its own, so that the shares of
// the node's pools are what stops the account (shape_test.go holds the Grants to the table's caps).
//
// Mutations it catches: the share rule of any of these pools removed (the account goes past its
// ninth); the 16 waits of a source removed; a refusal that is not counted by its reason.
func TestAttackOneTenant(t *testing.T) {
	const sources, perSource, each = oneSources, onePerSource, oneEach
	k := newCase(t, "attacks", "onetenant", nodeConfig(configSet(nLocations)))
	ep := func(i int) int { return oneFirst + i%oneCount }
	name := func(i, j int) string { return fmt.Sprintf("m%d-%d.l1.site.lab", i, j) }

	parallel(sources, sources, func(i int) {
		d, err := dialDoT(k.lab.dialer, attackSrc(i), ep(i), k.lab.roots)
		if err != nil {
			return
		}
		defer d.close()
		pace := newPacer(90)
		parallel(perSource, 16, func(j int) {
			if j >= 150 {
				pace.wait()
			}
			// Past the share the answer is the node's to choose; only what it holds is judged.
			_, _, _ = d.ask(name(i, j), 10*time.Second)
		})
	})
	st := settledStats(t)
	holders := others(st["holders"], tenantNames)
	k.r.add("holders", holders)
	k.r.check(holders >= ninthHolders*9/10, "the account holds %d Grants: it did not reach its share", holders)
	k.r.check(holders <= ninthHolders+100, "the account holds %d Grants, over a ninth of the pool (%d)", holders, ninthHolders)
	k.r.check(st["refused_node_cap"] > 0 && st["refused_endpoint_cap"] == 0,
		"the node's share is not what refused, or its refusals are not counted by their reason: %s", refusals(st))

	conns, failed, _ := k.openMany(sources*each, 200, func(n int) (string, string, byte) {
		return attackSrc(n % sources), name(n%sources, n/sources), cmdIdle
	})
	open := len(conns)
	k.r.add("open", open)
	k.r.add("open_refused", failed)
	st = settledStats(t)
	k.r.add("refusals", refusals(st))
	k.r.check(open >= ninthExit*85/100, "the account opened %d connections: it did not reach its share", open)
	k.r.check(open <= ninthExit+100, "the account holds %d open connections through one exit, over a ninth (%d)", open, ninthExit)
	k.r.check(st["exit_open"] > 0, "the refusals of the exit's share are not counted: %s", refusals(st))
	before := st["exit_open"]
	time.Sleep(35 * time.Second) // past the 30 s of the opened pool
	closeAll(conns)
	time.Sleep(2 * time.Second)

	var opened, tried atomic.Int64
	pace := newPacer(600)
	start := time.Now()
	var wg sync.WaitGroup
	for n := 0; time.Since(start) < 20*time.Second; n++ {
		pace.wait()
		wg.Add(1)
		go func() {
			defer wg.Done()
			tried.Add(1)
			c, _, err := openProxied(k.lab.dialer, attackSrc(n%sources), name(n%sources, n%each), cmdIdle, 5*time.Second)
			if err == nil {
				opened.Add(1)
				_ = c.Close()
			}
		}()
	}
	wg.Wait()
	k.r.add("opened_in_20s", fmt.Sprintf("%d/%d", opened.Load(), tried.Load()))
	refused := settledStats(t)["exit_open"] - before
	k.r.add("exit_refused_in_20s", refused)
	k.r.check(tried.Load() > ninthOpened+1000, "only %d opens were tried: the generator's own fault", tried.Load())
	// Every name is of one location, so of one exit: a place that outlives its client makes the
	// exit's share refuse before the opened pool can.
	k.r.check(opened.Load() >= ninthOpened*3/4 && opened.Load() <= ninthOpened+200,
		"the account opened %d connections within 30 s, want close to a ninth of the pool (%d) and not over it; %d were refused "+
			"as over its share of the exit (exit_open), which at %d open-and-close a second means that places of clients that "+
			"had gone were still counted (5.5: a fault of the product, not of this bound)", opened.Load(), ninthOpened, refused, 600)

	// Lookups that miss wait in dns for a Put that never comes: 16 at once for a source.
	parallel(sources*200, 2000, func(n int) {
		c, err := helloOnly(k.lab.dialer, attackSrc(n%sources), fmt.Sprintf("u%d.l1.site.lab", n))
		if err != nil {
			return
		}
		waitClosed(c, 5*time.Second)
		_ = c.Close()
	})
	st = settledStats(t)
	k.r.add("lookup_none", st["lookup_none"])
	k.r.add("wait_refused", st["wait_refused"])
	k.r.check(st["opened_rate"] > 0, "no refusal of the opened pool is counted: %s (it cannot be reached while the exit's share refuses first)", refusals(st))
	k.r.check(st["lookup_none"] > 0 && st["wait_refused"] > 0, "the lookups that missed were not counted, or none was over its source's waits: %s", refusals(st))
	k.finish()
}

// ---- two accounts that share every entry

// Two accounts ask the same names from the same 100 sources, so every connection from them is
// charged to nobody.
//
// Mutations it catches: the shared part of a pool not held to half of it; a shared connection
// charged to no part at all.
func TestAttackShared(t *testing.T) {
	const sources, each, names = 100, 200, 8
	k := newCase(t, "attacks", "shared", nodeConfig(configSet(nLocations)))
	list := func(i int) []string { return namesAt("sh", i, names, 1) }
	var unGranted atomic.Int64
	parallel(sources, 32, func(i int) {
		for _, ep := range []int{sharedA, sharedB} {
			if k.grantFrom(attackSrc(i), ep, list(i)) != nil {
				unGranted.Add(1)
			}
		}
	})
	if n := unGranted.Load(); n != 0 {
		t.Fatalf("%d of %d sources got no Grants", n, 2*sources)
	}
	conns, _, _ := k.openMany(sources*each, 512, func(n int) (string, string, byte) {
		return attackSrc(n % sources), list(n % sources)[(n/sources)%names], cmdIdle
	})
	t.Cleanup(func() { closeAll(conns) })
	st := settledStats(t)
	k.r.add("shared_open", len(conns))
	k.r.add("refusals", refusals(st))
	k.r.check(len(conns) >= 9000, "the two accounts hold %d connections: they did not reach the shared half", len(conns))
	k.r.check(len(conns) <= 10_000+100, "connections charged to nobody are %d, over half of the exit's pool", len(conns))
	k.r.check(st["exit_open"] > 0, "the refusals of the shared part are not counted: %s", refusals(st))

	// A third account, from a source of its own.
	third := namesAt("c", 0, names, 1)
	d := k.dot(attackSrc(120), sharedC)
	k.grant(d, third)
	d.close()
	mine, failed, first := k.openMany(200, 8, func(n int) (string, string, byte) { return attackSrc(120), third[n%names], cmdIdle })
	defer closeAll(mine)
	k.r.add("third_opened", len(mine))
	k.r.check(failed == 0, "%d of 200 connections of a third account did not open beside the two: %v", failed, first)
	k.finish()
}

// ---- readers that stop reading

// readers opens connections of n accounts that read as fast as they can for 10 s and then one byte
// a minute for 3 min, so that what the sites send stays in the node's sockets.
//
// Mutations it catches: the memory check of 5.4 removed, or reading the wrong cgroup (the sockets
// stay over the limit); shedding that picks the newest or any connection instead of the stalled
// ones (the tenant's download or connections are cut).
func readers(t *testing.T, name string, accounts, perAccount, sourcesEach int) {
	const fast, slow = 10 * time.Second, 3 * time.Minute
	k := newCase(t, "attacks", name, nodeConfig(configSet(nLocations)))
	src := func(a, s int) string {
		if sourcesEach == 1 {
			return accountSrc(a)
		}
		return attackSrc(a*sourcesEach + s)
	}
	for a := range accounts {
		for s := range sourcesEach {
			d := k.dot(src(a, s), a)
			k.grant(d, namesAt("r", a, 4, 2))
			d.close()
		}
	}
	conns, failed, first := k.openMany(accounts*perAccount, 64, func(n int) (string, string, byte) {
		a := n % accounts
		// The names go round apart from the sources, so that no entry comes to its 256 (5.4).
		return src(a, (n/accounts)%sourcesEach), fmt.Sprintf("r%d-%d.l2.site.lab", a, (n/accounts/sourcesEach)%4), cmdFirehose
	})
	k.r.add("conns", len(conns))
	k.r.check(failed == 0, "%d of the attack's connections did not open: %v", failed, first)
	quit := make(chan struct{})
	var wg sync.WaitGroup
	start := time.Now()
	for _, c := range conns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			b := make([]byte, 16<<10)
			_ = c.SetReadDeadline(start.Add(fast))
			for {
				if _, err := c.Read(b); err != nil {
					break
				}
			}
			for {
				_ = c.SetReadDeadline(time.Now().Add(time.Second))
				_, _ = c.Read(b[:1])
				select {
				case <-quit:
					return
				case <-time.After(time.Minute):
				}
			}
		}()
	}
	time.Sleep(fast + slow)
	close(quit)
	closeAll(conns)
	wg.Wait()

	proxyPeak, xrayPeak := uint64(0), uint64(0)
	k.mem.mu.Lock()
	for _, s := range k.mem.series {
		proxyPeak, xrayPeak = max(proxyPeak, s.proxySock), max(xrayPeak, s.xray)
	}
	k.mem.mu.Unlock()
	// The limits of 5.4. A sample a second, so a stretch of 10 s reads as at most 11.
	const unitLimit, slotsLimit = 1 << 30, 3 << 29
	over := k.mem.longestOver(func(s memSample) uint64 { return s.proxySock }, unitLimit)
	overX := k.mem.longestOver(func(s memSample) uint64 { return s.xray }, slotsLimit)
	st := settledStats(t)
	k.r.add("proxy_sock_peak_mib", proxyPeak>>20)
	k.r.add("xray_sock_peak_mib", xrayPeak>>20)
	k.r.add("proxy_over_limit", over)
	k.r.add("xray_over_limit", overX)
	k.r.add("px_mem", st["px_mem"])
	k.r.check(proxyPeak+xrayPeak >= 128<<20, "the units' sockets held %d MiB at most: the attack did not fill them", (proxyPeak+xrayPeak)>>20)
	k.r.check(over <= 11*time.Second, "proxy's socket memory stayed over %d MiB for %v", unitLimit>>20, over)
	k.r.check(overX <= 11*time.Second, "the slots' socket memory stayed over %d MiB for %v", slotsLimit>>20, overX)
	k.secondsOfPressure(k.finish(), unitLimit, slotsLimit)
}

// secondsOfPressure prints, for each second in which a unit's sockets were over their limit, the
// kernel said it was under TCP memory pressure or a query of the tenant was slow, what each of them
// was. It judges nothing: it is what says whether the node's memory and a slow answer to another
// tenant came at the same time.
func (k *kase) secondsOfPressure(p tenantReport, unitLimit, slotsLimit uint64) {
	slow := map[int64]slowSecond{}
	for _, s := range p.SlowSecs {
		slow[s.Unix] = s
	}
	k.mem.mu.Lock()
	defer k.mem.mu.Unlock()
	var out []string
	var last uint64
	for i, s := range k.mem.series {
		pressed := i > 0 && s.pressures > last
		last = s.pressures
		sl, was := slow[s.at.Unix()]
		if s.proxySock <= unitLimit && s.xray <= slotsLimit && !pressed && !was {
			continue
		}
		out = append(out, fmt.Sprintf("+%.0fs proxy_sock=%d slot_sock=%d host_tcp=%d MiB pressure=%v slow redirect=%.0f miss=%.0f "+
			"past_node=%.0f ms", s.at.Sub(k.mem.series[0].at).Seconds(), s.proxySock>>20, s.xray>>20, s.tcpMem>>20, pressed,
			float64(sl.RedirUs)/1000, float64(sl.MissUs)/1000, float64(sl.CtlUs)/1000))
	}
	if len(out) > 0 {
		k.t.Logf("%d seconds over a limit, under pressure or with a slow query (a 0 is none slow in it):\n%s",
			len(out), strings.Join(out[:min(len(out), 90)], "\n"))
	}
}

func TestAttackReader1(t *testing.T) { readers(t, "reader1", 1, 1024, 4) }
func TestAttackReaders(t *testing.T) { readers(t, "readers", 10, 512, 1) }

// ---- misses whose upstream stalls

// Misses at 500 a second for names whose DoH upstream, reached through a location, holds each for
// 8 s. The tenant's new connections go through the same exit and its names to the other upstream.
//
// Mutations it catches: the 8 connections or the 512 exchanges of the DoH path removed; a stalled
// upstream that holds what Redirects through the same exit, or the tenant's own misses, need.
func TestAttackSlowDoH(t *testing.T) {
	const rate, askers = 500, 10
	s := setup(t)
	k := newCase(t, "attacks", "slowdoh", slowConfig())
	warm := 0
	healthyDoH := eventually(90*time.Second, time.Second, func() bool {
		warm++
		// A connection of its own each time: the answer takes 8 s, and dns closes one quiet for 10 s.
		_, _ = k.askOnce(accountSrc(1), 1, fmt.Sprintf("warm%d.slow.lab", warm))
		return s.far.dohSlow.Load() > 0
	})
	if !healthyDoH {
		t.Fatal("the DoH upstream through location 1 never took a name: the attack has no target")
	}
	// Dialled after the warm-up, so that none of them has been quiet long enough to be closed.
	var dots []*dot
	for i := range askers {
		dots = append(dots, k.dot(accountSrc(1+i), 1+i))
	}
	s.far.dohPeak.Store(0)
	before := s.far.dohSlow.Load()
	k.tn.mark(t)

	var answered atomic.Int64
	var wg sync.WaitGroup
	pace := newPacer(rate)
	start := time.Now()
	sent := 0
	for ; time.Since(start) < attackFor; sent++ {
		pace.wait()
		n := sent
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, _, err := dots[n%askers].ask(fmt.Sprintf("m%d.slow.lab", n), 12*time.Second); err == nil {
				answered.Add(1)
			}
		}()
	}
	elapsed := time.Since(start)
	k.tenantJudged()
	wg.Wait()
	k.r.add("misses", sent)
	k.r.add("answered", answered.Load())
	k.r.add("doh_reached", s.far.dohSlow.Load()-before)
	k.r.add("doh_peak_exchanges", s.far.dohPeak.Load())
	k.r.add("doh_peak_conns", s.far.dohConnPk.Load())
	k.r.check(float64(sent)/elapsed.Seconds() >= 450, "the generator sent only %.0f misses a second: its own fault", float64(sent)/elapsed.Seconds())
	k.r.check(s.far.dohSlow.Load()-before >= 200 && s.far.dohPeak.Load() >= 64, "the DoH server held %d names, %d at once: the attack did not arrive", s.far.dohSlow.Load()-before, s.far.dohPeak.Load())
	k.r.check(s.far.dohPeak.Load() <= 512, "%d exchanges at the DoH upstream at once, over 512", s.far.dohPeak.Load())
	k.r.check(s.far.dohConnPk.Load() <= 8, "%d connections to the DoH upstream at once, over 8", s.far.dohConnPk.Load())
	k.mem.judge(k.r)
	k.r.done()
}

// ---- the block page

func blockName(a int) []string { return []string{fmt.Sprintf("p%d.blocked.lab", a)} }

// getBlockPage fetches the block page of name on port 80 from src and returns its status line and
// size.
func getBlockPage(d *nsDialer, src, name string, limit time.Duration) (string, int, error) {
	c, err := d.dial(src, proxyIP+":80", limit)
	if err != nil {
		return "", 0, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(limit))
	// A header of its own: four identical requests on 80 are a loop to the proxy (5.6).
	if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nX-Lab: %d\r\n\r\n", name, rand.Uint64()); err != nil {
		return "", 0, err
	}
	b, err := io.ReadAll(c)
	status, _, _ := strings.Cut(string(b), "\r\n")
	if err != nil {
		return status, len(b), err
	}
	return status, len(b), nil
}

// serveConns counts the connections ctrlz-block holds.
func serveConns() int {
	out, err := run("ss", "-xHn", "state", "established")
	if err != nil {
		return -1
	}
	return strings.Count(out, "/run/ctrlz-block/serve.sock")
}

// slowPages opens the block page per times for each of the accounts and reads it one byte a second.
// answered counts those that have had a byte of their page, and stop closes them.
func (k *kase) slowPages(accounts, per int) (answered *atomic.Int64, stop func()) {
	answered = new(atomic.Int64)
	var mu sync.Mutex
	var conns []net.Conn
	quit := make(chan struct{})
	var wg sync.WaitGroup
	parallel(accounts*per, 128, func(n int) {
		a := n % accounts
		c, err := k.lab.dialer.dial(accountSrc(a), proxyIP+":80", 5*time.Second)
		if err != nil {
			return
		}
		if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nX-Lab: %d\r\n\r\n", blockName(a)[0], n); err != nil {
			_ = c.Close()
			return
		}
		mu.Lock()
		conns = append(conns, c)
		mu.Unlock()
		wg.Add(1)
		go func() {
			defer wg.Done()
			var one [1]byte
			for first := true; ; first = false {
				select {
				case <-quit:
					return
				case <-time.After(time.Second):
				}
				if _, err := c.Read(one[:]); err != nil {
					return
				}
				if first {
					answered.Add(1)
				}
			}
		}()
	})
	var once sync.Once
	return answered, func() {
		once.Do(func() {
			close(quit)
			mu.Lock()
			defer mu.Unlock()
			closeAll(conns)
			wg.Wait()
		})
	}
}

// answerTally counts how requests with a huge head were answered, by kind: the status, or how the
// connection ended without one. It is what tells a 431 that was lost on its way from one that
// ctrlz-block never wrote.
type answerTally struct {
	mu sync.Mutex
	n  map[string]int
}

func (a *answerTally) add(status string, err error) {
	kind := "other"
	var ne net.Error
	switch f := strings.Fields(status); {
	case len(f) > 1:
		kind = f[1]
	case errors.Is(err, syscall.ECONNRESET):
		kind = "reset"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		kind = "closed_with_no_answer"
	case errors.As(err, &ne) && ne.Timeout():
		kind = "timeout"
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.n == nil {
		a.n = map[string]int{}
	}
	a.n[kind]++
}

func (a *answerTally) String() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []string
	for kind, n := range a.n {
		out = append(out, fmt.Sprintf("%s:%d", kind, n))
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

// bigHead sends a request whose head is 1 MiB on c and returns the status it was answered with and
// whether the connection ended within 10 s, and tallies the answer.
func bigHead(c net.Conn, name string, pad []byte, tally *answerTally) (status string, ended bool) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	go func() {
		if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nX-Pad: ", name); err == nil {
			_, _ = c.Write(pad)
		}
	}()
	br := bufio.NewReader(c)
	line, readErr := br.ReadString('\n')
	status = strings.TrimSpace(line)
	tally.add(status, readErr)
	_, err := io.Copy(io.Discard, br)
	var ne net.Error
	return status, err == nil || !(errors.As(err, &ne) && ne.Timeout())
}

// 1 MiB of headers on each block page connection, at the caps of kind 2. On 443 the head reaches
// ctrlz-block inside TLS, which must answer 431. On 80 the proxy reads the head to find its Host
// and ends a head over 16 KiB itself (5.2), before any lookup, so ctrlz-block never sees it and
// port80_431 is 0 by design: a source gets no byte from the node before its verdict.
//
// Mutations it catches: ctrlz-block's header cap removed or raised (no 431, and its memory grows
// with what is sent); the proxy's sniff cap removed.
func TestAttackHeaders(t *testing.T) {
	const accounts, per = blockAccounts, 28
	k := newCase(t, "attacks", "headers", nodeConfig(configSet(nLocations)))
	k.grantAccounts(0, accounts, blockName)
	pad := []byte(strings.Repeat("a", 1<<20))
	roots := k.lab.hub.block.pool()
	m, _ := readMemory(unitBlock)
	before := m.used

	var tried, got431, shook, ended atomic.Int64
	var tls443, plain80 answerTally
	for range 3 {
		parallel(accounts*per, accounts*per, func(n int) {
			a := n % accounts
			name := blockName(a)[0]
			raw, err := k.lab.dialer.dial(accountSrc(a), proxyIP+":443", 10*time.Second)
			if err != nil {
				return
			}
			c := tls.Client(raw, &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"}})
			tried.Add(1)
			_ = c.SetDeadline(time.Now().Add(10 * time.Second))
			if c.Handshake() != nil {
				_ = c.Close()
				return
			}
			shook.Add(1)
			status, done := bigHead(c, name, pad, &tls443)
			if strings.Contains(status, " 431 ") {
				got431.Add(1)
			}
			if done {
				ended.Add(1)
			}
		})
		time.Sleep(time.Second)
	}
	var plainEnded, plain431 atomic.Int64
	const plain = 512
	parallel(plain, plain, func(n int) {
		a := n % accounts
		c, err := k.lab.dialer.dial(accountSrc(a), proxyIP+":80", 10*time.Second)
		if err != nil {
			return
		}
		status, done := bigHead(c, blockName(a)[0], pad, &plain80)
		if strings.Contains(status, " 431 ") {
			plain431.Add(1)
		}
		if done {
			plainEnded.Add(1)
		}
	})
	k.mem.sample()
	k.mem.mu.Lock()
	peak := k.mem.peak[unitBlock]
	k.mem.mu.Unlock()
	grew := int64(peak) - int64(before)
	k.r.add("tls_handshakes", fmt.Sprintf("%d/%d", shook.Load(), tried.Load()))
	k.r.add("answered_431", got431.Load())
	k.r.add("tls_ended", ended.Load())
	k.r.add("tls_answers", tls443.String())
	k.r.add("port80_answers", plain80.String())
	k.r.add("port80_ended", plainEnded.Load())
	k.r.add("port80_431", plain431.Load())
	k.r.add("block_grew_mib", grew>>20)
	// A handshake has 5 s at ctrlz-block, the head included: a few may miss them on a busy host.
	k.r.check(shook.Load()*100 >= 99*3*accounts*per, "%d of %d TLS handshakes with ctrlz-block: the headers did not arrive", shook.Load(), 3*accounts*per)
	// ctrlz-block answers and closes while the rest of the head is still on its way. The proxy's
	// copy toward it then fails, and it still has to pass on the answer that had already come and
	// read away what the client sends for a second (p4b-proxy 5.5, "The target ends first"). A
	// browser meets the same with a large upload to a blocked name.
	k.r.check(got431.Load() == shook.Load(), "%d of %d requests with a 1 MiB head were answered 431 (%s): the rest ended with no answer",
		got431.Load(), shook.Load(), tls443.String())
	k.r.check(ended.Load() == shook.Load() && plainEnded.Load() == plain, "connections still open 10 s after their head: %d on 443, %d on 80", shook.Load()-ended.Load(), plain-plainEnded.Load())
	// About 1,800 TLS connections cost their own memory; holding what they send would cost 1.8 GiB.
	k.r.check(grew < 256<<20, "ctrlz-block's memory grew by %d MiB while 1 MiB heads were sent", grew>>20)
	k.finish()
}
