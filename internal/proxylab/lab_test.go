//go:build linux && ctrlz_xraylab

package proxylab

import (
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// The main thread is never given to a namespace. /proc/net, which /proc/net/snmp and the socket
// tables are read through, is the namespace of the process's main thread and not of the thread that
// reads: without this one of the 256 threads of the client dialer could take the main thread, and
// every count of the host was then the clients' (the SYN flood of run 2). Locked from init, the main
// goroutine keeps that thread and no other goroutine can run on it.
func init() { runtime.LockOSThread() }

// The same binary is also the two programs the lab runs beside itself.
func TestMain(m *testing.M) {
	roles := map[string]func() error{"tenant": runTenant, "lookups": runLookups,
		"dials": runDials, "socket": runSocket, "holdpages": runHoldPages, "resolver": runResolver, "echo": runEcho}
	if role := os.Getenv(envRole); role != "" {
		f, ok := roles[role]
		if !ok {
			fmt.Println("unknown role")
			os.Exit(2)
		}
		if err := f(); err != nil {
			fmt.Printf("error: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}
	startWatchdog()
	os.Exit(m.Run())
}

// labState is what one run shares between its cases: the hub, the far side and the baseline of the
// normal tenant. The node itself starts anew in every case.
type labState struct {
	hub      *hubSide
	far      *farSide
	dialer   *nsDialer
	zoneFile string
	roots    *x509.CertPool
	baseline time.Duration
	// baselineTries counts the bring-ups for the baseline, the failed ones with them.
	baselineTries int
	// readyAfter is what the last bring-up took until every config was healthy.
	readyAfter time.Duration
}

var (
	shared      *labState
	setupFailed bool
	// skipBaseline leaves out the 20 s baseline of the tenant, for a part that judges no load.
	skipBaseline bool
)

// setup makes the world around the node once for the run, and the baseline once it can be had.
// The two are apart so that one bring-up that failed does not fail every case after it: the hub
// and the far side hold fixed addresses and cannot be made twice, the baseline can be tried again.
func setup(t *testing.T) *labState {
	t.Helper()
	if os.Getenv(EnvLab) != "1" {
		// scripts/proxy-lab.sh fails a run with a skip in it, so this never reads as green there.
		t.Skipf("%s is not set: run scripts/proxy-lab.sh on a throwaway host", EnvLab)
	}
	if shared == nil {
		if setupFailed {
			t.Fatal("the lab did not come up in an earlier case")
		}
		setupFailed = true
		shared = newLab(t)
		setupFailed = false
	}
	if !skipBaseline {
		shared.takeBaseline(t)
	}
	return shared
}

func newLab(t *testing.T) *labState {
	t.Helper()
	if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &unix.Rlimit{Cur: 1 << 20, Max: 1 << 20}); err != nil {
		t.Fatalf("the descriptor limit of the lab: %v", err)
	}
	// The CA of the lab's own TLS servers, trusted by the host for this run only; its key is never
	// written. scripts/proxy-lab.sh takes the file away again.
	ca := newAuthority(t, "lab server ca")
	if err := os.WriteFile(labCAFile, ca.pem, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := run("update-ca-certificates"); err != nil {
		t.Fatal(err)
	}
	s := &labState{}
	stopNode()
	s.hub = newHubSide(t)
	s.far = newFarSide(t, ca)
	writeIdentity(t, s.hub)
	d, err := newNSDialer(nsClient, 256)
	if err != nil {
		t.Fatalf("the client namespace: %v", err)
	}
	s.dialer, s.roots = d, s.hub.zone.pool()
	dir, err := os.MkdirTemp("", "proxylab")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	s.zoneFile = filepath.Join(dir, "zone-ca.pem")
	if err := os.WriteFile(s.zoneFile, s.hub.zone.pem, 0o644); err != nil {
		t.Fatal(err)
	}

	return s
}

// maxBaselines is how often a part tries to take the baseline: enough that a failure of the moment
// costs one case, and few enough that a node that never comes up does not spend the part's whole
// time on one bring-up after another.
const maxBaselines = 2

// envBaseline names a file in which the processes of one part hand the baseline on: each case runs in
// a process of its own, and the baseline is still taken once, before the first. It holds the tries so
// far and the baseline in nanoseconds, 0 while there is none.
const envBaseline = "CTRLZ_LAB_BASELINE"

// takeBaseline is the baseline of the DNS line: the normal tenant on the node with nothing else to
// do.
func (s *labState) takeBaseline(t *testing.T) {
	t.Helper()
	if s.baseline != 0 {
		return
	}
	file := os.Getenv(envBaseline)
	save := func() {
		if file != "" {
			if err := os.WriteFile(file, fmt.Appendf(nil, "%d %d\n", s.baselineTries, s.baseline.Nanoseconds()), 0o644); err != nil {
				t.Fatalf("the baseline of the part: %v", err)
			}
		}
	}
	if file != "" {
		b, err := os.ReadFile(file)
		switch {
		case errors.Is(err, os.ErrNotExist):
		case err != nil:
			t.Fatalf("the baseline of the part: %v", err)
		default:
			var ns int64
			if _, err := fmt.Sscan(string(b), &s.baselineTries, &ns); err != nil {
				t.Fatalf("the baseline of the part: %v", err)
			}
			if s.baseline = time.Duration(ns); s.baseline != 0 {
				return
			}
		}
	}
	if s.baselineTries >= maxBaselines {
		t.Fatalf("no baseline: it could not be taken in %d earlier cases, whose output says why", s.baselineTries)
	}
	s.baselineTries++
	// Said before the try, so that one that hangs or ends the process counts as well.
	save()
	s.node(t, nodeConfig(configSet(nLocations)))
	tn := startTenant(t, s.zoneFile)
	tn.mark(t)
	time.Sleep(20 * time.Second)
	base := tn.report(t)
	tn.stop()
	if base.DNSFailed != 0 || base.DNSOK == 0 {
		t.Fatalf("the unloaded node does not answer the tenant: %d of %d%s", base.DNSOK, base.DNSSent, base.lostText())
	}
	s.baseline = time.Duration(base.DNSP99us) * time.Microsecond
	save()
}

// readyWithin is how long a bring-up may take. 7.5 applies one config at a time, each tried for
// 5 s after its probe, and the Heartbeat shows none of them until that pass has ended, so 64 new
// configs take more than five minutes by design.
func readyWithin(cfg *hubv1.NodeConfig) time.Duration {
	return 150*time.Second + time.Duration(len(cfg.XrayConfigs))*8*time.Second
}

// node starts the node with cfg and waits until it serves: the catalogue in place, every config
// applied and healthy, the proxy listening and a Redirect answered with the proxy's address. It
// starts with no memory of the case before: the manager keeps the outbound of a refused edit as
// last good, so a case that used an id again would be served by the exit of the case before and
// read as healthy (xhttp in run 2), and every case starts in slot a with no drain left.
func (s *labState) node(t testing.TB, cfg *hubv1.NodeConfig) {
	t.Helper()
	stopNode()
	clearXrayState(t)
	s.hub.forget()
	s.hub.configure(cfg)
	startNode(t)
	want := healthyWanted(cfg)
	began := time.Now()
	ready := eventually(readyWithin(cfg), 500*time.Millisecond, func() bool {
		hb := s.hub.heartbeat()
		return hb != nil && hb.GetCatalogVersion() == 1 && hb.GetProxy().GetListening() && healthy(hb, want) == len(want)
	})
	s.readyAfter = time.Since(began)
	if !ready {
		hb := s.hub.heartbeat()
		t.Fatalf("the node is not ready after %v: catalog=%d listening=%v healthy=%d/%d\n%s%s",
			s.readyAfter.Round(time.Second), hb.GetCatalogVersion(), hb.GetProxy().GetListening(), healthy(hb, want), len(want),
			s.whyNotUp(cfg), tlsExitReport(t, cfg))
	}
	var last error
	answered := eventually(60*time.Second, 500*time.Millisecond, func() bool {
		d, err := dialDoT(s.dialer, tenantSrc, tenantEP, s.roots)
		if err != nil {
			last = err
			return false
		}
		defer d.close()
		ip, _, err := d.ask(tenantName(0), 2*time.Second)
		if err != nil {
			last = err
			return false
		}
		last = fmt.Errorf("answered %v", ip)
		return ip.String() == proxyIP
	})
	if !answered {
		t.Fatalf("no Redirect from dns: %v\n%s", last, s.whyNotUp(cfg))
	}
}

// kase is one running case: a fresh node, the normal tenant going, the memory watched.
type kase struct {
	t    *testing.T
	lab  *labState
	r    *report
	tn   *tenant
	mem  *memWatch
	pids string
	// noWorker are the dials of the case's other dialers that found no worker.
	noWorker atomic.Int64
}

func newCase(t *testing.T, part, name string, cfg *hubv1.NodeConfig) *kase {
	t.Helper()
	s := setup(t)
	r := newReport(t, part, name)
	s.node(t, cfg)
	// A node whose resolvers are dead is not a whole node: every figure would be read off less
	// than what ships. The case runs on, so that its figures are not lost with the verdict.
	up := unboundUp(t)
	r.check(up, "ctrlz-unbound or ctrlz-unbound-free is not running: the case was not measured on a whole node")
	k := &kase{t: t, lab: s, r: r, tn: startTenant(t, s.zoneFile), mem: watchMemory(), pids: xrayPIDs()}
	t.Cleanup(k.mem.end)
	// Every attack is a flood of its own making.
	if part == "attacks" {
		k.ownFlood()
	}
	// A dial that found no worker was never made, so whatever counted it read the lab and not the
	// node.
	before := s.dialer.noWorker.Load()
	t.Cleanup(func() {
		n := s.dialer.noWorker.Load() - before + k.noWorker.Load()
		r.add("lab_no_worker", n)
		r.check(n == 0, "the lab's own fault: %d dials found no worker of the lab's dialer in their time", n)
	})
	k.tn.resolver = s.far.resolver
	k.tn.mark(t)
	s.far.resolver.mark(t)
	// What the resolver itself took from a packet's arrival to its reply, over the case: beside
	// past_node_p99 it says whether a slow control was the resolver's or the path's to it. Added
	// by a cleanup of its own, which runs before the one that prints the line.
	t.Cleanup(func() {
		st := s.far.resolver.stats(t)
		r.add("resolver_queries", st.Queries)
		r.add("resolver_p99", time.Duration(st.P99us)*time.Microsecond)
		r.add("resolver_max", time.Duration(st.MaxUs)*time.Microsecond)
	})
	return k
}

// ownFlood says that the case sends as fast as the machine lets it: the packets the kernel threw
// away in its window are then printed and not judged (p4b-proxy 15.7, "The kernel's input queue").
func (k *kase) ownFlood() { k.mem.flood = true }

// tenantJudged holds the window since the last mark to the tenant's two lines.
func (k *kase) tenantJudged() tenantReport {
	k.t.Helper()
	p := k.tn.report(k.t)
	p.judge(k.r, k.lab.baseline)
	return p
}

// finish judges the tenant and the memory of every unit and marks the case as run to its end. It
// returns the tenant's window, for a case that says more about it.
func (k *kase) finish() tenantReport {
	k.t.Helper()
	p := k.tenantJudged()
	k.mem.judge(k.r)
	k.r.done()
	return p
}

func (k *kase) dot(src string, ep int) *dot {
	k.t.Helper()
	d, err := dialDoT(k.lab.dialer, src, ep, k.lab.roots)
	if err != nil {
		k.t.Fatalf("DoT for Endpoint %d: %v", ep, err)
	}
	k.t.Cleanup(d.close)
	return d
}

// grantNames has the source of d ask each name, as a client does before it connects: that answer
// is the Grant. Every answer must be the proxy's address. A source asks no faster than the
// resolver admits one (100 a second, a burst of 200).
func grantNames(d *dot, names []string) error {
	var bad atomic.Int64
	// What the first failed name was answered with: an address of the site, an rcode and silence
	// have different causes, and a count alone says none of them.
	var once sync.Once
	var first string
	pace := newPacer(90)
	parallel(len(names), 16, func(i int) {
		if i >= 150 {
			pace.wait()
		}
		ip, _, err := d.ask(names[i], 10*time.Second)
		if err != nil || ip.String() != proxyIP {
			bad.Add(1)
			once.Do(func() { first = names[i] + " got " + answerText(ip, err) })
		}
	})
	if n := bad.Load(); n != 0 {
		return fmt.Errorf("%d of %d names were not answered with the proxy's address; %s", n, len(names), first)
	}
	return nil
}

// answerText is what one question was answered with.
func answerText(ip net.IP, err error) string {
	if err != nil {
		return err.Error()
	}
	return "the address " + ip.String()
}

// grant ends the case when a name got no Grant: what follows would test nothing. It is for the
// test's own goroutine, as grantFrom is for every other.
func (k *kase) grant(d *dot, names []string) {
	k.t.Helper()
	if err := grantNames(d, names); err != nil {
		k.t.Fatal(err)
	}
}

// grantFrom gives the Endpoint ep its Grants for names, asked from src over one connection.
func (k *kase) grantFrom(src string, ep int, names []string) error {
	d, err := dialDoT(k.lab.dialer, src, ep, k.lab.roots)
	if err != nil {
		return fmt.Errorf("DoT for Endpoint %d: %w", ep, err)
	}
	defer d.close()
	return grantNames(d, names)
}

// grantAccounts gives the accounts first to first+n-1 their Grants for the names of each, each
// from its own source.
func (k *kase) grantAccounts(first, n int, names func(acct int) []string) {
	k.t.Helper()
	var mu sync.Mutex
	var failed error
	parallel(n, 32, func(i int) {
		a := first + i
		if err := k.grantFrom(accountSrc(a), a, names(a)); err != nil {
			mu.Lock()
			failed = errors.Join(failed, err)
			mu.Unlock()
		}
	})
	if failed != nil {
		k.t.Fatal(failed)
	}
}

// accountNames are n names of an account, going round the four locations.
func accountNames(acct, n int) []string {
	out := make([]string, n)
	for j := range out {
		out[j] = fmt.Sprintf("h%d-%d.l%d.site.lab", acct, j, 1+j%nLocations)
	}
	return out
}

// namesAt are n names of an account that all redirect to one location.
func namesAt(prefix string, acct, n, location int) []string {
	out := make([]string, n)
	for j := range out {
		out[j] = fmt.Sprintf("%s%d-%d.l%d.site.lab", prefix, acct, j, location)
	}
	return out
}
