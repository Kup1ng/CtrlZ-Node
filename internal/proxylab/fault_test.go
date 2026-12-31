//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// What the faults of p4b-proxy 15.6 share: a node with no memory of the case before, a steady load
// beside the normal tenant, connections that are held and asked again, and the counts a rebuild must
// not leave behind.

const faultPart = "faults"

// newFault is newCase for a case of this part.
func newFault(t *testing.T, name string, cfg *hubv1.NodeConfig) *kase {
	t.Helper()
	return newCase(t, faultPart, name, cfg)
}

// clearXrayState forgets what the manager knew of its slots, so that the next start is in slot a
// with nothing draining. The node must be stopped.
func clearXrayState(t testing.TB) {
	t.Helper()
	dir := filepath.Join(stateDir, "xray")
	entries, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			t.Fatal(err)
		}
	}
}

// ---- the load of 15.6

const (
	bgFirst    = 400 // the accounts 400 to 499
	bgAccounts = 100
	bgRate     = 200
	// bgOpens bounds the opens in flight, and is the number of the load's workers. An open has 5 s,
	// so a filtered address holds 1,000 of them at bgRate and none is shed for that alone.
	bgOpens = 1100
)

// background opens 200 new connections a second from 100 accounts, holds each one second and closes
// it from the client's side. It dials through workers of its own, so that what it meets under a fault
// never stands in front of the case's own dials.
type background struct {
	// shed are the opens that found all bgOpens in flight: offered, and not served.
	offered, served, shed atomic.Int64
	opens                 *openAttempts
	quit, done            chan struct{}
	once                  sync.Once
	dialer                *nsDialer
}

func (k *kase) background(locations ...int) *background {
	k.t.Helper()
	name := func(a, j int) string {
		return fmt.Sprintf("b%d-%d.l%d.site.lab", a, j%len(locations), locations[j%len(locations)])
	}
	k.grantAccounts(bgFirst, bgAccounts, func(a int) []string {
		out := make([]string, len(locations))
		for j := range out {
			out[j] = name(a, j)
		}
		return out
	})
	d, err := newNSDialer(nsClient, bgOpens)
	if err != nil {
		k.t.Fatalf("the workers of the background load: %v", err)
	}
	b := &background{quit: make(chan struct{}), done: make(chan struct{}), opens: newOpenAttempts(bgOpens), dialer: d}
	go func() {
		defer close(b.done)
		var wg sync.WaitGroup
		defer wg.Wait()
		pace := newPacer(bgRate)
		for n := 0; ; n++ {
			select {
			case <-b.quit:
				return
			default:
			}
			pace.wait()
			a := bgFirst + n%bgAccounts
			sni := name(a, n/bgAccounts)
			ended, ok := b.opens.begin()
			if !ok {
				b.offered.Add(1)
				b.shed.Add(1)
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				c, _, err := openProxied(b.dialer, accountSrc(a), sni, cmdIdle, 5*time.Second)
				b.offered.Add(1)
				if err == nil {
					b.served.Add(1)
				}
				ended()
				if err != nil {
					return
				}
				time.Sleep(time.Second)
				_ = c.Close()
			}()
		}
	}()
	// The dialer is closed once, and only after the last open has ended.
	k.t.Cleanup(func() {
		b.stop()
		k.noWorker.Add(b.dialer.noWorker.Load())
		b.dialer.close()
	})
	return b
}

func (b *background) stop() {
	b.once.Do(func() { close(b.quit) })
	<-b.done
}

// settle returns once every open begun before the call has ended. A case calls it after it has taken
// a fault away, so that opens made under the fault are not judged in the window that follows.
func (b *background) settle() { b.opens.settle() }

type bgMark struct {
	offered, served, shed int64
	at                    time.Time
}

func (b *background) mark() bgMark {
	return bgMark{offered: b.offered.Load(), served: b.served.Load(), shed: b.shed.Load(), at: time.Now()}
}

// judge holds what ran since from to 99% served, at no less than half the rate.
func (b *background) judge(r *report, key string, from bgMark) {
	offered, served := b.offered.Load()-from.offered, b.served.Load()-from.served
	secs := time.Since(from.at).Seconds()
	r.add(key, fmt.Sprintf("%d/%d", served, offered))
	r.add(key+"_shed", b.shed.Load()-from.shed)
	r.check(float64(offered) >= secs*bgRate/2, "%s: %d connections in %.0f s is too little to be judged", key, offered, secs)
	r.check(served*100 >= offered*99, "%s: %d of %d new connections of the load opened, under 99%%", key, served, offered)
}

// askOnce asks one name over a DoT connection of its own and returns the address as text. A case
// that waits between two questions cannot keep one: dns closes a connection quiet for 10 s.
func (k *kase) askOnce(src string, ep int, name string) (string, error) {
	d, err := dialDoT(k.lab.dialer, src, ep, k.lab.roots)
	if err != nil {
		return "", err
	}
	defer d.close()
	ip, _, err := d.ask(name, 5*time.Second)
	if err != nil {
		return "", err
	}
	return ip.String(), nil
}

// ---- held connections

const namesPerHeld = 8

// hold opens per echoing connections for each of the accounts from first, to names of one location.
// It ends the case when more than one in a hundred does not open, because what follows counts them.
func (k *kase) hold(prefix string, first, accounts, per, location int) []net.Conn {
	k.t.Helper()
	k.grantAccounts(first, accounts, func(a int) []string { return namesAt(prefix, a, namesPerHeld, location) })
	conns, failed, err := k.openMany(accounts*per, 128, func(i int) (string, string, byte) {
		a := first + i%accounts
		return accountSrc(a), fmt.Sprintf("%s%d-%d.l%d.site.lab", prefix, a, (i/accounts)%namesPerHeld, location), cmdEcho
	})
	k.t.Cleanup(func() { closeAll(conns) })
	if len(conns) < accounts*per*99/100 {
		k.t.Fatalf("only %d of %d connections to location %d opened, %d failed: %v", len(conns), accounts*per, location, failed, err)
	}
	return conns
}

// echoes counts the connections that still carry a byte to the site and back.
func echoes(conns []net.Conn) int {
	n, _ := echoEach(conns, 20*time.Second)
	return n
}

// ended counts the connections that the other side closes within d, all watched at once.
func ended(conns []net.Conn, d time.Duration) (n int) {
	var count atomic.Int64
	parallel(len(conns), max(len(conns), 1), func(i int) {
		if _, ok := waitClosed(conns[i], d); ok {
			count.Add(1)
		}
	})
	return int(count.Load())
}

// judgeHeld holds a window in which new connections may fail: what was open stays open, and the
// download does not stand still for 5 s.
func (p tenantReport) judgeHeld(r *report, prefix string) {
	r.add(prefix+"closed", p.Closed)
	r.add(prefix+"dl_gap", time.Duration(p.DLMaxGapMS)*time.Millisecond)
	r.check(p.Closed == 0, "%s%d of the tenant's %d open connections were closed", prefix, p.Closed, p.Held)
	r.check(!p.DLClosed && p.DLBytes > 0 && p.DLMaxGapMS < 5000, "%sthe tenant's download stood still for %d ms (ended: %v, %d bytes)",
		prefix, p.DLMaxGapMS, p.DLClosed, p.DLBytes)
}

// ---- what the node says

// every calls f at once and then each d until stop, on one goroutine.
func every(d time.Duration, f func()) (stop func()) {
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		tick := time.NewTicker(d)
		defer tick.Stop()
		for {
			f()
			select {
			case <-quit:
				return
			case <-tick.C:
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(quit) })
		<-done
	}
}

func hasFault(hb *hubv1.Heartbeat, f hubv1.NodeFault) bool { return slices.Contains(hb.GetFaults(), f) }

// locationUp says that the Heartbeat lists the location as healthy.
func locationUp(hb *hubv1.Heartbeat, location uint32) bool {
	for _, l := range hb.GetLocations() {
		if l.GetLocation() == location {
			return l.GetHealthy()
		}
	}
	return false
}

// configState is what the Heartbeat says of one config.
func configState(hb *hubv1.Heartbeat, id []byte) (healthy bool, text string) {
	for _, c := range hb.GetXrayConfigs() {
		if string(c.GetId()) == string(id) {
			return c.GetHealthy(), c.GetError()
		}
	}
	return false, "not listed"
}

// configsHealthy waits for every config of cfg to be reported healthy.
func (k *kase) configsHealthy(cfg *hubv1.NodeConfig, d time.Duration) bool {
	want := healthyWanted(cfg)
	return eventually(d, 500*time.Millisecond, func() bool {
		hb := k.lab.hub.heartbeat()
		return hb != nil && healthy(hb, want) == len(want)
	})
}

// activeSlot is the slot state.json names, "a" before the agent has written one.
func activeSlot() string {
	b, err := os.ReadFile(filepath.Join(stateDir, "xray", "state.json"))
	if err != nil {
		return "a"
	}
	var s struct {
		Slot string `json:"slot"`
	}
	if json.Unmarshal(b, &s) != nil || s.Slot == "" {
		return "a"
	}
	return s.Slot
}

func slotUnit(slot string) string {
	if slot == "b" {
		return unitXrayB
	}
	return unitXrayA
}

// ---- what a rebuild must not leave behind

// footprint is what 7.5 step 5 counts.
type footprint struct {
	links  int // network devices of the host
	listen int // listening TCP sockets of uid ctrlz-xray
	udp    int // UDP sockets of uid ctrlz-xray
	procs  int // processes of the Xray binary that run as ctrlz-xray
}

func (f footprint) add(r *report, prefix string) {
	r.add(prefix+"links", f.links)
	r.add(prefix+"tcp_listen", f.listen)
	r.add(prefix+"udp", f.udp)
	r.add(prefix+"procs", f.procs)
}

func countFootprint(t testing.TB) footprint {
	t.Helper()
	uid, _ := lookupIDs(t, "ctrlz-xray", "ctrlz-xray")
	var f footprint
	out, err := run("ip", "-o", "link", "show")
	if err != nil {
		t.Fatal(err)
	}
	f.links = len(strings.Split(strings.TrimSpace(out), "\n"))
	// Both families: the slot's sockets may be IPv4 ones or IPv6 ones that carry IPv4.
	f.listen = procSockets(t, uid, "0A", "/proc/net/tcp", "/proc/net/tcp6")
	f.udp = procSockets(t, uid, "", "/proc/net/udp", "/proc/net/udp6")
	f.procs = xrayProcs(uid)
	return f
}

// xrayProcs counts the processes of the pinned binary that run as uid. The exits' servers run the
// same binary, as root.
func xrayProcs(uid int) (n int) {
	procs, _ := filepath.Glob("/proc/[0-9]*")
	for _, p := range procs {
		if exe, err := os.Readlink(p + "/exe"); err != nil || exe != xrayBin {
			continue
		}
		if st, err := os.Stat(p); err == nil {
			if s, ok := st.Sys().(*syscall.Stat_t); ok && int(s.Uid) == uid {
				n++
			}
		}
	}
	return n
}

// procSockets counts the rows of the kernel's socket tables that uid owns, in state when state is
// not empty.
func procSockets(t testing.TB, uid int, state string, paths ...string) int {
	t.Helper()
	n := 0
	for _, path := range paths {
		file, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(file)
		sc.Scan() // the header
		for sc.Scan() {
			f := strings.Fields(sc.Text())
			if len(f) > 7 && f[7] == strconv.Itoa(uid) && (state == "" || f[3] == state) {
				n++
			}
		}
		_ = file.Close()
	}
	return n
}

// watchSessions counts, at each server, the client ports that sent it a datagram in the last 15 s:
// one for each session, device or socket that is alive on the node. The returned function gives the
// counts in the order of servers.
func watchSessions(t testing.TB, servers ...netip.AddrPort) func() []int {
	t.Helper()
	const table = "ctrlzsess"
	nft := func(args ...string) string {
		out, err := run("ip", append([]string{"netns", "exec", nsFar, "nft"}, args...)...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	nft("add", "table", "inet", table)
	t.Cleanup(func() { _, _ = run("ip", "netns", "exec", nsFar, "nft", "delete", "table", "inet", table) })
	nft("add", "chain", "inet", table, "in", "{ type filter hook input priority -10 ; }")
	for i, s := range servers {
		set := "s" + strconv.Itoa(i)
		nft("add", "set", "inet", table, set, "{ type inet_service ; flags dynamic,timeout ; timeout 15s ; }")
		nft("add", "rule", "inet", table, "in", "ip", "daddr", s.Addr().String(), "udp", "dport", strconv.Itoa(int(s.Port())),
			"update", "@"+set, "{ udp sport timeout 15s }")
	}
	return func() []int {
		out := make([]int, len(servers))
		for i := range servers {
			var doc struct {
				Nftables []struct {
					Set *struct {
						Elem []json.RawMessage `json:"elem"`
					} `json:"set"`
				} `json:"nftables"`
			}
			if err := json.Unmarshal([]byte(nft("-j", "list", "set", "inet", table, "s"+strconv.Itoa(i))), &doc); err != nil {
				t.Fatal(err)
			}
			for _, o := range doc.Nftables {
				if o.Set != nil {
					out[i] = len(o.Set.Elem)
				}
			}
		}
		return out
	}
}
