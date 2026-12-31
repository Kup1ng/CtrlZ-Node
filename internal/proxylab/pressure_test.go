//go:build linux && ctrlz_xraylab

package proxylab

import (
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/pkgcheck"
)

// What tells the lab's own load from the node's, on a runner where both share the same processors
// and one kernel: how busy the host was and how much of that was the node's units, how long
// something waited for a processor, and what the TCP stack did under memory pressure. The figures
// are printed beside the memory and judge nothing, but for the packets the kernel threw away at its
// input queues (judgeBacklog).

// hostWatch holds them for one case. memWatch samples it once a second.
type hostWatch struct {
	mu      sync.Mutex
	cgroups map[string]string // of each unit that had one
	samples int
	usage   map[string]uint64 // cpu.stat usage_usec at the last sample

	first, prev     hostPoint
	busyMax, psiMax float64
	tcpMemPeak      uint64 // bytes, the whole host
	tcp0, ext0      map[string]uint64
	drops0          uint64
}

type hostPoint struct {
	at time.Time
	// busy is in ticks of 10 ms; psi and node are in microseconds.
	busy, psi, node uint64
}

// nodeUnits are every unit of the node whose processor time is the node's.
var nodeUnits = []string{unitAgent, unitDNS, unitProxy, unitBlock, unitXrayCtl, unitXrayA, unitXrayB, unitUnbound, unitUnboundFree}

func (w *hostWatch) sample() {
	w.mu.Lock()
	defer w.mu.Unlock()
	starting := w.first.at.IsZero()
	if starting {
		w.cgroups, w.usage = map[string]string{}, map[string]uint64{}
		w.tcp0, w.ext0 = procCounters("/proc/net/snmp", "Tcp:"), procCounters("/proc/net/netstat", "TcpExt:")
		w.drops0 = softnetDrops()
	}
	p := hostPoint{at: time.Now(), busy: busyTicks(), psi: cpuWaited(), node: w.prev.node}
	for _, u := range nodeUnits {
		// The path is asked of systemd once, and for a unit that has none every tenth sample: a
		// systemctl a unit a second would be load of its own.
		if w.cgroups[u] == "" && w.samples%10 == 0 {
			w.cgroups[u] = unitProp(u, "ControlGroup")
		}
		if w.cgroups[u] == "" {
			continue
		}
		b, err := os.ReadFile("/sys/fs/cgroup" + w.cgroups[u] + "/cpu.stat")
		if err != nil {
			continue
		}
		now := statValue(string(b), "usage_usec")
		last, seen := w.usage[u]
		w.usage[u] = now
		switch {
		case starting:
		case !seen || now < last: // started, or started again, since the sample before
			p.node += now
		default:
			p.node += now - last
		}
	}
	w.samples++
	if starting {
		w.first, w.prev = p, p
	} else if d := p.at.Sub(w.prev.at); d >= 900*time.Millisecond {
		w.busyMax = max(w.busyMax, float64(p.busy-w.prev.busy)/100/d.Seconds())
		w.psiMax = max(w.psiMax, float64(p.psi-w.prev.psi)/1e6/d.Seconds())
		w.prev = p
	} else {
		// A sample asked for between two ticks counts, and does not make a window of its own.
		w.prev.node = p.node
	}
	if b, err := os.ReadFile("/proc/net/sockstat"); err == nil {
		w.tcpMemPeak = max(w.tcpMemPeak, tcpMemPages(string(b))*uint64(os.Getpagesize()))
	}
}

// report prints the figures of the watch and returns the packets the kernel's input queues threw
// away in its window, which memWatch judges.
func (w *hostWatch) report(r *report) (softnetDropped uint64) {
	w.sample()
	w.mu.Lock()
	defer w.mu.Unlock()
	d := time.Since(w.first.at).Seconds()
	busy, psi := busyTicks(), cpuWaited()
	r.add("cpu_busy_cores", float64(busy-w.first.busy)/100/d)
	r.add("cpu_node_cores", float64(w.prev.node)/1e6/d)
	r.add("cpu_busy_cores_max_1s", w.busyMax)
	r.add("cpu_wait_share", float64(psi-w.first.psi)/1e6/d)
	r.add("cpu_wait_share_max_1s", w.psiMax)
	tcp, ext := procCounters("/proc/net/snmp", "Tcp:"), procCounters("/proc/net/netstat", "TcpExt:")
	r.add("tcp_mem_peak_mib", w.tcpMemPeak>>20)
	r.add("tcp_pressures", ext["TCPMemoryPressures"]-w.ext0["TCPMemoryPressures"])
	r.add("tcp_pruned", ext["PruneCalled"]-w.ext0["PruneCalled"])
	r.add("tcp_retrans", tcp["RetransSegs"]-w.tcp0["RetransSegs"])
	softnetDropped = softnetDrops() - w.drops0
	r.add("softnet_drops", softnetDropped)
	return softnetDropped
}

// backlogKey is the sysctl that bounds the input queues (p4b-proxy 5.5).
const backlogKey = "net.core.netdev_max_backlog"

// judgeBacklog holds the host to the packaged bound of its input queues, which the lab applies from
// the node's own sysctl file, and a case with no flood of its own to no packet thrown away.
//
// This does not prove that the bound is large enough: those cases dropped next to nothing at the
// kernel's 1,000 already, and the cases that did drop flood and are only recorded. A revert of
// the value is caught by the first check alone; the size is judged on hardware (T-374).
func judgeBacklog(r *report, dropped uint64, flood bool) {
	var want string
	for _, k := range pkgcheck.P4bSysctl() {
		if k[0] == backlogKey {
			want = k[1]
		}
	}
	b, err := os.ReadFile("/proc/sys/" + strings.ReplaceAll(backlogKey, ".", "/"))
	have := strings.TrimSpace(string(b))
	r.add("netdev_max_backlog", have)
	r.check(err == nil && want != "" && have == want, "%s is %q, the packaged value is %q", backlogKey, have, want)
	if flood {
		r.add("softnet_judged", "no,_a_flood_of_its_own")
		return
	}
	r.check(dropped == 0, "the kernel threw %d packets away at its input queues (%s, p4b-proxy 5.5) in a case that sends "+
		"no flood of its own", dropped, backlogKey)
}

// procCounters reads one protocol's counters of /proc/net/snmp or netstat, where a line of names
// is followed by a line of values.
func procCounters(path, proto string) map[string]uint64 {
	b, err := os.ReadFile(path)
	if err != nil {
		return map[string]uint64{}
	}
	return parseCounters(string(b), proto)
}

// parseCounters is procCounters of text already read.
func parseCounters(text, proto string) map[string]uint64 {
	m := map[string]uint64{}
	var names []string
	for line := range strings.Lines(text) {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != proto {
			continue
		}
		if names == nil {
			names = f
			continue
		}
		for i := 1; i < len(f) && i < len(names); i++ {
			m[names[i]], _ = strconv.ParseUint(f[i], 10, 64)
		}
	}
	return m
}

// busyTicks is the time every processor spent on anything but idling and waiting for a disk.
func busyTicks() (busy uint64) {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0
	}
	line, _, _ := strings.Cut(string(b), "\n")
	// user nice system idle iowait irq softirq steal; guest time is in user already.
	for i, f := range strings.Fields(line) {
		if i == 0 || i == 4 || i == 5 || i > 8 {
			continue
		}
		n, _ := strconv.ParseUint(f, 10, 64)
		busy += n
	}
	return busy
}

// cpuWaited is how long at least one task stood waiting for a processor, in microseconds.
func cpuWaited() uint64 {
	b, err := os.ReadFile("/proc/pressure/cpu")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(b)) {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "some" {
			continue
		}
		if v, ok := strings.CutPrefix(f[len(f)-1], "total="); ok {
			n, _ := strconv.ParseUint(v, 10, 64)
			return n
		}
	}
	return 0
}

// softnetDrops is what the processors' input queues threw away, the veth links' included.
func softnetDrops() (n uint64) {
	b, err := os.ReadFile("/proc/net/softnet_stat")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) > 1 {
			v, _ := strconv.ParseUint(f[1], 16, 64)
			n += v
		}
	}
	return n
}

// tcpMemPages is the pages that every TCP socket of the host holds, which tcp_mem bounds.
func tcpMemPages(sockstat string) uint64 {
	for line := range strings.Lines(sockstat) {
		f := strings.Fields(line)
		if len(f) == 0 || f[0] != "TCP:" {
			continue
		}
		for i := 1; i+1 < len(f); i += 2 {
			if f[i] == "mem" {
				n, _ := strconv.ParseUint(f[i+1], 10, 64)
				return n
			}
		}
	}
	return 0
}
