//go:build linux && ctrlz_xraylab

package proxylab

import (
	"fmt"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// The units of the node that the lab starts, stops and measures. Their files are the packaged
// ones, unchanged: scripts/proxy-lab.sh installs them from packaging/files.conf.
const (
	unitAgent       = "ctrlz-agent.service"
	unitDNS         = "ctrlz-dns.service"
	unitProxy       = "ctrlz-proxy.service"
	unitBlock       = "ctrlz-block.service"
	unitXrayCtl     = "ctrlz-xrayctl.service"
	unitXrayA       = "ctrlz-xray@a.service"
	unitXrayB       = "ctrlz-xray@b.service"
	unitUnboundFree = "ctrlz-unbound-free.service"
	unitUnbound     = "ctrlz-unbound.service"
)

// judgedUnits have a MemoryMax in their packaged file, which 15.7 holds each of them to. The value
// is what systemd must have set, in bytes; 0 means 75% of the host's memory (ctrlz-dns).
var judgedUnits = []struct {
	name string
	max  uint64
}{
	{unitDNS, 0},
	{unitProxy, 2 << 30},
	{unitBlock, 512 << 20},
	{unitXrayA, 5 << 30},
	{unitXrayB, 5 << 30},
	{unitXrayCtl, 512 << 20},
}

// writeIdentity leaves on disk what the installer and the enrolment leave: agent.conf, the root of
// trust in both its places, and the node's key, certificate, CA and hub pin. The modes and owners
// are those of packaging/install/apply.sh.
func writeIdentity(t testing.TB, h *hubSide) {
	t.Helper()
	agentUID, groupGID := lookupIDs(t, "ctrlz-agent", "ctrlz")
	files, root := h.identity(t)
	write := func(path string, b []byte, mode os.FileMode, uid, gid int) {
		t.Helper()
		if err := os.WriteFile(path, b, mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chown(path, uid, gid); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
	}
	for name, b := range files {
		write(filepath.Join(stateDir, "keys", name), b, 0o600, agentUID, groupGID)
	}
	write(filepath.Join(etcDir, "root.json"), root, 0o644, 0, 0)
	conf := "hub=" + hubIP + "\ndns_bind_ip=" + labSelf.confDNS + "\ndns_advertised_ip=" + labSelf.confDNS + "\n"
	if labSelf.confProxy != "" {
		conf += "proxy_bind_ip=" + labSelf.confProxy + "\nproxy_advertised_ip=" + labSelf.confProxy + "\n"
	}
	write(filepath.Join(etcDir, "agent.conf"), []byte(conf), 0o644, 0, 0)
}

func lookupIDs(t testing.TB, userName, groupName string) (uid, gid int) {
	t.Helper()
	u, err := user.Lookup(userName)
	if err != nil {
		t.Fatalf("the account of the node is missing; scripts/proxy-lab.sh makes it: %v", err)
	}
	g, err := user.LookupGroup(groupName)
	if err != nil {
		t.Fatal(err)
	}
	uid, _ = strconv.Atoi(u.Uid)
	gid, _ = strconv.Atoi(g.Gid)
	return uid, gid
}

func systemctl(args ...string) (string, error) { return run("systemctl", args...) }

// stopNode stops every unit of the node, the agent first so that it does not start again what is
// being stopped.
func stopNode() {
	_, _ = systemctl("stop", unitAgent)
	_, _ = systemctl("stop", unitProxy, unitBlock, unitXrayCtl, unitDNS, unitXrayA, unitXrayB, unitUnbound, unitUnboundFree)
}

// startNode starts the node from a clean process state. The tables of dns, the sockets of proxy
// and the memory of every unit begin empty, so no case inherits the load of the one before it.
func startNode(t testing.TB) {
	t.Helper()
	stopNode()
	_, _ = systemctl("reset-failed")
	if _, err := systemctl("start", unitAgent, unitDNS, unitProxy, unitBlock, unitXrayCtl); err != nil {
		t.Fatalf("the node does not start: %v", err)
	}
}

func unitProp(unit, prop string) string {
	out, err := systemctl("show", "-p", prop, "--value", unit)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(out)
}

func active(unit string) bool { return unitProp(unit, "ActiveState") == "active" }

// cgroupUint reads a one-number file of a unit's cgroup; ok is false when the unit has no cgroup.
func cgroupFile(unit, file string) (string, bool) {
	cg := unitProp(unit, "ControlGroup")
	if cg == "" {
		return "", false
	}
	b, err := os.ReadFile("/sys/fs/cgroup" + cg + "/" + file)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

// statValue reads "key value" lines, as memory.stat and memory.events are written.
func statValue(text, key string) uint64 {
	for line := range strings.Lines(text) {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), " "); ok && k == key {
			n, _ := strconv.ParseUint(v, 10, 64)
			return n
		}
	}
	return 0
}

func memTotal() uint64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(b)) {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "MemTotal:" {
			n, _ := strconv.ParseUint(f[1], 10, 64)
			return n << 10
		}
	}
	return 0
}

// unitMemory is one unit's memory as 15.7 judges it.
type unitMemory struct {
	used uint64 // memory.current less inactive_file
	sock uint64 // memory.stat "sock"
}

func readMemory(unit string) (unitMemory, bool) {
	cur, ok := cgroupFile(unit, "memory.current")
	if !ok {
		return unitMemory{}, false
	}
	stat, ok := cgroupFile(unit, "memory.stat")
	if !ok {
		return unitMemory{}, false
	}
	n, _ := strconv.ParseUint(cur, 10, 64)
	if inactive := statValue(stat, "inactive_file"); inactive < n {
		n -= inactive
	}
	return unitMemory{used: n, sock: statValue(stat, "sock")}, true
}

// memWatch samples the units once a second while a case runs.
type memWatch struct {
	mu      sync.Mutex
	peak    map[string]uint64
	sock    map[string]uint64 // the peak of memory.stat "sock"
	seen    map[string]int
	restart map[string]string
	// limit and killed are read while a unit runs: a slot that a rebuild stopped has no cgroup left
	// to read when the case is judged.
	limit  map[string]uint64
	killed map[string]uint64
	series []memSample
	host   hostWatch // what tells the lab's load from the node's
	flood  bool      // the case sends a flood of its own: its packet drops are not judged
	once   sync.Once
	stop   chan struct{}
	done   chan struct{}
}

// memSample is the socket memory of the proxy and of the two Xray slots together at one second,
// the two figures that 5.4 sheds by.
type memSample struct {
	at              time.Time
	proxySock, xray uint64
	// The TCP memory of the whole host, and how often the kernel has said it is under pressure.
	tcpMem, pressures uint64
}

func watchMemory() *memWatch {
	w := &memWatch{peak: map[string]uint64{}, sock: map[string]uint64{}, seen: map[string]int{},
		restart: map[string]string{}, limit: map[string]uint64{}, killed: map[string]uint64{},
		stop: make(chan struct{}), done: make(chan struct{})}
	for _, u := range judgedUnits {
		w.restart[u.name] = unitProp(u.name, "NRestarts")
	}
	go func() {
		defer close(w.done)
		tick := time.NewTicker(time.Second)
		defer tick.Stop()
		for {
			w.sample()
			select {
			case <-w.stop:
				return
			case <-tick.C:
			}
		}
	}()
	return w
}

func (w *memWatch) sample() {
	s := memSample{at: time.Now()}
	for _, u := range judgedUnits {
		m, ok := readMemory(u.name)
		if !ok {
			continue
		}
		switch u.name {
		case unitProxy:
			s.proxySock = m.sock
		case unitXrayA, unitXrayB:
			s.xray += m.sock
		}
		maxText, _ := cgroupFile(u.name, "memory.max")
		maxB, _ := strconv.ParseUint(maxText, 10, 64)
		events, _ := cgroupFile(u.name, "memory.events")
		w.mu.Lock()
		if maxB != 0 {
			w.limit[u.name] = maxB
		}
		w.killed[u.name] = max(w.killed[u.name], statValue(events, "oom_kill"))
		w.seen[u.name]++
		w.peak[u.name] = max(w.peak[u.name], m.used)
		w.sock[u.name] = max(w.sock[u.name], m.sock)
		w.mu.Unlock()
	}
	if b, err := os.ReadFile("/proc/net/sockstat"); err == nil {
		s.tcpMem = tcpMemPages(string(b)) * uint64(os.Getpagesize())
	}
	s.pressures = procCounters("/proc/net/netstat", "TcpExt:")["TCPMemoryPressures"]
	w.mu.Lock()
	w.series = append(w.series, s)
	w.mu.Unlock()
	w.host.sample()
}

// end stops the sampling; judge calls it, and so does the cleanup of a case that stopped early.
func (w *memWatch) end() {
	w.once.Do(func() { close(w.stop) })
	<-w.done
}

// longestOver is the longest stretch during which value stayed above limit.
func (w *memWatch) longestOver(value func(memSample) uint64, limit uint64) time.Duration {
	w.mu.Lock()
	defer w.mu.Unlock()
	var longest time.Duration
	var since time.Time
	for _, s := range w.series {
		if value(s) <= limit {
			since = time.Time{}
			continue
		}
		if since.IsZero() {
			since = s.at
		}
		longest = max(longest, s.at.Sub(since)+time.Second)
	}
	return longest
}

// judge stops the watch and holds every unit to its packaged MemoryMax: the peak under 90% of it,
// no OOM kill and no restart. A node whose units lost their limits fails here and does not pass
// because nothing could be exceeded.
func (w *memWatch) judge(r *report) {
	w.end()
	judgeBacklog(r, w.host.report(r), w.flood)
	total := memTotal()
	for _, u := range judgedUnits {
		short := strings.TrimSuffix(strings.TrimPrefix(u.name, "ctrlz-"), ".service")
		w.mu.Lock()
		peak, seen, maxB, killed := w.peak[u.name], w.seen[u.name], w.limit[u.name], w.killed[u.name]
		w.mu.Unlock()
		if u.name == unitXrayB && seen == 0 {
			continue // the idle slot: no process unless a rebuild ran, and then it is judged
		}
		if u.name == unitXrayA && seen == 0 && active(unitXrayB) {
			continue
		}
		r.check(seen > 0, "%s was never seen running, so its memory was not judged", u.name)
		if seen == 0 {
			continue
		}
		want := u.max
		if want == 0 {
			want = total / 100 * 75
		}
		// systemd rounds a percentage to pages, so the bound is checked within 1%.
		r.check(maxB > want-want/100 && maxB < want+want/100, "%s runs with memory.max=%d, not the packaged %d (the unit's MemoryMax)", u.name, maxB, want)
		r.add("mem_"+short+"_mib", peak>>20)
		r.check(maxB == 0 || peak < maxB/10*9, "%s reached %d MiB of MemoryMax %d MiB", u.name, peak>>20, maxB>>20)
		r.check(killed == 0, "%s was killed for memory", u.name)
		r.check(unitProp(u.name, "NRestarts") == w.restart[u.name], "%s restarted during the case", u.name)
	}
}

// grantsStats reads the counters of dns as the operator does (p4b 4.3).
func grantsStats(t testing.TB) map[string]uint64 {
	t.Helper()
	m, err := readGrantsStats()
	if err != nil {
		t.Fatalf("grants-stats: %v", err)
	}
	return m
}

// readGrantsStats is grantsStats for a diagnostic, which ends no case.
func readGrantsStats() (map[string]uint64, error) {
	out, err := run(nodeBin, "grants-stats")
	if err != nil {
		return nil, err
	}
	m := map[string]uint64{}
	for line := range strings.Lines(out) {
		if f := strings.Fields(line); len(f) == 2 {
			if n, err := strconv.ParseUint(f[1], 10, 64); err == nil {
				m[f[0]] = n
			}
		}
	}
	return m, nil
}

// ssCount counts the TCP sockets of the host that ss selects.
func ssCount(filter ...string) int {
	out, err := run("ss", append([]string{"-Htn"}, filter...)...)
	if err != nil {
		return -1
	}
	n := 0
	for line := range strings.Lines(out) {
		if strings.TrimSpace(line) != "" {
			n++
		}
	}
	return n
}

// perPeer counts the established sockets of the host on one of the proxy's ports by the peer's
// address: what a source holds at the node.
func perPeer(port int) map[string]int {
	out, err := run("ss", "-Htn", "state", "established", fmt.Sprintf("( sport = :%d )", port))
	if err != nil {
		return nil
	}
	m := map[string]int{}
	for line := range strings.Lines(out) {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		peer := f[len(f)-1]
		if i := strings.LastIndexByte(peer, ':'); i > 0 {
			peer = strings.TrimPrefix(strings.Trim(peer[:i], "[]"), "::ffff:")
		}
		m[peer]++
	}
	return m
}

// conntrackCount counts the connection-tracking entries of the host for one destination.
func conntrackCount(dst string) (int, error) {
	out, err := run("conntrack", "-L", "-p", "tcp", "--orig-dst", dst)
	if err != nil {
		return 0, err
	}
	n := 0
	for line := range strings.Lines(out) {
		if strings.Contains(line, "dst="+dst) {
			n++
		}
	}
	return n, nil
}

// xrayPIDs are the main processes of the two slots: a change means a rebuild or a restart.
func xrayPIDs() string { return unitProp(unitXrayA, "MainPID") + "," + unitProp(unitXrayB, "MainPID") }
