//go:build unboundlab && linux

package querypath_test

// The count of the host while a flood of free misses runs (T-559): connection
// tracking, ports, TIME_WAIT and the free pools' connections. A count taken after the
// flood has ended does not see them, since the sockets are gone by then.
//
// Judged only where a limit is stated: the free Unbound's outgoing range, notrack for
// it (SC 5.2a), the pools of 4 and 2 connections with 64 misses on one (SC 5.2a), and
// 16 connections and 200 TIME_WAIT toward an encrypted upstream (p4-nodes 11.6).
// The rest is printed.

import (
	"context"
	"fmt"
	"maps"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	agentunbound "github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

// ---- the upstreams' side of the free pools

// freeFloodName says that only a stranger's flood asks a name, so a connection that
// carries it is one of a free pool.
func freeFloodName(req *dns.Msg) bool {
	if len(req.Question) != 1 {
		return false
	}
	n := strings.ToLower(req.Question[0].Name)
	return strings.HasPrefix(n, "slow-f-") || strings.HasPrefix(n, "rnd-")
}

// freeSlowFan is slow names of the free flood's own, in turn with the fan-out's.
func freeSlowFan(i int) *dns.Msg {
	if i%2 == 0 {
		return q("slow-f-"+randomLabel()+".ctrlzlab", dns.TypeA)
	}
	return q(randomLabel()+".fan.ctrlzbad", dns.TypeA)
}

type labConn struct {
	port int
	conn any
}

// labPoolPeak is the most one upstream saw at once of the free flood's names.
// used is every connection that carried a query, conns the most of them at a time.
type labPoolPeak struct{ queries, conns, used, each, all, udp int }

type labPools struct {
	mu   sync.Mutex
	in   map[labConn]int
	seen map[labConn]bool // since the last take
	peak map[int]labPoolPeak
}

var labPool = &labPools{in: map[labConn]int{}, seen: map[labConn]bool{}, peak: map[int]labPoolPeak{}}

// answer is labUpstreamAnswer, counting a free flood's query while it is in flight.
// It is done before the reply is written, so the next query cannot be counted with it.
// It is done as well when ctx ends: a node that gives a DoH query up resets its stream,
// and a slow name is held for longer than the node waits for one of two upstreams.
func (p *labPools) answer(ctx context.Context, port int, conn any, req *dns.Msg) *dns.Msg {
	if !freeFloodName(req) {
		return labUpstreamAnswer(req)
	}
	k := labConn{port, conn}
	p.mu.Lock()
	p.in[k]++
	v := p.peak[port]
	if !p.seen[k] {
		p.seen[k] = true
		v.used++
	}
	conns, all := 0, 0
	for c, n := range p.in {
		if c.port == port {
			conns, all = conns+1, all+n
		}
	}
	v.queries, v.conns, v.each, v.all = v.queries+1, max(v.conns, conns), max(v.each, p.in[k]), max(v.all, all)
	p.peak[port] = v
	p.mu.Unlock()
	done := sync.OnceFunc(func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.in[k]--; p.in[k] == 0 {
			delete(p.in, k)
		}
	})
	defer done()
	defer context.AfterFunc(ctx, done)()
	return labUpstreamAnswer(req)
}

// overUDP counts a free flood's query that reached a plain upstream over UDP, which
// no free miss may (SC 11).
func (p *labPools) overUDP(port int, req *dns.Msg) {
	if !freeFloodName(req) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	v := p.peak[port]
	v.udp++
	p.peak[port] = v
}

// take is the peaks since the last take.
func (p *labPools) take() map[int]labPoolPeak {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.peak
	p.peak, p.seen = map[int]labPoolPeak{}, map[labConn]bool{}
	return out
}

// labPoolLimit is what one free pool may hold: conns connections, each misses on one
// and all on the pool. The flood here is of spoofed sources, which freepool.go holds to
// half of the pool, so these figures catch a raised cap or the loss of both bounds, not
// the loss of one: that is for the unit tests of the pool. The count is the upstream's,
// which hears late (DoH) or never (DoT, DoQ, TCP) that the node gave a call up, so the
// half itself cannot be judged here.
type labPoolLimit struct{ port, conns, each, all int }

var (
	dohPool   = labPoolLimit{port: labDoHPort, conns: 2, each: 64, all: 128}
	dotPool   = labPoolLimit{port: labDoTPort, conns: 2, each: 64, all: 128}
	doqPool   = labPoolLimit{port: labDoQPort, conns: 2, each: 64, all: 128}
	plainPool = labPoolLimit{port: labPlainPort, conns: 4, each: 64, all: 256}
)

// ---- the host's side

func portOf(addr string) int {
	_, p, _ := strings.Cut(addr, ":")
	n, _ := strconv.ParseInt(p, 16, 32)
	return int(n)
}

// socketRows is the rows of /proc/net/udp or tcp.
func socketRows(path string) (out [][]string) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	for _, line := range strings.Split(string(b), "\n")[1:] {
		if f := strings.Fields(line); len(f) > 9 {
			out = append(out, f)
		}
	}
	return out
}

// inodesOf is the sockets a process holds.
func inodesOf(pid int) map[string]bool {
	dir := "/proc/" + strconv.Itoa(pid) + "/fd"
	out := map[string]bool{}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if to, err := os.Readlink(dir + "/" + e.Name()); err == nil {
			if n, ok := strings.CutPrefix(to, "socket:["); ok {
				out[strings.TrimSuffix(n, "]")] = true
			}
		}
	}
	return out
}

// sampleHost raises each figure of peak to what the host holds now.
func (l *floodLab) sampleHost(peak map[string]int, table bool) {
	now := map[string]int{}
	if b, err := os.ReadFile("/proc/sys/net/netfilter/nf_conntrack_count"); err == nil {
		now["conntrack"], _ = strconv.Atoi(strings.TrimSpace(string(b)))
		now["conntrack_samples"] = peak["conntrack_samples"] + 1
	}
	if table {
		if out, err := exec.Command("conntrack", "-L").Output(); err == nil {
			now["conntrack_tables"] = peak["conntrack_tables"] + 1
			for _, line := range strings.Split(string(out), "\n") {
				if !strings.HasPrefix(line, "udp") {
					continue
				}
				// The first sport and dport of a line are the original direction.
				var sport, dport int
				for _, f := range strings.Fields(line) {
					if v, ok := strings.CutPrefix(f, "sport="); ok && sport == 0 {
						sport, _ = strconv.Atoi(v)
					}
					if v, ok := strings.CutPrefix(f, "dport="); ok && dport == 0 {
						dport, _ = strconv.Atoi(v)
					}
				}
				switch {
				case dport != 53:
				case sport >= agentunbound.FreePortLo && sport <= agentunbound.FreePortHi:
					now["conntrack_free_range"]++
				case sport >= agentunbound.IdentifiedPortLo && sport <= agentunbound.IdentifiedPortHi:
					now["conntrack_identified_range"]++
				}
			}
		}
	}
	free, id := inodesOf(l.free.cmd.Process.Pid), inodesOf(l.id.cmd.Process.Pid)
	for _, f := range socketRows("/proc/net/udp") {
		port := portOf(f[1])
		switch {
		case free[f[9]] && port != int(l.free.p.Listen.Port()):
			now["free_udp_ports"]++
			if port < agentunbound.FreePortLo || port > agentunbound.FreePortHi {
				now["free_udp_outside_range"]++
			}
		case id[f[9]] && port != int(l.id.p.Listen.Port()):
			now["identified_udp_ports"]++
		}
	}
	for _, f := range socketRows("/proc/net/tcp") {
		local, remote := portOf(f[1]), portOf(f[2])
		waiting := f[3] == "06"
		now["tcp_sockets"]++
		if waiting {
			now["time_wait"]++
			if local == 53 || remote == 53 {
				now["time_wait_53"]++
			}
		}
		for _, p := range []int{labDoHPort, labDoTPort, labPlainPort} {
			switch {
			case f[3] == "01" && remote == p:
				now[fmt.Sprintf("open_%d", p)]++
			case waiting && (local == p || remote == p):
				now[fmt.Sprintf("time_wait_%d", p)]++
			}
		}
	}
	for k, v := range now {
		peak[k] = max(peak[k], v)
	}
}

// counted is flood with the host counted beside it for as long as it runs. fan says
// that the free Unbound resolves the fan-out in this case, pools which upstreams the
// free misses go to.
func (l *floodLab) counted(name string, seen *labSeen, fan bool, flood func(context.Context, *sync.WaitGroup, *floodStats), pools ...labPoolLimit) func(context.Context, *sync.WaitGroup, *floodStats) {
	return func(ctx context.Context, wg *sync.WaitGroup, st *floodStats) {
		labPool.take()
		fanBefore, outBefore := seen.freeFan.Load(), seen.fanOutside.Load()
		flood(ctx, wg, st)
		wg.Add(1)
		go func() {
			defer wg.Done()
			peak := map[string]int{}
			tick := time.NewTicker(500 * time.Millisecond)
			defer tick.Stop()
			for i := 0; ; i++ {
				select {
				case <-ctx.Done():
					judgeHost(l.t, name, peak, labPool.take(), seen.freeFan.Load()-fanBefore, seen.fanOutside.Load()-outBefore, fan, pools)
					return
				case <-tick.C:
				}
				l.sampleHost(peak, i%4 == 1)
			}
		}()
	}
}

func judgeHost(t *testing.T, name string, peak map[string]int, got map[int]labPoolPeak, fanQueries, fanOutside int64, fan bool, pools []labPoolLimit) {
	var line strings.Builder
	for _, k := range slices.Sorted(maps.Keys(peak)) {
		fmt.Fprintf(&line, " %s=%d", k, peak[k])
	}
	t.Logf("FLOOD case=%s-during%s free_fan_queries=%d fan_queries_outside_range=%d", name, line.String(), fanQueries, fanOutside)
	if peak["conntrack_samples"] == 0 || peak["conntrack_tables"] == 0 {
		t.Errorf("case %s: the connection-tracking count was read %d times and its table %d times", name, peak["conntrack_samples"], peak["conntrack_tables"])
	}
	// Only strangers ask for the fan-out, so each of these came from the free Unbound. The
	// sockets sampled below live for less than a sample may see.
	if fanOutside != 0 {
		t.Errorf("case %s: the free Unbound sent %d questions of the fan-out from a port outside its outgoing range", name, fanOutside)
	}
	if peak["free_udp_outside_range"] != 0 {
		t.Errorf("case %s: %d UDP sockets of the free Unbound outside its outgoing range", name, peak["free_udp_outside_range"])
	}
	if peak["conntrack_free_range"] != 0 {
		t.Errorf("case %s: %d connection-tracking entries for queries of the free Unbound", name, peak["conntrack_free_range"])
	}
	if fan && (fanQueries == 0 || peak["conntrack_identified_range"] == 0) {
		t.Errorf("case %s: the free Unbound asked %d questions of the fan-out and the table held %d entries of the identified one, so the count proves nothing",
			name, fanQueries, peak["conntrack_identified_range"])
	}
	// Not the plain upstream's: an identified miss that gets a reply to another question asks
	// again on a TCP connection of its own (plain.go), so the forging case has many by design.
	for _, p := range []int{labDoHPort, labDoTPort} {
		open, waiting := peak[fmt.Sprintf("open_%d", p)], peak[fmt.Sprintf("time_wait_%d", p)]
		if open > 16 || waiting > 200 {
			t.Errorf("case %s: port %d had %d connections open and %d in TIME_WAIT", name, p, open, waiting)
		}
	}
	asked := 0
	for _, p := range pools {
		v := got[p.port]
		asked += v.queries
		t.Logf("FLOOD case=%s-pool port=%d free_queries=%d conns=%d conns_used=%d in_flight_on_one=%d in_flight=%d over_udp=%d", name, p.port, v.queries, v.conns, v.used, v.each, v.all, v.udp)
		// A pool that dialled for each query would use up the host's ports; one replaced
		// connection each is what a lost one costs.
		if v.used > 2*p.conns {
			t.Errorf("case %s: the free pool of port %d used %d connections for %d queries, want at most %d", name, p.port, v.used, v.queries, 2*p.conns)
		}
		if v.conns > p.conns || v.each > p.each || v.all > p.all || v.udp != 0 {
			t.Errorf("case %s: the free pool of port %d: %+v, want at most %d connections, %d misses on one, %d in all and none over UDP",
				name, p.port, v, p.conns, p.each, p.all)
		}
	}
	// A group may send all of them to one of its upstreams, so the sum is what counts.
	if len(pools) != 0 && asked == 0 {
		t.Errorf("case %s: no free query of the flood reached an upstream, so the count of its pools proves nothing", name)
	}
}
