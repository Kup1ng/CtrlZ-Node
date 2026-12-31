//go:build linux && ctrlz_xraylab

package proxylab

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What the lab records of the fill of the case grants, to say what its slow answers wait for. Run 4
// had 84 of them in the 41 s of the fill and none after it, and its log could not tell a dns that was
// busy (collections, a queue of its own) from a dns that waited for a processor. Nothing here is
// judged, and neither the fill rate nor the bounds of 15.7 depend on it.

// ---- the second control

// The echo is an ordinary process beside dns: priority 0, in a unit of its own, and it does nothing
// but send back what it is sent. The lab's resolver cannot show a wait for a processor, since it runs
// at a real-time priority. Where the echo is as slow as dns in the same seconds, the machine had no
// processor free for an ordinary process; where it is fast, the wait is inside dns.
const (
	echoUnit = "proxylab-echo.service"
	echoAddr = "11.90.0.1:7007" // the host's end of its link to the router
	echoRate = tenantQPS
)

// runEcho is the echo process.
func runEcho() error {
	ln, err := net.Listen("tcp4", echoAddr)
	if err != nil {
		return err
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			return err
		}
		go func() {
			defer c.Close()
			_, _ = io.Copy(c, c)
		}()
	}
}

// startEcho starts the echo and has the tenant ask it, over the path its queries take.
func (k *kase) startEcho() {
	t := k.t
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := run("systemd-run", "--unit="+echoUnit, "--quiet", "--collect", "--setenv="+envRole+"=echo", self); err != nil {
		t.Fatalf("the echo: %v", err)
	}
	t.Cleanup(func() { _, _ = systemctl("stop", echoUnit) })
	if !eventually(10*time.Second, 100*time.Millisecond, func() bool { return ssListening(echoAddr) }) {
		t.Fatal("the echo does not listen")
	}
	k.tn.echo(t, echoAddr)
}

func (tn *tenant) echo(t testing.TB, addr string) {
	t.Helper()
	if _, err := io.WriteString(tn.in, "echo "+addr+"\n"); err != nil {
		t.Fatal(err)
	}
	if line := tn.line(t, 20*time.Second); line != "ok" {
		t.Fatalf("echo: %q", line)
	}
}

// startEcho keeps one connection to the echo and sends the time of each ask, which comes back as it
// was.
func (s *tenantState) startEcho(d *nsDialer, addr string) error {
	c, err := d.dial(tenantSrc, addr, 10*time.Second)
	if err != nil {
		return err
	}
	go func() {
		var b [8]byte
		for {
			if _, err := io.ReadFull(c, b[:]); err != nil {
				return
			}
			sent := time.Unix(0, int64(binary.BigEndian.Uint64(b[:])))
			rtt := time.Since(sent)
			s.mu.Lock()
			if !sent.Before(s.from) {
				s.rep.EchoOK++
				s.echo.add(rtt)
				sec := s.secondOf(sent)
				sec.EchoUs = max(sec.EchoUs, rtt.Microseconds())
			}
			s.mu.Unlock()
		}
	}()
	go func() {
		for tick := time.NewTicker(time.Second / echoRate); ; <-tick.C {
			s.mu.Lock()
			s.rep.EchoSent++
			s.mu.Unlock()
			if _, err := c.Write(binary.BigEndian.AppendUint64(nil, uint64(time.Now().UnixNano()))); err != nil {
				return
			}
		}
	}()
	return nil
}

// ---- the fill, second by second

type fillSample struct {
	at       time.Time
	dnsUsec  uint64 // processor time of the unit of dns
	dnsWait  uint64 // ns its threads stood ready to run with no processor
	busy     uint64 // ticks of every processor
	memMiB   uint64
	putOK    uint64
	skipped  uint64 // Puts whose A record was not fetched ahead, the 64 places taken
	upstream int    // queries the lab's resolver received in its window so far
}

type fillTrace struct {
	quit    chan struct{}
	done    chan struct{}
	samples []fillSample
}

// traceFill samples dns and the machine once a second until stop.
func (k *kase) traceFill() *fillTrace {
	f := &fillTrace{quit: make(chan struct{}), done: make(chan struct{})}
	pid := unitProp(unitDNS, "MainPID")
	cg := unitProp(unitDNS, "ControlGroup")
	go func() {
		defer close(f.done)
		for tick := time.NewTicker(time.Second); ; {
			s := fillSample{at: time.Now(), busy: busyTicks(), dnsWait: runWait(pid)}
			if b, err := os.ReadFile("/sys/fs/cgroup" + cg + "/cpu.stat"); err == nil {
				s.dnsUsec = statValue(string(b), "usage_usec")
			}
			if m, ok := readMemory(unitDNS); ok {
				s.memMiB = m.used >> 20
			}
			if st, err := readGrantsStats(); err == nil {
				s.putOK, s.skipped = st["put_ok"], st["warm_skipped"]
			}
			s.upstream = k.lab.far.resolver.peek()
			f.samples = append(f.samples, s)
			select {
			case <-f.quit:
				return
			case <-tick.C:
			}
		}
	}()
	return f
}

func (f *fillTrace) stop() {
	close(f.quit)
	<-f.done
}

// runWait is how long the threads of a process stood ready to run, in ns.
func runWait(pid string) (total uint64) {
	files, _ := filepath.Glob("/proc/" + pid + "/task/*/schedstat")
	for _, name := range files {
		b, err := os.ReadFile(name)
		if err != nil {
			continue
		}
		if f := strings.Fields(string(b)); len(f) > 1 {
			v, _ := strconv.ParseUint(f[1], 10, 64)
			total += v
		}
	}
	return total
}

// peek is the resolver's count of queries, for a diagnostic, which ends no case: -1 when it does not
// answer.
func (r *labResolver) peek() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := io.WriteString(r.in, "stats\n"); err != nil {
		return -1
	}
	line, err := r.out.ReadString('\n')
	var st resolverStats
	if err != nil || json.Unmarshal([]byte(line), &st) != nil {
		return -1
	}
	return st.Queries
}

// say prints a line for each second of the fill: what dns used and what it did, and beside it the
// worst of the tenant's answers asked in that second, "-" where none was over 50 ms.
func (f *fillTrace) say(t testing.TB, slow []slowSecond) {
	bySecond := map[int64]slowSecond{}
	for _, s := range slow {
		bySecond[s.Unix] = s
	}
	ms := func(us int64) string {
		if us <= slowAnswer.Microseconds() {
			return "-"
		}
		return (time.Duration(us) * time.Microsecond).Round(time.Millisecond).String()
	}
	var b strings.Builder
	for i := 1; i < len(f.samples) && i <= 180; i++ {
		p, s := f.samples[i-1], f.samples[i]
		secs := s.at.Sub(p.at).Seconds()
		if secs <= 0 {
			continue
		}
		rise := func(a, b uint64) float64 { return float64(max(b, a)-a) / secs }
		worst := bySecond[p.at.Unix()]
		fmt.Fprintf(&b, "\n  %s +%2ds dns_cores=%.2f dns_waiting=%.2f host_busy=%.2f dns_mib=%d puts/s=%.0f warm_skipped/s=%.0f resolver/s=%d"+
			" | redirect=%s miss=%s echo=%s control=%s",
			p.at.UTC().Format("15:04:05"), i-1, rise(p.dnsUsec, s.dnsUsec)/1e6, rise(p.dnsWait, s.dnsWait)/1e9, rise(p.busy, s.busy)/100,
			s.memMiB, rise(p.putOK, s.putOK), rise(p.skipped, s.skipped), int(float64(max(s.upstream-p.upstream, 0))/secs),
			ms(worst.RedirUs), ms(worst.MissUs), ms(worst.EchoUs), ms(worst.CtlUs))
	}
	t.Logf("the fill, second by second:%s", b.String())
}
