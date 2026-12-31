//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bufio"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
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
)

// The normal tenant of 15.7: one account with 200 open connections, one download, a new connection
// a second and 50 DNS queries a second over two kept DoT connections, half of them names it never
// asked. It runs as a process of its own above the load's nice value, so that a starved client is
// not read as a slow node, and answers its parent over its standard input and output.

const (
	envRole   = "CTRLZ_LAB_ROLE"
	envZoneCA = "CTRLZ_LAB_ZONE_CA"

	tenantConns = 200
	tenantNames = 20
	tenantQPS   = 50
	// slowAnswer is the line over which an answer is counted as slow: the added part of the DNS
	// line of 15.7.
	slowAnswer = 50 * time.Millisecond
)

// tenantReport is what one window of the tenant measured.
type tenantReport struct {
	Seconds   float64 `json:"seconds"`
	DNSSent   int     `json:"dns_sent"`
	DNSOK     int     `json:"dns_ok"`
	DNSFailed int     `json:"dns_failed"`
	DNSP50us  int64   `json:"dns_p50_us"`
	DNSP99us  int64   `json:"dns_p99_us"`
	// The two halves of the queries apart: a Redirect that dns answers by itself, and a name never
	// asked, which waits for the lab's own resolver.
	RedirP99us int64 `json:"redirect_p99_us"`
	MissP99us  int64 `json:"miss_p99_us"`
	// The control: queries of the same minute sent straight to the lab's resolver, past the node.
	// They share the client, the router, the far side and the processors, and nothing of the node.
	CtlSent  int   `json:"ctl_sent"`
	CtlOK    int   `json:"ctl_ok"`
	CtlP99us int64 `json:"ctl_p99_us"`
	// The answers that took over slowAnswer, and the first and the last second of the window in
	// which one of them was asked: a case's phases are told apart by them.
	Slow       int     `json:"slow"`
	SlowFrom   float64 `json:"slow_from_s"`
	SlowTo     float64 `json:"slow_to_s"`
	Held       int     `json:"held"`
	Closed     int     `json:"closed"`
	NewTried   int     `json:"new_tried"`
	NewFailed  int     `json:"new_failed"`
	DLBytes    int64   `json:"dl_bytes"`
	DLMaxGapMS int64   `json:"dl_max_gap_ms"`
	DLClosed   bool    `json:"dl_closed"`
}

func tenantName(i int) string { return fmt.Sprintf("t%d.l1.site.lab", i%tenantNames) }

type tenantState struct {
	mu     sync.Mutex
	from   time.Time
	window int // bumped by mark: a late result of an earlier window is dropped
	rep    tenantReport
	dns    latencies
	redir  latencies
	miss   latencies
	ctl    latencies
	lastDL time.Time
	set    *heldSet

	dots      [2]*dot
	redialing [2]bool
}

// heldSet is what the tenant keeps open. A fault that ends connections by design is followed by a
// reopen, and what ends in the old set then counts for nobody.
type heldSet struct {
	conns  []net.Conn
	dl     net.Conn
	closed atomic.Int64 // of conns
	dlGone atomic.Bool
}

// keepEvery is how often the tenant says a byte on each held connection: the fault cases run longer
// than the idle limit of the proxy and of Xray (600 s), as a client with a kept connection does.
const keepEvery = time.Minute

// runTenant is the tenant process.
func runTenant() error {
	roots := x509.NewCertPool()
	b, err := os.ReadFile(os.Getenv(envZoneCA))
	if err != nil || !roots.AppendCertsFromPEM(b) {
		return fmt.Errorf("the zone CA: %v", err)
	}
	d, err := newNSDialer(nsClient, 32)
	if err != nil {
		return err
	}
	s := &tenantState{}
	for i := range s.dots {
		if s.dots[i], err = dialDoT(d, tenantSrc, tenantEP, roots); err != nil {
			return fmt.Errorf("DoT: %w", err)
		}
	}
	for i := range tenantNames {
		ip, _, err := s.dots[0].ask(tenantName(i), 10*time.Second)
		if err != nil || ip.String() != proxyIP {
			return fmt.Errorf("the Redirect of %s is answered %v, %v", tenantName(i), ip, err)
		}
	}
	s.from, s.lastDL = time.Now(), time.Now()
	set, err := s.open(d)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.set = set
	s.mu.Unlock()
	go s.keep()
	go s.askForever(d, roots)
	go s.controlForever(d)
	go s.openForever(d)

	fmt.Println("ready")
	in := bufio.NewScanner(os.Stdin)
	var closedAtMark int64
	for in.Scan() {
		switch in.Text() {
		case "mark":
			s.mu.Lock()
			s.window++
			s.from, s.lastDL = time.Now(), time.Now()
			s.rep = tenantReport{}
			s.dns, s.redir, s.miss, s.ctl = latencies{}, latencies{}, latencies{}, latencies{}
			closedAtMark = s.set.closed.Load()
			s.mu.Unlock()
			fmt.Println("ok")
		case "reopen":
			s.mu.Lock()
			old := s.set
			s.mu.Unlock()
			old.close()
			set, err := s.open(d)
			if err != nil {
				fmt.Println("error: " + err.Error())
				continue
			}
			s.mu.Lock()
			s.set, closedAtMark = set, 0
			s.lastDL = time.Now()
			s.mu.Unlock()
			fmt.Println("ok")
		case "report":
			s.mu.Lock()
			window, from := s.window, s.from
			seconds := time.Since(from).Seconds()
			gap := time.Since(s.lastDL).Milliseconds()
			s.rep.DLMaxGapMS = max(s.rep.DLMaxGapMS, gap)
			s.mu.Unlock()
			// The questions of the window that are still out get their 5 s.
			time.Sleep(5500 * time.Millisecond)
			s.mu.Lock()
			if window != s.window {
				s.mu.Unlock()
				continue
			}
			r := s.rep
			r.Seconds = seconds
			r.DNSP50us, r.DNSP99us = s.dns.q(0.5).Microseconds(), s.dns.q(0.99).Microseconds()
			r.RedirP99us, r.MissP99us = s.redir.q(0.99).Microseconds(), s.miss.q(0.99).Microseconds()
			r.CtlP99us = s.ctl.q(0.99).Microseconds()
			r.Held = len(s.set.conns)
			r.Closed = int(s.set.closed.Load() - closedAtMark)
			r.DLClosed = s.set.dlGone.Load()
			s.mu.Unlock()
			out, err := json.Marshal(r)
			if err != nil {
				return err
			}
			fmt.Println(string(out))
		case "stop":
			return nil
		}
	}
	return in.Err()
}

// open opens the tenant's 200 held connections and its download.
func (s *tenantState) open(d *nsDialer) (*heldSet, error) {
	set := &heldSet{}
	var mu sync.Mutex
	var failed error
	parallel(tenantConns, 8, func(i int) {
		c, _, err := openProxied(d, tenantSrc, tenantName(i), cmdIdle, 10*time.Second)
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			failed = err
			return
		}
		set.conns = append(set.conns, c)
	})
	if failed != nil {
		set.close()
		return nil, fmt.Errorf("the held connections: %w", failed)
	}
	for _, c := range set.conns {
		go func() {
			var b [16]byte
			for {
				if _, err := c.Read(b[:]); err != nil {
					set.closed.Add(1)
					return
				}
			}
		}()
	}
	dl, _, err := openProxied(d, tenantSrc, tenantName(0), cmdPaced, 10*time.Second)
	if err != nil {
		set.close()
		return nil, fmt.Errorf("the download: %w", err)
	}
	set.dl = dl
	go s.download(set)
	return set, nil
}

func (h *heldSet) close() {
	closeAll(h.conns)
	if h.dl != nil {
		_ = h.dl.Close()
	}
}

func (s *tenantState) keep() {
	for range time.Tick(keepEvery) {
		s.mu.Lock()
		set := s.set
		s.mu.Unlock()
		for _, c := range set.conns {
			_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
			// Any byte but the one that asks the site to close.
			_, _ = c.Write([]byte{cmdIdle})
		}
	}
}

func (s *tenantState) download(set *heldSet) {
	b := make([]byte, 32<<10)
	for {
		n, err := set.dl.Read(b)
		if n > 0 {
			s.mu.Lock()
			// The first set is read before it is s.set; a replaced one counts no more.
			if s.set == set || s.set == nil {
				s.rep.DLBytes += int64(n)
				s.rep.DLMaxGapMS = max(s.rep.DLMaxGapMS, time.Since(s.lastDL).Milliseconds())
				s.lastDL = time.Now()
			}
			s.mu.Unlock()
		}
		if err != nil {
			set.dlGone.Store(true)
			return
		}
	}
}

// askForever keeps its two DoT connections, and dials one again once it has ended: a restart of
// dns ends both, and the question that found it out has already counted as not answered.
func (s *tenantState) askForever(d *nsDialer, roots *x509.CertPool) {
	tick := time.NewTicker(time.Second / tenantQPS)
	for seq := 0; ; seq++ {
		<-tick.C
		name, miss := tenantName(seq/2), seq%2 == 1
		if miss {
			// Never asked before: a miss that goes to the upstream.
			name = "n" + strconv.Itoa(seq) + "-" + strconv.Itoa(os.Getpid()) + ".other.lab"
		}
		i := (seq / 2) % 2
		s.mu.Lock()
		window, t := s.window, s.dots[i]
		s.rep.DNSSent++
		s.mu.Unlock()
		go func() {
			sent := time.Now()
			_, rtt, err := t.ask(name, 5*time.Second)
			if err != nil && t.dead() {
				s.redial(d, roots, i, t)
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if window != s.window {
				return
			}
			if err != nil {
				s.rep.DNSFailed++
				return
			}
			s.rep.DNSOK++
			s.dns.add(rtt)
			if miss {
				s.miss.add(rtt)
			} else {
				s.redir.add(rtt)
			}
			if rtt > slowAnswer {
				at := max(sent.Sub(s.from).Seconds(), 0)
				if s.rep.Slow == 0 || at < s.rep.SlowFrom {
					s.rep.SlowFrom = at
				}
				s.rep.Slow++
				s.rep.SlowTo = max(s.rep.SlowTo, at)
			}
		}()
	}
}

// controlForever asks the lab's resolver directly ten times a second, one socket a question. Where
// these are as slow as the tenant's queries of the same window, the delay is the lab's and not the
// node's.
func (s *tenantState) controlForever(d *nsDialer) {
	tick := time.NewTicker(time.Second / 10)
	for seq := 0; ; seq++ {
		<-tick.C
		s.mu.Lock()
		window := s.window
		s.rep.CtlSent++
		s.mu.Unlock()
		go func() {
			rtt, err := directAsk(d, "c"+strconv.Itoa(seq)+"-"+strconv.Itoa(os.Getpid())+".control.lab.")
			s.mu.Lock()
			defer s.mu.Unlock()
			if window != s.window || err != nil {
				return
			}
			s.rep.CtlOK++
			s.ctl.add(rtt)
		}()
	}
}

// directAsk is one query over UDP from the tenant's source to the resolver on the far side.
func directAsk(d *nsDialer, name string) (time.Duration, error) {
	c, err := d.udp(tenantSrc, resolverIP+":53")
	if err != nil {
		return 0, err
	}
	defer c.Close()
	q := new(dns.Msg).SetQuestion(name, dns.TypeA)
	_, rtt, err := (&dns.Client{Timeout: 5 * time.Second}).ExchangeWithConn(q, &dns.Conn{Conn: c})
	return rtt, err
}

func (s *tenantState) redial(d *nsDialer, roots *x509.CertPool, i int, old *dot) {
	s.mu.Lock()
	if s.dots[i] != old || s.redialing[i] {
		s.mu.Unlock()
		return
	}
	s.redialing[i] = true
	s.mu.Unlock()
	t, err := dialDoT(d, tenantSrc, tenantEP, roots)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.redialing[i] = false
	if err == nil {
		s.dots[i] = t
		old.close()
	}
}

func (s *tenantState) openForever(d *nsDialer) {
	tick := time.NewTicker(time.Second)
	for seq := 0; ; seq++ {
		<-tick.C
		s.mu.Lock()
		window := s.window
		s.mu.Unlock()
		go func() {
			c, _, err := openProxied(d, tenantSrc, tenantName(seq), cmdIdle, 5*time.Second)
			if err == nil {
				_ = c.Close()
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if window != s.window {
				return
			}
			s.rep.NewTried++
			if err != nil {
				s.rep.NewFailed++
			}
		}()
	}
}

// ---- the parent's side

type tenant struct {
	cmd *exec.Cmd
	in  io.WriteCloser
	out *bufio.Reader
}

func startTenant(t testing.TB, zoneCA string) *tenant {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	// Relative to the load's own nice value of 10, this is above it.
	cmd := exec.Command("nice", "-n", "-10", self)
	cmd.Env = append(os.Environ(), envRole+"=tenant", envZoneCA+"="+zoneCA)
	cmd.Stderr = os.Stderr
	in, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	tn := &tenant{cmd: cmd, in: in, out: bufio.NewReader(out)}
	t.Cleanup(tn.stop)
	if line := tn.line(t, 60*time.Second); line != "ready" {
		t.Fatalf("the normal tenant did not get going on an unloaded node: %q", line)
	}
	return tn
}

func (tn *tenant) line(t testing.TB, d time.Duration) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		s, err := tn.out.ReadString('\n')
		if err != nil {
			s = "the tenant process ended: " + err.Error()
		}
		got <- strings.TrimSpace(s)
	}()
	select {
	case s := <-got:
		return s
	case <-time.After(d):
		t.Fatal("the tenant process does not answer")
		return ""
	}
}

func (tn *tenant) mark(t testing.TB) {
	t.Helper()
	if _, err := io.WriteString(tn.in, "mark\n"); err != nil {
		t.Fatal(err)
	}
	if line := tn.line(t, 10*time.Second); line != "ok" {
		t.Fatalf("mark: %q", line)
	}
}

func (tn *tenant) report(t testing.TB) tenantReport {
	t.Helper()
	if _, err := io.WriteString(tn.in, "report\n"); err != nil {
		t.Fatal(err)
	}
	var r tenantReport
	line := tn.line(t, 30*time.Second)
	if err := json.Unmarshal([]byte(line), &r); err != nil {
		t.Fatalf("report: %q: %v", line, err)
	}
	return r
}

func (tn *tenant) stop() {
	if tn.cmd == nil {
		return
	}
	_, _ = io.WriteString(tn.in, "stop\n")
	_ = tn.in.Close()
	done := make(chan struct{})
	go func() { _ = tn.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		_ = tn.cmd.Process.Kill()
		<-done
	}
	tn.cmd = nil
}

// reopen has the tenant open its connections and its download anew, after a fault that ended them
// by design.
func (tn *tenant) reopen(t testing.TB) {
	t.Helper()
	if _, err := io.WriteString(tn.in, "reopen\n"); err != nil {
		t.Fatal(err)
	}
	if line := tn.line(t, time.Minute); line != "ok" {
		t.Fatalf("the normal tenant cannot open its connections again: %q", line)
	}
}

// judge holds one window of the tenant to its two lines of 15.7. baseline is the DNS p99 of the
// same part with no load.
func (p tenantReport) judge(r *report, baseline time.Duration) { p.judgeAs(r, "tenant_", baseline) }

// judgeAs is judge with the figures of a window under their own names, for a case with several.
func (p tenantReport) judgeAs(r *report, prefix string, baseline time.Duration) {
	p.judgeDNS(r, prefix, baseline)
	p.judgeConns(r, prefix)
}

// judgeDNS holds a window to the DNS line. prefix keeps the figures of a case's windows apart.
func (p tenantReport) judgeDNS(r *report, prefix string, baseline time.Duration) {
	p99 := time.Duration(p.DNSP99us) * time.Microsecond
	limit := max(3*baseline, baseline+50*time.Millisecond)
	r.add(prefix+"dns", fmt.Sprintf("%d/%d", p.DNSOK, p.DNSSent))
	r.add(prefix+"dns_p99", p99)
	r.add(prefix+"baseline_p99", baseline)
	ctl := time.Duration(p.CtlP99us) * time.Microsecond
	r.add(prefix+"redirect_p99", time.Duration(p.RedirP99us)*time.Microsecond)
	r.add(prefix+"miss_p99", time.Duration(p.MissP99us)*time.Microsecond)
	r.add(prefix+"past_node_dns", fmt.Sprintf("%d/%d", p.CtlOK, p.CtlSent))
	r.add(prefix+"past_node_p99", ctl)
	if p.Slow > 0 {
		r.add(prefix+"slow_answers", fmt.Sprintf("%d_from_%.0fs_to_%.0fs", p.Slow, p.SlowFrom, p.SlowTo))
	}
	if baseline > 0 {
		r.add(prefix+"p99_ratio", float64(p99)/float64(baseline))
	}
	// An empty window would pass every line below, so the traffic itself is required.
	r.check(p.DNSSent > 0 && float64(p.DNSSent) >= p.Seconds*tenantQPS/2,
		"%sthe normal tenant asked too little to be judged: %d queries in %.0f s", prefix, p.DNSSent, p.Seconds)
	r.check(p.DNSFailed == 0 && p.DNSOK > 0, "%sthe tenant's DNS line: %d of %d queries got no answer", prefix, p.DNSFailed, p.DNSSent)
	r.check(p99 <= limit, "%sthe tenant's DNS line: p99 %v over %v (baseline %v; queries past the node in the same window: p99 %v)",
		prefix, p99, limit, baseline, ctl)
}

// judgeConns holds a window to the connection line.
func (p tenantReport) judgeConns(r *report, prefix string) {
	r.add(prefix+"new_failed", fmt.Sprintf("%d/%d", p.NewFailed, p.NewTried))
	r.add(prefix+"closed", p.Closed)
	r.add(prefix+"dl_gap", time.Duration(p.DLMaxGapMS)*time.Millisecond)
	r.check(p.NewTried > 0 && p.DLBytes > 0, "%sthe normal tenant sent too little to be judged: %d new connections, %d bytes in %.0f s",
		prefix, p.NewTried, p.DLBytes, p.Seconds)
	r.check(p.Closed == 0, "%sthe tenant's connection line: %d of its %d open connections were closed", prefix, p.Closed, p.Held)
	r.check(p.NewFailed == 0, "%sthe tenant's connection line: %d of %d new connections did not open within 5 s", prefix, p.NewFailed, p.NewTried)
	r.check(!p.DLClosed && p.DLMaxGapMS < 5000, "%sthe tenant's connection line: the download stood still for %d ms (ended: %v)",
		prefix, p.DLMaxGapMS, p.DLClosed)
}
