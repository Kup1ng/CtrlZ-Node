//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bufio"
	"cmp"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"slices"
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
	// The control: one query for each never-asked name, sent at the same moment straight to the lab's
	// resolver, past the node. They share the client, the router, the far side and the processors,
	// and nothing of the node.
	CtlSent  int   `json:"ctl_sent"`
	CtlOK    int   `json:"ctl_ok"`
	CtlP99us int64 `json:"ctl_p99_us"`
	// The answers that took over slowAnswer, and the first and the last second of the window in
	// which one of them was asked: a case's phases are told apart by them.
	Slow      slowSpan `json:"slow"`
	SlowRedir slowSpan `json:"slow_redirect"`
	SlowMiss  slowSpan `json:"slow_miss"`
	// The seconds in which a query of either kind, or a control, was slow, for a case that sets them
	// beside what the node's memory did.
	SlowSecs []slowSecond `json:"slow_seconds"`
	// The first lossesKept queries that got no answer, the kept connections that were dialled again,
	// and, filled in by the parent when a query was lost, what the resolver received of the lost
	// names and what dns counted over the window.
	// The second control, where a case has started it: a kept TCP connection to an ordinary process
	// beside dns, asked echoRate times a second.
	EchoSent  int   `json:"echo_sent"`
	EchoOK    int   `json:"echo_ok"`
	EchoP99us int64 `json:"echo_p99_us"`

	Lost        []dnsLoss `json:"lost"`
	Redials     int       `json:"dot_redials"`
	Upstream    string    `json:"upstream"`
	NodeCounted string    `json:"node_counted"`
	// A new DoT connection a second and one Redirect on it, from the dial to the answer: what a
	// client that comes new meets. A figure only.
	DoTTried   int   `json:"dot_tried"`
	DoTFailed  int   `json:"dot_failed"`
	DoTP99us   int64 `json:"dot_p99_us"`
	Held       int   `json:"held"`
	Closed     int   `json:"closed"`
	NewTried   int   `json:"new_tried"`
	NewFailed  int   `json:"new_failed"`
	DLBytes    int64 `json:"dl_bytes"`
	DLMaxGapMS int64 `json:"dl_max_gap_ms"`
	DLClosed   bool  `json:"dl_closed"`
	// NoWorker are the tenant's dials of the window that found no worker of its dialer: the lab's
	// own fault, whatever they were counted as.
	NoWorker int64 `json:"no_worker"`
}

// slowSpan counts answers over slowAnswer and holds the first and the last second of the window in
// which one of them was asked.
type slowSpan struct {
	N    int     `json:"n"`
	From float64 `json:"from_s"`
	To   float64 `json:"to_s"`
}

func (s *slowSpan) add(at float64) {
	if s.N == 0 || at < s.From {
		s.From = at
	}
	s.N++
	s.To = max(s.To, at)
}

func (s slowSpan) String() string { return fmt.Sprintf("%d_from_%.0fs_to_%.0fs", s.N, s.From, s.To) }

// slowSecond is the worst of each kind among what was asked in one second of the clock.
type slowSecond struct {
	Unix    int64 `json:"unix"`
	RedirUs int64 `json:"redirect_us"`
	MissUs  int64 `json:"miss_us"`
	CtlUs   int64 `json:"ctl_us"`
	EchoUs  int64 `json:"echo_us"`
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
	echo   latencies
	newDoT latencies
	secs   map[int64]*slowSecond
	lastDL time.Time
	set    *heldSet

	dots      [2]*dot
	redialing [2]bool

	kernel kernelWatch
	// controls is what became of the control of each never-asked name of the window, by its number.
	controls map[int]string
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
	s := &tenantState{secs: map[int64]*slowSecond{}, controls: map[int]string{}}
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
	go s.kernel.run()
	go s.askForever(d, roots)
	go s.openForever(d)
	go s.dotForever(d, roots)

	fmt.Println("ready")
	in := bufio.NewScanner(os.Stdin)
	var closedAtMark, noWorkerAtMark int64
	for in.Scan() {
		cmd, arg, _ := strings.Cut(in.Text(), " ")
		switch cmd {
		case "echo":
			if err := s.startEcho(d, arg); err != nil {
				fmt.Println("error: " + err.Error())
				continue
			}
			fmt.Println("ok")
		case "mark":
			s.mu.Lock()
			s.window++
			s.from, s.lastDL = time.Now(), time.Now()
			s.rep = tenantReport{}
			s.dns, s.redir, s.miss, s.ctl, s.newDoT = latencies{}, latencies{}, latencies{}, latencies{}, latencies{}
			s.echo = latencies{}
			s.secs = map[int64]*slowSecond{}
			s.controls = map[int]string{}
			closedAtMark = s.set.closed.Load()
			noWorkerAtMark = d.noWorker.Load()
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
			r.CtlP99us, r.DoTP99us = s.ctl.q(0.99).Microseconds(), s.newDoT.q(0.99).Microseconds()
			r.EchoP99us = s.echo.q(0.99).Microseconds()
			for _, sec := range s.secs {
				if max(sec.RedirUs, sec.MissUs, sec.CtlUs, sec.EchoUs) > slowAnswer.Microseconds() {
					r.SlowSecs = append(r.SlowSecs, *sec)
				}
			}
			slices.SortFunc(r.SlowSecs, func(a, b slowSecond) int { return cmp.Compare(a.Unix, b.Unix) })
			r.Lost = slices.Clone(r.Lost)
			for i := range r.Lost {
				l := &r.Lost[i]
				if l.Miss {
					l.Control = cmp.Or(s.controls[l.Seq], "still out")
				}
				sent := time.UnixMilli(l.UnixMs)
				l.Kernel = s.kernel.around(sent, sent.Add(time.Duration(l.TookMs)*time.Millisecond))
			}
			r.Held = len(s.set.conns)
			r.Closed = int(s.set.closed.Load() - closedAtMark)
			r.DLClosed = s.set.dlGone.Load()
			r.NoWorker = d.noWorker.Load() - noWorkerAtMark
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

// secondOf is the entry of the second in which sent lies. The caller holds s.mu.
func (s *tenantState) secondOf(sent time.Time) *slowSecond {
	sec := s.secs[sent.Unix()]
	if sec == nil {
		sec = &slowSecond{Unix: sent.Unix()}
		s.secs[sent.Unix()] = sec
	}
	return sec
}

// askForever keeps its two DoT connections, and dials one again once it has ended: a restart of
// dns ends both, and the question that found it out has already counted as not answered. With each
// never-asked name it sends the control of that moment.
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
		if miss {
			go s.control(d, seq)
		}
		go func() {
			sent := time.Now()
			_, rtt, err := t.ask(name, 5*time.Second)
			took := time.Since(sent)
			var why string
			if err != nil {
				why = err.Error()
				if end := t.ended(); end != nil {
					why += " (the connection ended: " + end.Error() + ")"
					s.redial(d, roots, i, t)
				}
			}
			s.mu.Lock()
			defer s.mu.Unlock()
			if window != s.window {
				return
			}
			if err != nil {
				s.rep.DNSFailed++
				if len(s.rep.Lost) < lossesKept {
					s.rep.Lost = append(s.rep.Lost, dnsLoss{UnixMs: sent.UnixMilli(), AtS: sent.Sub(s.from).Seconds(),
						Name: name, Miss: miss, Seq: seq, Conn: i, TookMs: took.Milliseconds(), Err: why, Control: "none"})
				}
				return
			}
			s.rep.DNSOK++
			s.dns.add(rtt)
			sec, half := s.secondOf(sent), &s.rep.SlowRedir
			if miss {
				s.miss.add(rtt)
				sec.MissUs, half = max(sec.MissUs, rtt.Microseconds()), &s.rep.SlowMiss
			} else {
				s.redir.add(rtt)
				sec.RedirUs = max(sec.RedirUs, rtt.Microseconds())
			}
			if rtt > slowAnswer {
				at := max(sent.Sub(s.from).Seconds(), 0)
				s.rep.Slow.add(at)
				half.add(at)
			}
		}()
	}
}

// control asks the lab's resolver directly, one socket a question. Where these are as slow as the
// tenant's misses of the same window, the delay is the lab's and not the node's.
func (s *tenantState) control(d *nsDialer, seq int) {
	s.mu.Lock()
	window := s.window
	s.mu.Unlock()
	sent := time.Now()
	rtt, err := directAsk(d, "c"+strconv.Itoa(seq)+"-"+strconv.Itoa(os.Getpid())+".control.lab.")
	s.mu.Lock()
	defer s.mu.Unlock()
	if window != s.window {
		return
	}
	// Counted when it has ended: the report takes its figures while later ones are still out, and
	// those must not read as lost.
	s.rep.CtlSent++
	if err != nil {
		s.controls[seq] = "unanswered: " + err.Error()
		return
	}
	s.controls[seq] = "answered in " + rtt.String()
	s.rep.CtlOK++
	s.ctl.add(rtt)
	sec := s.secondOf(sent)
	sec.CtlUs = max(sec.CtlUs, rtt.Microseconds())
}

// dotForever opens a DoT connection of its own each second, asks one Redirect on it and closes it.
func (s *tenantState) dotForever(d *nsDialer, roots *x509.CertPool) {
	tick := time.NewTicker(time.Second)
	for seq := 0; ; seq++ {
		<-tick.C
		s.mu.Lock()
		window := s.window
		s.mu.Unlock()
		go func() {
			start := time.Now()
			t, err := dialDoT(d, tenantSrc, tenantEP, roots)
			if err == nil {
				_, _, err = t.ask(tenantName(seq), 5*time.Second)
				t.close()
			}
			took := time.Since(start)
			s.mu.Lock()
			defer s.mu.Unlock()
			if window != s.window {
				return
			}
			s.rep.DoTTried++
			if err != nil {
				s.rep.DoTFailed++
				return
			}
			s.newDoT.add(took)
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
		s.rep.Redials++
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
	// resolver is asked for the lost names, and counted is dns's grants-stats at the mark. Both
	// serve the account of a lost query only.
	resolver *labResolver
	counted  map[string]uint64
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
	// A dns that is not up has no figures, and then none are compared.
	tn.counted, _ = readGrantsStats()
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
	if r.DNSFailed > 0 {
		if now, err := readGrantsStats(); err == nil && tn.counted != nil {
			r.NodeCounted = countersRose(tn.counted, now)
		}
		var got []string
		for _, l := range r.Lost {
			if l.Miss && tn.resolver != nil {
				got = append(got, fmt.Sprintf("%s %d times", l.Name, tn.resolver.ask(t, "count "+l.Name+".").Count))
			}
		}
		r.Upstream = strings.Join(got, ", ")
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

// judgeDNS holds a window to the DNS line (dnsHalves.judge says by which rule each part). prefix
// keeps the figures of a case's windows apart.
func (p tenantReport) judgeDNS(r *report, prefix string, baseline time.Duration) {
	for _, broken := range p.countDNS(r, prefix, baseline) {
		r.check(false, "%sthe tenant's DNS line: %s (baseline %v)", prefix, broken, baseline)
	}
}

// countDNS prints a window's DNS figures and holds it to what no speed of the machine changes: it
// asked enough, and every query was answered. What the window breaks of the line on latency it
// returns and does not judge, for the one window that a runner only prints (15.7).
func (p tenantReport) countDNS(r *report, prefix string, baseline time.Duration) []string {
	us := func(v int64) time.Duration { return time.Duration(v) * time.Microsecond }
	h := dnsHalves{All: us(p.DNSP99us), Redirect: us(p.RedirP99us), Miss: us(p.MissP99us), Past: us(p.CtlP99us),
		PastSent: p.CtlSent, PastOK: p.CtlOK}
	limit := max(3*baseline, baseline+slowAnswer)
	r.add(prefix+"dns", fmt.Sprintf("%d/%d", p.DNSOK, p.DNSSent))
	r.add(prefix+"dns_p99", h.All)
	r.add(prefix+"baseline_p99", baseline)
	r.add(prefix+"redirect_p99", h.Redirect)
	r.add(prefix+"miss_p99", h.Miss)
	r.add(prefix+"past_node_dns", fmt.Sprintf("%d/%d", p.CtlOK, p.CtlSent))
	r.add(prefix+"past_node_p99", h.Past)
	r.add(prefix+"miss_over_past_node", h.Miss-h.Past)
	r.add(prefix+"new_dot_p99", us(p.DoTP99us))
	r.add(prefix+"new_dot_failed", fmt.Sprintf("%d/%d", p.DoTFailed, p.DoTTried))
	r.add(prefix+"dot_redials", p.Redials)
	if p.EchoSent > 0 {
		r.add(prefix+"echo", fmt.Sprintf("%d/%d", p.EchoOK, p.EchoSent))
		r.add(prefix+"echo_p99", us(p.EchoP99us))
	}
	if p.Slow.N > 0 {
		r.add(prefix+"slow_answers", p.Slow)
		r.add(prefix+"slow_redirect", p.SlowRedir)
		r.add(prefix+"slow_miss", p.SlowMiss)
	}
	if baseline > 0 {
		r.add(prefix+"p99_ratio", float64(h.All)/float64(baseline))
	}
	// An empty window would pass every line below, so the traffic itself is required.
	r.check(p.DNSSent > 0 && float64(p.DNSSent) >= p.Seconds*tenantQPS/2,
		"%sthe normal tenant asked too little to be judged: %d queries in %.0f s", prefix, p.DNSSent, p.Seconds)
	r.check(p.DNSFailed == 0 && p.DNSOK > 0, "%sthe tenant's DNS line: %d of %d queries got no answer%s",
		prefix, p.DNSFailed, p.DNSSent, p.lostText())
	r.check(p.NoWorker == 0, "%sthe lab's own fault: %d of the tenant's dials found no worker of its dialer in their time", prefix, p.NoWorker)
	return h.judge(limit)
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
