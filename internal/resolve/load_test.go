//go:build loadtest

package resolve

// The load test of T-551: the DoH and DoT upstream clients driven on loopback at
// rising rates, against servers that allow 100 queries in flight on a connection
// and answer after 0, 20 or 60 ms; and the CPU a Plain query to a real Unbound
// costs (D52). scripts/upstream-load.sh runs both, on a GitHub runner.
//
//	go test -tags loadtest -run TestUpstreamLoad -v -timeout 20m ./internal/resolve/
//
// It is behind a build tag because it takes minutes. Up to judgedRate it fails on
// its limits; above, it only records. 4,000 a second is the share of a node's
// 20,000 peak that is assumed to miss the cache and go upstream.
//
// The judged rates are driven twice: with no account on the queries, and with one,
// which is what every identified lookup of a node carries and what the streams are
// shared by (gate.go).
//
// What a runner can and cannot show: the client and the server share its CPU, so
// the figures bound the client's own cost and prove how it behaves with its pool,
// its streams and a server's round trip. They are not the capacity of a node on
// the owner's servers, which T-412 measures there.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

const (
	// judgedRate is the highest rate the limits apply to.
	judgedRate = 4000
	// judgedWindows windows are driven at each judged rate, and the p99 judged is
	// their median: one pause of a shared runner is not a verdict. With an account
	// on the queries the errors are judged the same way, window by window: after a
	// pause the generator sends what it owes at once, and one account is refused
	// past half of the streams and its share, where queries with no account wait.
	judgedWindows = 3
	// slack is what p99 may be above the server's own delay.
	slack = 50 * time.Millisecond
	// serverStreams is the queries in flight both servers allow on a connection.
	serverStreams = 100
	// maxInFlight bounds the generator so a stalled upstream cannot grow the
	// process without limit. A query that would exceed it is counted as dropped,
	// which is itself a finding: the upstream was not keeping up.
	maxInFlight = 20000
)

type loadResult struct {
	sent, ok, errs, dropped int
	p50, p99                time.Duration
	errKinds                map[string]int
}

// drive sends queries at a fixed open-loop rate for d. Open-loop matters: a
// closed loop slows down when the upstream does, which hides exactly the
// queueing a bounded pool can cause.
func drive(who context.Context, u Exchanger, timeout time.Duration, rate int, d time.Duration) loadResult {
	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		lat      = make([]time.Duration, 0, rate*int(d/time.Second)+1)
		inflight atomic.Int64
		res      = loadResult{errKinds: map[string]int{}}
	)
	// A ticker per query is too coarse at these rates, so dispatch in 2 ms batches
	// sized to hit the rate.
	const batch = 2 * time.Millisecond
	perBatch := float64(rate) * batch.Seconds()
	var carry float64
	start := time.Now()
	for next := start; time.Since(start) < d; next = next.Add(batch) {
		carry += perBatch
		n := int(carry)
		carry -= float64(n)
		for range n {
			if inflight.Load() >= maxInFlight {
				res.dropped++
				continue
			}
			res.sent++
			inflight.Add(1)
			wg.Add(1)
			go func() {
				defer wg.Done()
				defer inflight.Add(-1)
				ctx, cancel := context.WithTimeout(who, timeout)
				defer cancel()
				t0 := time.Now()
				resp, err := u.Exchange(ctx, query("load.example.com"))
				l := time.Since(t0)
				mu.Lock()
				defer mu.Unlock()
				if err != nil || len(resp.Answer) != 1 {
					res.errs++
					res.errKinds[errKind(err, resp)]++
					return
				}
				res.ok++
				lat = append(lat, l)
			}()
		}
		if s := time.Until(next.Add(batch)); s > 0 {
			time.Sleep(s)
		}
	}
	wg.Wait()
	slices.Sort(lat)
	if len(lat) > 0 {
		res.p50 = lat[len(lat)/2]
		res.p99 = lat[len(lat)*99/100]
	}
	return res
}

func envInt(name string, def int) int {
	if v, err := strconv.Atoi(os.Getenv(name)); err == nil && v > 0 {
		return v
	}
	return def
}

// Mutations caught: a client that dials beyond its pool or dials again after the
// warm-up (dnsproxy's DoT client makes thousands of handshakes and, under a
// storm, refused connections; net/http without the dialer's own bound gives a
// DoH upstream as many connections as queries), one that fails a query instead
// of waiting for a stream, one that serialises queries on a connection (p99
// goes past the limit at the first delayed rate), and a share of the streams that
// binds one busy account while the upstream is idle (at 60 ms and 2,000 a second
// about half of the marked queries are refused).
func TestUpstreamLoad(t *testing.T) {
	window := time.Duration(envInt("CTRLZ_LOAD_SECONDS", 3)) * time.Second
	// CTRLZ_LOAD_MAX and CTRLZ_LOAD_KIND cut a run short by hand; the job sets
	// neither.
	highest := envInt("CTRLZ_LOAD_MAX", 20000)
	rates := []int{500, 1000, 2000, 4000, 8000, 12000, 16000, 20000}
	only := os.Getenv("CTRLZ_LOAD_KIND")
	// One tenant with one Endpoint behind a router that sends no cookie: the mark that
	// the shares of an account are tightest for.
	marks := []struct {
		name string
		ctx  context.Context
	}{
		{"none", context.Background()},
		{"one", account.WithSource(account.With(context.Background(), account.ID{1}),
			account.Source{Endpoint: [16]byte{1}, Unverified: true})},
	}

	cert, pool := testCert(t)
	// 0 ms is the loopback floor. 20 and 60 ms stand for a near and a far
	// upstream: queries in flight are rate times delay, which is what meets a
	// pool's streams.
	for _, delay := range []time.Duration{0, 20 * time.Millisecond, 60 * time.Millisecond} {
		for _, kind := range []string{"doh", "dot"} {
			if only != "" && only != kind {
				continue
			}
			t.Run(fmt.Sprintf("%s/%s", kind, delay), func(t *testing.T) {
				var at netip.AddrPort
				var hits *counter
				var open *atomic.Int64
				cfg := Config{BootstrapIP: loopback, RootCAs: pool, Timeout: 5 * time.Second}
				poolSize := int64(dohMaxConns)
				// What all the judged windows together may dial. A DoT connection is kept, so
				// one pool's worth is all there can be. For DoH, net/http dials when a burst
				// has more in flight than the connection carries and closes the connection
				// again if a stream came free first (http2 addConnIfNeeded): 4,000 a second at
				// 20 ms holds 80 of 100 streams, so a pause of the runner is such a burst. It
				// shows in a window or two; a pool that is churned shows in most of them.
				freshMost, dialledMost := 3*poolSize, len(rates)
				if kind == "doh" {
					a, srv := startDoHStreams(t, cert, delay, serverStreams)
					at, hits, open, cfg.Kind = a, &srv.hits, &srv.open, commonv1.UpstreamKind_UPSTREAM_KIND_DOH
				} else {
					a, srv := startPipeDoT(t, cert, pipeDoTOptions{delay: delay, perConn: serverStreams})
					at, hits, open, cfg.Kind = a, &srv.hits, &srv.open, commonv1.UpstreamKind_UPSTREAM_KIND_DOT
					poolSize = dotMaxConns
					freshMost, dialledMost = poolSize, math.MaxInt
				}
				cfg.Address = hostport(at, testHost)
				u, err := NewUpstream(cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { _ = u.Close() })

				warm := drive(marks[0].ctx, u, cfg.Timeout, min(judgedRate, highest), 2*time.Second)
				report(kind, delay, "warm", marks[0].name, min(judgedRate, highest), 2*time.Second, warm, hits.conns.Load(), open.Load())
				warmShakes := hits.conns.Load()
				dialled := 0 // judged windows that made a connection

				for _, rate := range rates {
					if rate > highest {
						break
					}
					for _, mark := range marks {
						// Above the judged rates one run is enough to record.
						if mark.name != "none" && rate > judgedRate {
							continue
						}
						windows := 1
						if rate <= judgedRate {
							windows = judgedWindows
						}
						var p99s []time.Duration
						var sent, errs, dropped, refused, badWindows int
						for range windows {
							before := hits.conns.Load()
							r := drive(mark.ctx, u, cfg.Timeout, rate, window)
							report(kind, delay, "run", mark.name, rate, window, r, hits.conns.Load()-before, open.Load())
							p99s = append(p99s, r.p99)
							sent, errs, dropped, refused = sent+r.sent, errs+r.errs, dropped+r.dropped, refused+r.errKinds["refused"]
							if r.errs*1000 >= r.sent {
								badWindows++
							}
							if rate <= judgedRate && hits.conns.Load() != before {
								dialled++
							}
						}
						if rate > judgedRate {
							continue
						}
						slices.Sort(p99s)
						p99 := p99s[len(p99s)/2]
						if dropped != 0 {
							t.Errorf("%d/s, account %s: the generator dropped %d queries", rate, mark.name, dropped)
						}
						failed := errs*1000 >= sent
						if mark.name != "none" {
							failed = 2*badWindows > windows
						}
						if failed {
							t.Errorf("%d/s, account %s: %d of %d queries failed (%d of %d windows over 0.1%%), limit 0.1%%",
								rate, mark.name, errs, sent, badWindows, windows)
						}
						if refused != 0 {
							t.Errorf("%d/s, account %s: %d refused connections", rate, mark.name, refused)
						}
						if p99 > delay+slack {
							t.Errorf("%d/s, account %s: p99 %s, limit %s", rate, mark.name, p99, delay+slack)
						}
						// The pool is kept, not churned.
						if fresh := hits.conns.Load() - warmShakes; fresh > freshMost || dialled > dialledMost {
							t.Errorf("%d/s, account %s: %d handshakes in %d windows since the warm-up, limit %d in %d",
								rate, mark.name, fresh, dialled, freshMost, dialledMost)
						}
						// A server counts a connection the client gave up a moment later.
						time.Sleep(100 * time.Millisecond)
						if n := open.Load(); n > poolSize {
							t.Errorf("%d/s, account %s: %d connections open, the pool holds %d", rate, mark.name, n, poolSize)
						}
					}
				}
			})
		}
	}
}

// report prints the figures of one window, one greppable line.
func report(kind string, delay time.Duration, phase, mark string, rate int, window time.Duration, r loadResult, handshakes, open int64) {
	fmt.Printf("LOAD kind=%s delay=%s phase=%s account=%s target=%d sent=%d ok=%d err=%d dropped=%d throughput=%.0f/s p50=%s p99=%s handshakes=%d conns=%d errs=%v\n",
		kind, delay, phase, mark, rate, r.sent, r.ok, r.errs, r.dropped, float64(r.ok)/window.Seconds(),
		r.p50.Round(10*time.Microsecond), r.p99.Round(10*time.Microsecond), handshakes, open, r.errKinds)
}

// errKind reduces an error to a short class so a run's error counts can be
// read: addresses and ports vary per query, so they are cut.
func errKind(err error, resp *dns.Msg) string {
	if err == nil {
		return fmt.Sprintf("bad reply (%d answers)", len(resp.Answer))
	}
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "deadline"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "refused"
	case errors.Is(err, io.EOF):
		return "eof"
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 {
		s = s[i+2:]
	}
	if len(s) > 60 {
		s = s[:60]
	}
	return s
}

// ---- the CPU a Plain query costs (D52)

// cpuTime is the user and system time of a process from /proc, in the 100 ticks
// a second Linux reports there.
func cpuTime(t *testing.T, pid string) time.Duration {
	t.Helper()
	b, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		t.Fatal(err)
	}
	// The command name may hold spaces; the fields are counted after it.
	f := strings.Fields(string(b[strings.LastIndexByte(string(b), ')')+1:]))
	if len(f) < 13 {
		t.Fatalf("/proc/%s/stat has %d fields", pid, len(f))
	}
	ticks := 0
	for _, s := range f[11:13] { // utime, stime
		n, err := strconv.Atoi(s)
		if err != nil {
			t.Fatal(err)
		}
		ticks += n
	}
	return time.Duration(ticks) * 10 * time.Millisecond
}

// startLoadUnbound starts the installed unbound with one local name, so an answer
// costs it no lookup. The binary is copied because the distribution's AppArmor
// profile is attached to its path and would deny a configuration in /tmp.
func startLoadUnbound(t *testing.T) (at netip.AddrPort, pid string) {
	t.Helper()
	src, err := exec.LookPath("unbound")
	if err != nil {
		src = "/usr/sbin/unbound"
	}
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatalf("no unbound to measure against (apt-get install unbound): %v", err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "unbound")
	if err := os.WriteFile(bin, data, 0o755); err != nil {
		t.Fatal(err)
	}
	port := scanPorts(t, func(p int) error {
		c, err := net.ListenUDP("udp", net.UDPAddrFromAddrPort(netip.AddrPortFrom(loopback, uint16(p))))
		if err != nil {
			return err
		}
		return c.Close()
	})
	conf := filepath.Join(dir, "unbound.conf")
	text := fmt.Sprintf(`server:
  interface: 127.0.0.1
  port: %d
  do-daemonize: no
  username: ""
  chroot: ""
  directory: "%s"
  pidfile: ""
  use-syslog: no
  num-threads: 2
  module-config: "iterator"
  local-zone: "load.test." static
  local-data: "www.load.test. 60 IN A 192.0.2.1"
`, port, dir)
	if err := os.WriteFile(conf, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(bin, "-d", "-c", conf)
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	})
	at = netip.AddrPortFrom(loopback, uint16(port))
	c := &plainClient{addr: at.String(), timeout: 200 * time.Millisecond}
	for end := time.Now().Add(10 * time.Second); ; time.Sleep(50 * time.Millisecond) {
		if resp, err := c.Exchange(context.Background(), query("www.load.test")); err == nil && len(resp.Answer) == 1 {
			return at, strconv.Itoa(cmd.Process.Pid)
		}
		if time.Now().After(end) {
			t.Fatal("unbound does not answer")
		}
	}
}

// D52 keeps a new socket for each Plain query unless that is expensive. This
// prints what it costs: the CPU time of the node's client per query, next to the
// same query over a socket that is kept, which is what a pool would save at
// best. The figures are recorded, not judged.
func TestPlainToUnboundCPU(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads CPU time from /proc")
	}
	at, unbound := startLoadUnbound(t)
	const workers, total, rounds = 16, 100_000, 3

	fresh := &plainClient{addr: at.String(), timeout: 2 * time.Second}
	kept := func() func() error {
		conn, err := net.Dial("udp", at.String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		buf := make([]byte, 4096)
		return func() error {
			wire, err := query("www.load.test").Pack()
			if err != nil {
				return err
			}
			_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
			if _, err := conn.Write(wire); err != nil {
				return err
			}
			n, err := conn.Read(buf)
			if err != nil {
				return err
			}
			_, err = readReply(buf[:n])
			return err
		}
	}
	perQuery := func(one []func() error) (own, server float64) {
		var wg sync.WaitGroup
		var failed atomic.Int64
		own0, srv0 := cpuTime(t, "self"), cpuTime(t, unbound)
		for _, f := range one {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range total / workers {
					if f() != nil {
						failed.Add(1)
					}
				}
			}()
		}
		wg.Wait()
		own1, srv1 := cpuTime(t, "self"), cpuTime(t, unbound)
		if n := failed.Load(); n*1000 >= total {
			t.Fatalf("%d of %d queries failed", n, total)
		}
		return float64((own1 - own0).Microseconds()) / total, float64((srv1 - srv0).Microseconds()) / total
	}
	var newOnes, keptOnes []func() error
	for range workers {
		newOnes = append(newOnes, func() error {
			_, err := fresh.Exchange(context.Background(), query("www.load.test"))
			return err
		})
		keptOnes = append(keptOnes, kept())
	}
	var f, fs, k, ks []float64
	for range rounds {
		a, b := perQuery(newOnes)
		c, d := perQuery(keptOnes)
		f, fs, k, ks = append(f, a), append(fs, b), append(k, c), append(ks, d)
	}
	median := func(v []float64) float64 {
		slices.Sort(v)
		return v[len(v)/2]
	}
	fn, kn := median(f), median(k)
	fmt.Printf("LOADCPU kind=plain queries=%d new_socket_us=%.1f kept_socket_us=%.1f unbound_us_new=%.1f unbound_us_kept=%.1f cores_saved_at_20000=%.2f cpus=%d\n",
		total, fn, kn, median(fs), median(ks), (fn-kn)*20000/1e6, runtime.NumCPU())
}
