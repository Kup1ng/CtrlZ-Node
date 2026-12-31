//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bufio"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/sys/unix"
)

// The lab's resolver, the node's upstream. It is a process of its own in the far namespace, at a
// real-time priority: while it lived inside the load generator the queries that went straight to it,
// past the node, took up to a second (p99 74 to 1065 ms in the cases run 3 failed), and a miss of
// the normal tenant was the resolver's wait and not the node's work. It does nothing but wait for a
// packet and answer it, so the priority takes no processor from anyone: one socket, one goroutine
// for UDP, no goroutine a query.

// handled is the time from a packet's arrival in the kernel to its reply being sent, in steps of
// 100 us up to 2 s: a histogram, so that half a million queries cost no memory and no collection.
type handled struct {
	n   [20_000]uint32
	all int
	max time.Duration
}

func (h *handled) add(d time.Duration) {
	i := min(max(int(d/(100*time.Microsecond)), 0), len(h.n)-1)
	h.n[i]++
	h.all++
	h.max = max(h.max, d)
}

func (h *handled) p99() time.Duration {
	seen := 0
	for i, n := range h.n {
		seen += int(n)
		if seen*100 >= h.all*99 {
			return time.Duration(i+1) * 100 * time.Microsecond
		}
	}
	return 0
}

// resolverStats are what the resolver counted. Lookups and ViaExit run from its start; the rest is of
// the window since the last mark.
type resolverStats struct {
	// Lookups are the questions for the names that the case grants looks up.
	Lookups int64 `json:"lookups"`
	// ViaExit are the questions for the names of the case wireguard that an exit of the far side sent,
	// and not the node.
	ViaExit int64 `json:"via_exit"`
	Queries int   `json:"queries"`
	P99us   int64 `json:"p99_us"`
	MaxUs   int64 `json:"max_us"`
	// Count is how often the name of a "count <name>" command was asked for since the last mark.
	Count int `json:"count"`
}

type resolverState struct {
	mu      sync.Mutex
	lookups int64
	viaExit int64
	window  handled
	// misses counts the normal tenant's never-asked names, so that a query it lost can be told from
	// one whose question never arrived here.
	misses map[string]int
}

func (s *resolverState) count(name string, from netip.Addr) {
	if strings.HasSuffix(name, ".other.lab.") {
		s.misses[strings.ToLower(name)]++
	}
	site := strings.HasSuffix(name, ".site.lab.")
	switch {
	// grantName: the tenant's and every other case's names begin with another letter.
	case site && name[0] == 'g':
		s.lookups++
	case (name == "probe.lab." || site && name[0] == 'w') && strings.HasPrefix(from.String(), farNet):
		s.viaExit++
	}
}

// runResolver is the resolver process.
func runResolver() error {
	runtime.GOMAXPROCS(1)
	site := netip.MustParseAddr(siteIP).As4()
	s := &resolverState{misses: map[string]int{}}

	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	if err := errors.Join(
		// The kernel's time of arrival, so that the wait for this process to run counts.
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TIMESTAMPNS, 1),
		unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_RCVBUFFORCE, 4<<20),
		unix.Bind(fd, &unix.SockaddrInet4{Port: 53, Addr: netip.MustParseAddr(resolverIP).As4()}),
	); err != nil {
		return fmt.Errorf("the UDP socket: %w", err)
	}

	ln, err := net.Listen("tcp", resolverIP+":53")
	if err != nil {
		return err
	}
	tcp := &dns.Server{Listener: ln, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
		b, err := q.Pack()
		if err != nil {
			return
		}
		out, name := answerQuery(b, nil, site)
		if out == nil {
			return
		}
		from, err := netip.ParseAddrPort(w.RemoteAddr().String())
		if err != nil {
			return
		}
		s.mu.Lock()
		s.count(name, from.Addr().Unmap())
		s.mu.Unlock()
		_, _ = w.Write(out)
	})}
	go func() { _ = tcp.ActivateAndServe() }()

	go func() {
		in := bufio.NewScanner(os.Stdin)
		for in.Scan() {
			s.mu.Lock()
			if in.Text() == "mark" {
				s.window = handled{}
				s.misses = map[string]int{}
			}
			r := resolverStats{Lookups: s.lookups, ViaExit: s.viaExit, Queries: s.window.all,
				P99us: s.window.p99().Microseconds(), MaxUs: s.window.max.Microseconds()}
			if name, ok := strings.CutPrefix(in.Text(), "count "); ok {
				r.Count = s.misses[strings.ToLower(name)]
			}
			s.mu.Unlock()
			out, _ := json.Marshal(r)
			fmt.Println(string(out))
		}
		// The lab is gone.
		os.Exit(0)
	}()

	fmt.Println("ready")
	buf, out := make([]byte, 4096), make([]byte, 0, 512)
	oob := make([]byte, unix.CmsgSpace(16))
	for {
		n, oobn, _, from, err := unix.Recvmsg(fd, buf, oob, 0)
		if errors.Is(err, unix.EINTR) {
			continue
		}
		if err != nil {
			return fmt.Errorf("receive: %w", err)
		}
		reply, name := answerQuery(buf[:n], out, site)
		sa, ok := from.(*unix.SockaddrInet4)
		if reply == nil || !ok {
			continue
		}
		at := arrival(oob[:oobn])
		_ = unix.Sendto(fd, reply, 0, sa)
		s.mu.Lock()
		s.count(name, netip.AddrFrom4(sa.Addr))
		if !at.IsZero() {
			s.window.add(time.Since(at))
		}
		s.mu.Unlock()
	}
}

// arrival is the kernel's timestamp of a packet, the zero time when it carries none.
func arrival(oob []byte) time.Time {
	msgs, err := unix.ParseSocketControlMessage(oob)
	if err != nil {
		return time.Time{}
	}
	for _, m := range msgs {
		if m.Header.Level == unix.SOL_SOCKET && m.Header.Type == unix.SCM_TIMESTAMPNS && len(m.Data) >= 16 {
			return time.Unix(int64(binary.NativeEndian.Uint64(m.Data)), int64(binary.NativeEndian.Uint64(m.Data[8:])))
		}
	}
	return time.Time{}
}

// ---- the parent's side

type labResolver struct {
	mu  sync.Mutex
	in  io.Writer
	out *bufio.Reader
}

// startLabResolver starts the resolver. It outlives the test that happens to start it, as the far
// side does, and ends when the test binary does and its standard input closes.
func startLabResolver(t testing.TB) *labResolver {
	t.Helper()
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("ip", "netns", "exec", nsFar, "chrt", "-f", "10", self)
	cmd.Env = append(os.Environ(), envRole+"=resolver")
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
		t.Fatalf("the resolver: %v", err)
	}
	r := &labResolver{in: in, out: bufio.NewReader(out)}
	if line := r.line(t); line != "ready" {
		t.Fatalf("the resolver did not get going: %q", line)
	}
	return r
}

func (r *labResolver) line(t testing.TB) string {
	t.Helper()
	got := make(chan string, 1)
	go func() {
		s, err := r.out.ReadString('\n')
		if err != nil {
			s = "the resolver process ended: " + err.Error()
		}
		got <- strings.TrimSpace(s)
	}()
	select {
	case s := <-got:
		return s
	case <-time.After(30 * time.Second):
		t.Fatal("the resolver process does not answer")
		return ""
	}
}

func (r *labResolver) ask(t testing.TB, cmd string) resolverStats {
	t.Helper()
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, err := io.WriteString(r.in, cmd+"\n"); err != nil {
		t.Fatalf("the resolver: %v", err)
	}
	var st resolverStats
	line := r.line(t)
	if err := json.Unmarshal([]byte(line), &st); err != nil {
		t.Fatalf("the resolver: %q: %v", line, err)
	}
	return st
}

// mark begins a window of the resolver's own figures.
func (r *labResolver) mark(t testing.TB)                { t.Helper(); r.ask(t, "mark") }
func (r *labResolver) stats(t testing.TB) resolverStats { t.Helper(); return r.ask(t, "stats") }
