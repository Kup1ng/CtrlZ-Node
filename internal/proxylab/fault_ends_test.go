//go:build linux && ctrlz_xraylab

package proxylab

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// Who ended a connection that a case held to live, and when. Run 3 of the case stall lost 18 of
// 10,000 and said nothing more: one echo, four minutes after the connections opened, and every
// failure counted as a reset. Nothing here judges anything.

// lostEcho is one connection that did not echo.
type lostEcho struct {
	c     net.Conn
	local string // names the account by its address
	op    string // write or read
	kind  string
	took  time.Duration
}

func errKind(err error) string {
	var errno syscall.Errno
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		return "io_timeout"
	case errors.Is(err, io.EOF):
		return "eof"
	case errors.Is(err, syscall.ECONNRESET):
		return "econnreset"
	case errors.Is(err, syscall.ETIMEDOUT):
		return "etimedout"
	case errors.Is(err, syscall.EPIPE):
		return "epipe"
	case errors.As(err, &errno):
		return errno.Error()
	}
	return "other"
}

// echoEach sends a byte through each connection and waits up to within for it to come back.
func echoEach(conns []net.Conn, within time.Duration) (alive int, lost []lostEcho) {
	var mu sync.Mutex
	parallel(len(conns), 256, func(i int) {
		c := conns[i]
		start := time.Now()
		_ = c.SetDeadline(start.Add(within))
		var b [1]byte
		op := "write"
		_, err := c.Write([]byte{'e'})
		if err == nil {
			op = "read"
			_, err = io.ReadFull(c, b[:])
		}
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			lost = append(lost, lostEcho{c, c.LocalAddr().String(), op, errKind(err), time.Since(start)})
			return
		}
		_ = c.SetDeadline(time.Time{})
		alive++
	})
	return alive, lost
}

// ---- the client's side, once a second

type seenEnd struct {
	at   time.Time
	kind string
}

type endWatch struct {
	mu   sync.Mutex
	seen map[string]seenEnd // by local address
	stop func()
}

// watchEnds looks at every connection once a second without taking a byte from it. A reset that it
// finds is taken from the socket by the look, so the echo that follows reads it as an end of file:
// the watch's word is the one to believe.
func watchEnds(t testing.TB, conns []net.Conn) *endWatch {
	w := &endWatch{seen: map[string]seenEnd{}}
	w.stop = every(time.Second, func() {
		for _, c := range conns {
			local := c.LocalAddr().String()
			w.mu.Lock()
			_, known := w.seen[local]
			w.mu.Unlock()
			if known {
				continue
			}
			if kind, ended := peekEnd(c); ended {
				w.mu.Lock()
				w.seen[local] = seenEnd{time.Now(), kind}
				w.mu.Unlock()
			}
		}
	})
	t.Cleanup(w.stop)
	return w
}

func peekEnd(c net.Conn) (kind string, ended bool) {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return "", false
	}
	raw, err := sc.SyscallConn()
	if err != nil {
		return "", false
	}
	var n int
	var rerr error
	if raw.Control(func(fd uintptr) {
		var b [1]byte
		n, _, rerr = unix.Recvfrom(int(fd), b[:], unix.MSG_PEEK|unix.MSG_DONTWAIT)
	}) != nil {
		return "", false // closed by this side
	}
	switch {
	case errors.Is(rerr, unix.EAGAIN) || errors.Is(rerr, unix.EINTR):
		return "", false
	case rerr != nil:
		return errKind(rerr), true
	case n == 0:
		return "eof", true
	}
	return "", false
}

// ---- the router, who sent the FIN or the RST

const endsTable = "ctrlzends"

var endSets = []string{"rst_from_node", "fin_from_node", "rst_from_client", "fin_from_client"}

// captureEnds has the router note the first FIN and RST of each direction for the connections of
// the accounts 0 to 199 to port 443, which are the ones the cases silent and stall hold to live.
func captureEnds(t testing.TB) {
	t.Helper()
	nft := func(args ...string) {
		if _, err := run("ip", append([]string{"netns", "exec", nsRouter, "nft"}, args...)...); err != nil {
			t.Fatal(err)
		}
	}
	nft("add", "table", "inet", endsTable)
	t.Cleanup(func() { _, _ = run("ip", "netns", "exec", nsRouter, "nft", "delete", "table", "inet", endsTable) })
	nft("add", "chain", "inet", endsTable, "forward", "{ type filter hook forward priority 10 ; }")
	clients := accountSrc(0) + "-" + accountSrc(199)
	for _, set := range endSets {
		nft("add", "set", "inet", endsTable, set, "{ type ipv4_addr . inet_service ; flags dynamic,timeout ; timeout 1h ; size 65536 ; }")
		flag, side, _ := strings.Cut(set, "_from_")
		match := []string{"ip", "saddr", proxyIP, "tcp", "sport", "443", "ip", "daddr", clients}
		key := "{ ip daddr . tcp dport }"
		if side == "client" {
			match = []string{"ip", "daddr", proxyIP, "tcp", "dport", "443", "ip", "saddr", clients}
			key = "{ ip saddr . tcp sport }"
		}
		// add keeps the time of the first one.
		args := append([]string{"add", "rule", "inet", endsTable, "forward"}, match...)
		nft(append(args, "tcp", "flags", "&", flag, "==", flag, "add", "@"+set, key)...)
	}
}

// capturedEnds are, for each local address, what the router saw of it and how long ago.
func capturedEnds(t testing.TB) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, set := range endSets {
		raw, err := run("ip", "netns", "exec", nsRouter, "nft", "-j", "list", "set", "inet", endsTable, set)
		if err != nil {
			t.Logf("the router's capture: %v", err)
			continue
		}
		var doc struct {
			Nftables []struct {
				Set *struct {
					Elem []struct {
						Elem struct {
							Val struct {
								Concat []any `json:"concat"`
							} `json:"val"`
							Expires int `json:"expires"`
						} `json:"elem"`
					} `json:"elem"`
				} `json:"set"`
			} `json:"nftables"`
		}
		if err := json.Unmarshal([]byte(raw), &doc); err != nil {
			t.Logf("the router's capture: %v", err)
			continue
		}
		for _, o := range doc.Nftables {
			if o.Set == nil {
				continue
			}
			for _, e := range o.Set.Elem {
				if c := e.Elem.Val.Concat; len(c) == 2 {
					port, _ := c[1].(float64)
					local := net.JoinHostPort(fmt.Sprint(c[0]), strconv.Itoa(int(port)))
					out[local] = append(out[local], fmt.Sprintf("%s %ds ago", set, 3600-e.Elem.Expires))
				}
			}
		}
	}
	return out
}

// ---- what the kernels counted

// tcpEnds are the counters of the host and of each namespace that say why a kernel ended a
// connection or sent a reset.
func tcpEnds() map[string]uint64 {
	m := map[string]uint64{}
	for _, ns := range []string{"", nsClient, nsRouter, nsFar} {
		cmd := []string{"cat", "/proc/net/snmp", "/proc/net/netstat"}
		if ns != "" {
			cmd = append([]string{"ip", "netns", "exec", ns}, cmd...)
		} else {
			ns = "host"
		}
		out, err := run(cmd[0], cmd[1:]...)
		if err != nil {
			continue
		}
		tcp, ext := parseCounters(out, "Tcp:"), parseCounters(out, "TcpExt:")
		for _, name := range []string{"OutRsts", "EstabResets", "RetransSegs"} {
			m[ns+"."+name] = tcp[name]
		}
		for _, name := range []string{"TCPAbortOnTimeout", "TCPAbortOnData", "TCPAbortOnClose", "TCPAbortOnMemory", "TCPKeepAlive"} {
			m[ns+"."+name] = ext[name]
		}
	}
	return m
}

// since is what each counter grew by, without the ones that did not.
func since(before, now map[string]uint64) map[string]uint64 {
	out := map[string]uint64{}
	for k, v := range now {
		if v > before[k] {
			out[k] = v - before[k]
		}
	}
	return out
}

// ---- the report

// heldEnds is what a case notes while connections it holds to live wait for their echo.
type heldEnds struct {
	k     *kase
	watch *endWatch
	stats map[string]uint64 // grants-stats before the connections were opened
	tcp   map[string]uint64
	from  time.Time
}

// watchHeldEnds starts the watch and the capture for conns, which were opened after stats was read.
func (k *kase) watchHeldEnds(conns []net.Conn, stats map[string]uint64) *heldEnds {
	k.t.Helper()
	captureEnds(k.t)
	return &heldEnds{k: k, stats: stats, tcp: tcpEnds(), from: time.Now(), watch: watchEnds(k.t, conns)}
}

// echo echoes conns and prints what is known of each that fails; marks are the moments of the case,
// by name, that the ends are set against. It returns how many echoed at the first try.
func (h *heldEnds) echo(conns []net.Conn, start time.Time, marks map[string]time.Time) int {
	k := h.k
	k.t.Helper()
	h.watch.stop()
	alive, lost := echoEach(conns, 20*time.Second)
	// The proxy sends its counters every 10 s: an end that it or dns counted has arrived by now.
	grown := since(h.stats, settledStats(k.t))
	k.r.add("counted_since_hold", refusals(grown))
	h.watch.mu.Lock()
	defer h.watch.mu.Unlock()
	k.r.add("ends_seen_by_watch", len(h.watch.seen))
	if len(lost) == 0 {
		return alive
	}
	kinds := map[string]int{}
	for _, l := range lost {
		kinds[l.op+"_"+l.kind]++
	}
	k.r.add("lost_echoes", strings.ReplaceAll(strings.Trim(fmt.Sprint(kinds), "map[]"), " ", ","))

	router := capturedEnds(k.t)
	var again []net.Conn
	for _, l := range lost {
		again = append(again, l.c)
	}
	// Slow is not gone: the same ones once more, with longer to answer.
	second, _ := echoEach(again, time.Minute)
	k.r.add("lost_that_echo_within_60s_more", second)
	var b strings.Builder
	for _, name := range slices.Sorted(maps.Keys(marks)) {
		fmt.Fprintf(&b, "%s at +%.0fs, ", name, marks[name].Sub(start).Seconds())
	}
	fmt.Fprintf(&b, "now +%.0fs, from the start of the fill\n", time.Since(start).Seconds())
	for _, l := range lost[:min(len(lost), 40)] {
		seen := "not seen by the watch"
		if s, ok := h.watch.seen[l.local]; ok {
			seen = fmt.Sprintf("the watch saw %s at +%.0fs", s.kind, s.at.Sub(start).Seconds())
		}
		fmt.Fprintf(&b, "  %s: %s %s after %v; %s; the router: %v\n", l.local, l.op, l.kind, l.took.Round(time.Millisecond), seen, router[l.local])
	}
	k.t.Logf("the connections that did not echo (%d):\n%s", len(lost), b.String())
	k.t.Logf("what the kernels counted since the connections were held: %v", since(h.tcp, tcpEnds()))
	if out, err := run("journalctl", "-k", "--since", fmt.Sprintf("@%d", h.from.Unix()), "--no-pager", "-o", "short-precise"); err != nil {
		k.t.Logf("the kernel log: %v", err)
	} else {
		k.t.Logf("the kernel log since:\n%s", tail(out, 40))
	}
	return alive
}
