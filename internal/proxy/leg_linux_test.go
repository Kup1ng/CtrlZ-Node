//go:build linux

package proxy

// What an upload holds in the proxy's own end of its SOCKS leg while the peer does not read,
// and what a client holds behind a segment it never sends (p4b-proxy 5.4), on the kernel's
// sockets: the socket's memory is what the trim goes by, and no fake shows that the kernel
// reports it.

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"math"
	"net"
	"os"
	"os/exec"
	"strconv"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// leg is the proxy's end of a connection toward a target, tuned as a SOCKS leg is, and the end
// that never reads.
func leg(t *testing.T) (ours, theirs *net.TCPConn) {
	t.Helper()
	ln := listenTCP(t)
	d, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	a, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = a.Close() })
	tuneSocks(d)
	ours, theirs = d.(*net.TCPConn), a.(*net.TCPConn)
	_ = theirs.SetReadBuffer(128 << 10)
	return ours, theirs
}

// fill writes until the connection takes no more.
func fill(c net.Conn) {
	_ = c.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	for chunk := make([]byte, 32<<10); ; {
		if _, err := c.Write(chunk); err != nil {
			return
		}
	}
}

// Mutation it catches: the socket's memory read from a word of SO_MEMINFO that does not hold the
// send queue.
func TestTheLegsSendQueueAndMemoryAreRead(t *testing.T) {
	sys := NewSys()
	ours, _ := leg(t)
	if m, ok := sys.Held(ours); !ok || m >= trimHolds {
		t.Fatalf("an idle leg holds %d (%v), want next to nothing", m, ok)
	}
	fill(ours)
	q, ok := sys.Queued(ours)
	if !ok || q < trimHolds {
		t.Fatalf("%d (%v) queued toward a peer that does not read, want %d or more", q, ok, trimHolds)
	}
	if m, ok := sys.Held(ours); !ok || m < q {
		t.Fatalf("the leg holds %d (%v) of memory with %d queued", m, ok, q)
	}
}

// The client sends nothing more and nothing is on its way to it: the send queue of the leg is all
// that makes the upload one the trim can end. The connection beside it holds nothing.
//
// Mutation it catches: the send queue left out of a socket's memory.
func TestTheTrimSeesAnUploadHeldOnlyOnItsLeg(t *testing.T) {
	p, _ := unitProxy(t, Options{Sys: NewSys()})
	p.sweep = &sweepLimits{idle: time.Hour, maxAge: time.Hour, memUnit: 1 << 30, memSlots: 1 << 30}
	mk := func(id uint64) (*conn, *net.TCPConn) {
		near, _ := leg(t) // any TCP pair serves for the client's side
		far, _ := leg(t)
		cn := &conn{p: p, id: id, c: near, target: far, kind: sock.VerdictProxy, opened: time.Now(), lastMove: time.Now()}
		p.conns[id] = cn
		return cn, far
	}
	upload, onLeg := mk(1)
	idle, _ := mk(2)
	fill(onLeg)
	p.samplePass(time.Now())
	p.samplePass(time.Now())
	p.trim(2, 0, math.MaxUint64, 0)
	if !upload.isDead() {
		t.Error("the upload that holds its leg's queue is open")
	}
	if idle.isDead() {
		t.Error("the connection that holds nothing was closed")
	}
}

// dropSegmentsThatStartWith gives c a socket filter that throws away every segment whose first
// byte of data is mark, each time it is sent: the hole it leaves is never filled.
//
// The kernel of GitHub's runner (7.0) takes a filter on a TCP socket from root only and answers
// EPERM to others, where 6.8 took it from the socket's owner. There the test binary runs itself
// under sudo for this one call and takes the socket by its process and its number.
func dropSegmentsThatStartWith(t *testing.T, c net.Conn, mark byte) {
	t.Helper()
	var err error
	if !tcpFD(c, func(fd int) {
		if err = attachDropFilter(fd, mark); !errors.Is(err, unix.EPERM) {
			return
		}
		var self string
		if self, err = os.Executable(); err != nil {
			return
		}
		var out []byte
		out, err = exec.Command("sudo", "-n", self, "-test.run=^TestAttachDropFilterHelper$", "--",
			strconv.Itoa(os.Getpid()), strconv.Itoa(fd), strconv.Itoa(int(mark))).CombinedOutput()
		if err != nil {
			err = fmt.Errorf("as root: %w: %s", err, out)
		}
	}) || err != nil {
		t.Fatalf("attach the filter: %v", err)
	}
}

// TestAttachDropFilterHelper is no test of its own: it is what dropSegmentsThatStartWith runs as
// root, with the process, the number of its socket and the mark as arguments.
func TestAttachDropFilterHelper(t *testing.T) {
	if flag.NArg() != 3 {
		return
	}
	var n [3]int
	for i := range n {
		var err error
		if n[i], err = strconv.Atoi(flag.Arg(i)); err != nil {
			t.Fatal(err)
		}
	}
	p, err := unix.PidfdOpen(n[0], 0)
	if err != nil {
		t.Fatalf("open process %d: %v", n[0], err)
	}
	fd, err := unix.PidfdGetfd(p, n[1], 0)
	if err != nil {
		t.Fatalf("take its socket %d: %v", n[1], err)
	}
	if err := attachDropFilter(fd, byte(n[2])); err != nil {
		t.Fatal(err)
	}
}

func attachDropFilter(fd int, mark byte) error {
	// The filter of a TCP socket sees the segment from its TCP header on.
	filter := []unix.SockFilter{
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_ABS, K: 12},
		{Code: unix.BPF_ALU | unix.BPF_AND | unix.BPF_K, K: 0xf0},
		{Code: unix.BPF_ALU | unix.BPF_RSH | unix.BPF_K, K: 2}, // the header's length
		{Code: unix.BPF_MISC | unix.BPF_TAX},
		{Code: unix.BPF_LD | unix.BPF_W | unix.BPF_LEN},
		{Code: unix.BPF_JMP | unix.BPF_JGT | unix.BPF_X, Jf: 3}, // no data: pass
		{Code: unix.BPF_LD | unix.BPF_B | unix.BPF_IND},
		{Code: unix.BPF_JMP | unix.BPF_JEQ | unix.BPF_K, K: uint32(mark), Jf: 1},
		{Code: unix.BPF_RET | unix.BPF_K},
		{Code: unix.BPF_RET | unix.BPF_K, K: math.MaxUint32},
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(filter)), Filter: &filter[0]})
}

// A client that leaves out one byte and sends on holds what follows it in the kernel's
// out-of-order queue: nothing waits to be read (SIOCINQ is 0), and the memory is the unit's.
//
// Mutation it catches: the receive queue left out of a socket's memory.
func TestTheTrimEndsWhatIsHeldBehindAHole(t *testing.T) {
	p, _ := unitProxy(t, Options{Sys: NewSys()})
	ln := listenTCP(t)
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	near, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = near.Close() })
	dropSegmentsThatStartWith(t, near, 'H')
	_ = client.SetWriteDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := client.Write([]byte{'H'}); err != nil {
		t.Fatal(err)
	}
	// All in one write. The sender here is the kernel, and an honest one: at the first answer that
	// reports the hole it takes it for loss and sends one segment at a time, which left 8 KiB behind
	// the hole where this wrote 8 KiB at a time. What one write sends is on its way before that answer
	// is read. Whoever wants to hold memory writes his own sender and needs no such care.
	_, _ = client.Write(bytes.Repeat([]byte{'x'}, 128<<10))
	held := 0
	within(t, 5*time.Second, "the kernel holds what follows the hole", func() bool {
		m, ok := p.o.Sys.Held(near)
		if m != held {
			t.Logf("held behind the hole: %d (%v)", m, ok)
			held = m
		}
		return ok && m >= trimHolds
	})
	waiting := -1
	tcpFD(near, func(fd int) { waiting, err = unix.IoctlGetInt(fd, unix.SIOCINQ) })
	if err != nil || waiting != 0 {
		t.Fatalf("%d (%v) bytes wait to be read, want none: there is no hole", waiting, err)
	}
	cn := &conn{p: p, id: 1, c: near, kind: sock.VerdictProxy, opened: time.Now(), lastMove: time.Now()}
	p.conns[1] = cn
	p.trim(1, 0, math.MaxUint64, 0)
	if !cn.isDead() {
		t.Error("the connection that holds its memory behind a hole is open")
	}
}
