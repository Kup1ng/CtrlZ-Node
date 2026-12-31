//go:build linux

package proxy

// Data that a client has not taken, on the kernel's sockets (p4b-proxy 5.5, lane PROXYANSWER). A
// socket closed with data queued stays in the kernel with that data, so what these tests look at is
// /proc/net/tcp and not the proxy's own count.

import (
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// keepsData says whether the socket from the local port to the remote one still holds data that
// its peer has not acknowledged, in whatever state it is.
func keepsData(t *testing.T, local, remote int) bool {
	t.Helper()
	port := func(addr string) int {
		_, hex, _ := strings.Cut(addr, ":")
		n, _ := strconv.ParseUint(hex, 16, 16)
		return int(n)
	}
	for _, file := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(b), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 5 || port(f[1]) != local || port(f[2]) != remote {
				continue
			}
			tx, _, _ := strings.Cut(f[4], ":")
			if n, err := strconv.ParseUint(tx, 16, 64); err == nil && n > 0 {
				return true
			}
		}
	}
	return false
}

func within(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !cond(); time.Sleep(50 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("not within %v: %s", d, what)
		}
	}
}

// queuedPair is a proxy's end of a client's connection with as much queued on it as the client's
// small window lets through, and the two ports by which /proc/net/tcp names it.
func queuedPair(t *testing.T) (near net.Conn, client *net.TCPConn, local, remote int) {
	t.Helper()
	ln := listenTCP(t)
	c, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	near, err = ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = near.Close() })
	client = c.(*net.TCPConn)
	_ = client.SetReadBuffer(4 << 10)
	_ = near.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	for chunk := make([]byte, 32<<10); ; {
		if _, err := near.Write(chunk); err != nil {
			break
		}
	}
	local, remote = near.LocalAddr().(*net.TCPAddr).Port, near.RemoteAddr().(*net.TCPAddr).Port
	if !keepsData(t, local, remote) {
		t.Fatal("nothing was left queued, so the case proves nothing")
	}
	return near, client, local, remote
}

// drip reads a few bytes from c every d until the test ends or the connection does.
func drip(t *testing.T, c net.Conn, d time.Duration) {
	t.Helper()
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	go func() {
		b := make([]byte, 100)
		for {
			select {
			case <-done:
				return
			case <-time.After(d):
			}
			if _, err := c.Read(b); err != nil {
				return
			}
		}
	}()
}

// A connection closed with data still queued keeps it in the kernel for as long as its client
// takes a segment now and then, under no cap. So the close is a reset, also for a client that
// still reads.
//
// Mutation it catches: the close with a FIN.
func TestACloseWithDataQueuedResetsTheSocket(t *testing.T) {
	p, _ := unitProxy(t, Options{Sys: NewSys()})
	near, client, local, remote := queuedPair(t)
	drip(t, client, 200*time.Millisecond)
	cn := &conn{p: p, id: 1, c: near}
	p.conns[1] = cn
	cn.kill()
	within(t, 2*time.Second, "no socket holds the data", func() bool { return !keepsData(t, local, remote) })
}

// A kind 1 client that takes what is queued for it by drops keeps its place only until a window
// passes in which it took less than the floor; then the end resets it and nothing is left.
//
// Mutations it catches: no floor, so the place and the data are kept for as long as the client
// takes anything; the end with a FIN.
func TestADownloadTakenByDropsIsGivenUp(t *testing.T) {
	p, _ := unitProxy(t, Options{Sys: NewSys()})
	near, client, local, remote := queuedPair(t)
	drip(t, client, 200*time.Millisecond) // at most 500 bytes a second, the floor is 1 KiB
	cn := &conn{p: p, id: 1, c: near, ctx: context.Background()}
	p.conns[1] = cn
	began := time.Now()
	cn.flush(time.Time{}, time.Second)
	if d := time.Since(began); d < 900*time.Millisecond || d > 10*time.Second {
		t.Fatalf("given up after %v, want after a window", d)
	}
	cn.kill()
	within(t, 2*time.Second, "no socket holds the data", func() bool { return !keepsData(t, local, remote) })
}

// One that takes it at a fair rate gets all of it, however many windows that lasts.
//
// Mutation it catches: the place ended at the first window whatever was taken.
func TestADownloadThatIsTakenArrivesWhole(t *testing.T) {
	p, _ := unitProxy(t, Options{Sys: NewSys()})
	near, client, _, _ := queuedPair(t)
	// A window that lets the rest flow once it is read.
	_ = client.SetReadBuffer(64 << 10)
	got := make(chan int, 1)
	go func() {
		// Well above the floor, and slow enough to need more than one window.
		n, b := 0, make([]byte, 4<<10)
		for {
			m, err := client.Read(b)
			n += m
			if err != nil {
				if !errors.Is(err, io.EOF) {
					n = -1
				}
				got <- n
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
	}()
	cn := &conn{p: p, id: 1, c: near, ctx: context.Background()}
	p.conns[1] = cn
	cn.flush(time.Time{}, 500*time.Millisecond)
	if n, ok := p.o.Sys.Queued(near); !ok || n != 0 {
		t.Fatalf("given up with %d bytes queued", n)
	}
	cn.kill()
	select {
	case n := <-got:
		if n <= 0 {
			t.Fatalf("the client's read ended with %d: a reset, or nothing", n)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the client never saw the end")
	}
}

// A block page whose client has a small window and never reads: the place is kept while the
// kernel holds the page, and at the end of the connection's life the data goes with it.
//
// Mutations it catches: the place freed with the page queued (nothing then counts the socket);
// the end a FIN, which leaves the data behind.
func TestABlockPageThatIsNotReadLeavesNothingBehind(t *testing.T) {
	const life = 5 * time.Second
	tr := newTargetRig(t, false, func(o *Options) {
		o.Sys, o.BlockLife, o.DrainWait = NewSys(), life, 200*time.Millisecond
	}, func(c net.Conn, _ *atomic.Bool) { _, _ = c.Write(make([]byte, 256<<10)) })
	c := dialClient(t, tr.addr(0)).(*net.TCPConn)
	_ = c.SetReadBuffer(4 << 10)
	began := time.Now()
	if _, err := c.Write([]byte(upload)); err != nil {
		t.Fatal(err)
	}
	tr.route(true, blockVerdict)
	// The proxy's end of this connection: its listener's port, and the client's.
	local, remote := c.RemoteAddr().(*net.TCPAddr).Port, c.LocalAddr().(*net.TCPAddr).Port
	within(t, 3*time.Second, "the page is queued", func() bool { return keepsData(t, local, remote) })
	time.Sleep(2 * time.Second)
	if n := tr.p.Open(); n != 1 {
		t.Fatalf("%d places with the page queued, want 1", n)
	}
	within(t, life+5*time.Second, "the place is free", func() bool { return tr.p.Open() == 0 })
	if d := time.Since(began); d < life/2 {
		t.Fatalf("freed after %v, before the client's time was over", d)
	}
	within(t, time.Second, "no socket holds the page", func() bool { return !keepsData(t, local, remote) })
}
