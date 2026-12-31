//go:build linux

package proxy

import (
	"io"
	"math"
	"net"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// The trim on the kernel's own counters: a client that reads nothing and one that reads all
// the time, both holding memory and neither with a sample window. The one that reads holds
// the more of it, so what tells them apart is TCP_INFO alone, which the fake kernel cannot
// show.
//
// The stalled client sends one byte between the two looks, so a counter that leaves out
// what the peer acknowledged would read the download as the one that stands still.
//
// Mutation it catches: Sys.Moved without the acknowledged bytes.
func TestTrimOnTheKernelsSockets(t *testing.T) {
	p, _ := unitProxy(t, Options{Sys: NewSys()})

	pair := func() (ours, theirs *net.TCPConn) {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		d, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		a, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = a.Close(); _ = d.Close() })
		return a.(*net.TCPConn), d.(*net.TCPConn)
	}
	mk := func(id uint64) (*conn, *net.TCPConn) {
		near, client := pair()
		far, target := pair()
		_ = near.SetWriteBuffer(32 << 10)
		_ = client.SetReadBuffer(64 << 10)
		a, b := net.Pipe()
		_ = a.Close()
		_ = b.Close()
		cn := &conn{p: p, id: id, c: near, target: far, kind: sock.VerdictProxy, opened: time.Now()}
		p.conns[id] = cn
		// Bytes that the proxy has not read, far more of them for the second connection than
		// the first one can have queued.
		if id == 2 {
			_ = far.SetReadBuffer(1 << 20)
			_ = target.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
			_, _ = target.Write(make([]byte, 256<<10))
		}
		return cn, client
	}

	stalled, deaf := mk(1)
	// Fill what the client will take and no more: the write stands until its deadline.
	_ = stalled.c.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	for chunk := make([]byte, 32<<10); ; {
		if _, err := stalled.c.Write(chunk); err != nil {
			break
		}
	}

	download, reader := mk(2)
	stop := make(chan struct{})
	t.Cleanup(func() { close(stop) })
	go func() { _, _ = io.Copy(io.Discard, reader) }()
	go func() {
		chunk := make([]byte, 16<<10)
		for {
			select {
			case <-stop:
				return
			default:
			}
			if _, err := download.c.Write(chunk); err != nil {
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()

	time.Sleep(200 * time.Millisecond)
	p.look(time.Now())
	if _, err := deaf.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	p.look(time.Now())
	for _, c := range []net.Conn{stalled.c, stalled.target, download.target} {
		if m, ok := p.o.Sys.Held(c); c == stalled.target && m >= trimHolds || c != stalled.target && (!ok || m < trimHolds) {
			t.Fatalf("a socket holds %d (%v), so the case proves nothing", m, ok)
		}
	}
	p.trim(1, 0, math.MaxUint64, 0)
	if !stalled.isDead() {
		t.Error("the reader that stands still is open")
	}
	if download.isDead() {
		t.Error("the download that moves was closed")
	}
}
