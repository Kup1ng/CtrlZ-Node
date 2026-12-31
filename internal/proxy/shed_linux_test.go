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
// the time, both with bytes waiting on the far leg and neither with a sample window. What
// tells them apart is TCP_INFO alone, which the fake kernel cannot show.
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
		_ = near.SetWriteBuffer(64 << 10)
		_ = client.SetReadBuffer(64 << 10)
		// Bytes that the proxy has not read: the connection is one the trim may close.
		if _, err := target.Write(make([]byte, 4096)); err != nil {
			t.Fatal(err)
		}
		a, b := net.Pipe()
		_ = a.Close()
		_ = b.Close()
		cn := &conn{p: p, id: id, c: near, target: far, kind: sock.VerdictProxy, opened: time.Now()}
		p.conns[id] = cn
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
	p.trim(1, 1, false, false, math.MaxUint64, 0)
	if !stalled.isDead() {
		t.Error("the reader that stands still is open")
	}
	if download.isDead() {
		t.Error("the download that moves was closed")
	}
}
