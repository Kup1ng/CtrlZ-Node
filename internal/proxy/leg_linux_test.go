//go:build linux

package proxy

// What an upload holds in the proxy's own end of its SOCKS leg while the peer does not read
// (p4b-proxy 5.4), on the kernel's sockets: the send queue and the socket's memory are what the
// trim goes by, and no fake shows that the kernel reports them.

import (
	"math"
	"net"
	"testing"
	"time"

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

// Mutations it catches: the send queue read as the bytes waiting to be read; the socket's memory
// read from a word of SO_MEMINFO that does not hold the send queue.
func TestTheLegsSendQueueAndMemoryAreRead(t *testing.T) {
	sys := NewSys()
	ours, _ := leg(t)
	if m, ok := sys.Held(ours); !ok || m >= queuedHolds {
		t.Fatalf("an idle leg holds %d (%v), want next to nothing", m, ok)
	}
	fill(ours)
	q, ok := sys.Queued(ours)
	if !ok || q < queuedHolds {
		t.Fatalf("%d (%v) queued toward a peer that does not read, want %d or more", q, ok, queuedHolds)
	}
	if m, ok := sys.Held(ours); !ok || m < q {
		t.Fatalf("the leg holds %d (%v) of memory with %d queued", m, ok, q)
	}
}

// The client sends nothing more and nothing is on its way to it: the send queue of the leg is all
// that makes the upload one the trim can end. The connection beside it holds nothing.
//
// Mutation it catches: the send queue toward the target not looked at.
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
	p.trim(2, 2, false, false, math.MaxUint64, 0)
	if !upload.isDead() {
		t.Error("the upload that holds its leg's queue is open")
	}
	if idle.isDead() {
		t.Error("the connection that holds nothing was closed")
	}
}
