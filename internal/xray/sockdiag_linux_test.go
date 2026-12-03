//go:build linux

package xray

import (
	"context"
	"net"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// The offset of tcpi_bytes_received that the parser uses is the kernel header's, as
// x/sys carries it.
func TestTCPInfoOffsetMatchesTheKernelHeader(t *testing.T) {
	if got := unsafe.Offsetof(unix.TCPInfo{}.Bytes_received); got != tcpiBytesReceived {
		t.Fatalf("tcpi_bytes_received is at %d, the parser reads %d", got, tcpiBytesReceived)
	}
}

// The dump against a real kernel: a loopback connection of this process shows in the
// dump with its inode and a byte counter that is 0 before data and above 0 after.
// (The count itself leaves loopback out, so the raw dump is read here.)
func TestDumpSeesAConnectionAndItsByteCounter(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback here: %v", err)
	}
	defer ln.Close()
	srv := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srv <- nil
			return
		}
		srv <- c
	}()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Skipf("no loopback here: %v", err)
	}
	defer cli.Close()
	sc := <-srv
	if sc == nil {
		t.Fatal("accept failed")
	}
	defer sc.Close()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)

	find := func() (diagSock, bool) {
		var all []diagSock
		if err := dumpTCP(context.Background(), afInet, func(b []byte) error {
			var e error
			all, e = parseDiag(b, all)
			return e
		}); err != nil {
			t.Skipf("NETLINK_SOCK_DIAG is not available here: %v", err)
		}
		for _, s := range all {
			if s.remote.Port() == port && s.known {
				return s, true // the client side: its remote is the listener's port
			}
		}
		return diagSock{}, false
	}
	s, ok := find()
	if !ok || s.recv != 0 || s.state != tcpEstablished {
		t.Fatalf("before data: %+v found=%v", s, ok)
	}
	if _, err := sc.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s, ok = find(); ok && s.recv == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("after one byte: %+v", s)
}
