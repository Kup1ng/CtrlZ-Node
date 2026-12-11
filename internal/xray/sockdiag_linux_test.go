//go:build linux

package xray

import (
	"context"
	"errors"
	"net"
	"os/user"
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

// netlinkUnavailable is true for the errors of a host that has no NETLINK_SOCK_DIAG for
// this process (a container or sandbox without it). Every other error is a real failure:
// a kernel that answers NLMSG_ERROR means the request layout is wrong, and a parse error
// means the reply layout is, and a skip there would keep the Linux job green while every
// production count fails.
func netlinkUnavailable(err error) bool {
	for _, e := range []error{unix.EPERM, unix.EACCES, unix.EAFNOSUPPORT, unix.EPROTONOSUPPORT, unix.ENOENT} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// The dump against a real kernel: a loopback connection of this process shows in the
// dump with its inode and a byte counter that is 0 before data and above 0 after, over
// both families (the address offsets differ). The count itself leaves loopback out, so
// the raw dump is read here.
func TestDumpSeesAConnectionAndItsByteCounter(t *testing.T) {
	for _, tc := range []struct {
		name   string
		family uint8
		listen string
	}{{"v4", afInet, "127.0.0.1:0"}, {"v6", afInet6, "[::1]:0"}} {
		t.Run(tc.name, func(t *testing.T) { dumpSeesConnection(t, tc.family, tc.listen) })
	}
}

func dumpSeesConnection(t *testing.T, family uint8, listen string) {
	ln, err := net.Listen("tcp", listen)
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
		if err := dumpTCP(context.Background(), family, func(b []byte) error {
			var e error
			all, e = parseDiag(b, all)
			return e
		}); err != nil {
			if netlinkUnavailable(err) {
				t.Skipf("NETLINK_SOCK_DIAG is not available here: %v", err)
			}
			t.Fatalf("the dump failed on a host that has the interface: %v", err)
		}
		for _, s := range all {
			if s.remote.Port() == port && s.known {
				return s, true // the client side: its remote is the listener's port
			}
		}
		return diagSock{}, false
	}
	s, ok := find()
	if !ok || s.recv != 0 || s.state != tcpEstablished || !s.remote.Addr().IsLoopback() {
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

// The whole count against a real kernel proves tcp_info on its own probe connection, with
// no slot and no socket of the account, and does not open a probe again afterwards.
func TestCountProvesTcpInfoWithNoSlot(t *testing.T) {
	cur, err := user.Current()
	if err != nil {
		t.Skipf("no current user: %v", err)
	}
	k := &KernelSockets{User: cur.Username}
	if _, err := k.Count(context.Background()); err != nil {
		if netlinkUnavailable(err) {
			t.Skipf("NETLINK_SOCK_DIAG is not available here: %v", err)
		}
		t.Fatalf("the count failed on a host that has the interface: %v", err)
	}
	if !k.infoProven() {
		t.Fatal("tcp_info was not proven by a count that succeeded")
	}
}
