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
	var ti unix.TCPInfo
	for name, at := range map[string][2]uintptr{
		"tcpi_unacked":       {unsafe.Offsetof(ti.Unacked), tcpiUnacked},
		"tcpi_bytes_acked":   {unsafe.Offsetof(ti.Bytes_acked), tcpiBytesAcked},
		"tcpi_notsent_bytes": {unsafe.Offsetof(ti.Notsent_bytes), tcpiNotsentBytes},
		"tcpi_bytes_sent":    {unsafe.Offsetof(ti.Bytes_sent), tcpiBytesSent},
		"tcpi_bytes_retrans": {unsafe.Offsetof(ti.Bytes_retrans), tcpiBytesRetrans},
	} {
		if at[0] != at[1] {
			t.Fatalf("%s is at %d, the parser reads %d", name, at[0], at[1])
		}
	}
	if sockDestroy != unix.SOCK_DESTROY {
		t.Fatalf("SOCK_DESTROY is %d, the request says %d", unix.SOCK_DESTROY, sockDestroy)
	}
}

// stalledUpload is a loopback connection whose peer never reads, written to until the
// writer blocks; it returns the writer's end, the far end and the writer's socket as the
// dump shows it.
func stalledUpload(t *testing.T) (net.Conn, net.Conn, diagSock) {
	t.Helper()
	return stalledUploadWith(t, 0)
}

// stalledUploadWith is stalledUpload with TCP_NOTSENT_LOWAT set on the writer, where lowat is
// above 0: what the node's sysctl gives every socket.
func stalledUploadWith(t *testing.T, lowat int) (net.Conn, net.Conn, diagSock) {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Skipf("no loopback here: %v", err)
	}
	t.Cleanup(func() { ln.Close() })
	cli, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Skipf("no loopback here: %v", err)
	}
	t.Cleanup(func() { cli.Close() })
	peer, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { peer.Close() })
	if lowat > 0 {
		raw, err := cli.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var serr error
		if err := raw.Control(func(fd uintptr) {
			serr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_NOTSENT_LOWAT, lowat)
		}); err != nil || serr != nil {
			t.Fatal(err, serr)
		}
	}
	_ = cli.SetWriteDeadline(time.Now().Add(time.Second))
	chunk := make([]byte, 64<<10)
	for {
		if _, err := cli.Write(chunk); err != nil {
			break
		}
	}
	_ = cli.SetWriteDeadline(time.Time{})
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	var last diagSock
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		var all []diagSock
		if err := dumpTCP(context.Background(), afInet, func(b []byte) error {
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
				if last = s; s.closedWindow() {
					return cli, peer, s
				}
			}
		}
	}
	t.Fatalf("the writer's socket never showed a closed window: unacked %d, notsent %d", last.unacked, last.notsent)
	return nil, nil, diagSock{}
}

// A real kernel shows a peer that stopped reading as the rule reads it: nothing in flight,
// data unsent, and the bytes it did take counted. The writer that waits on it is read as one
// that can be waiting, by the send buffer here and by the unsent data with the node's lowat.
//
// Mutations it catches: the send buffer read from another value; the unsent condition above what
// a blocked write really leaves.
func TestDumpShowsAClosedWindow(t *testing.T) {
	_, _, s := stalledUpload(t)
	if s.acked == 0 || s.notsent == 0 {
		t.Fatalf("acked %d, notsent %d", s.acked, s.notsent)
	}
	if !s.writeBlocked() {
		t.Fatalf("a writer waits and the socket does not show it: notsent %d, memory %d, send buffer full %v", s.notsent, s.mem, s.sndFull)
	}
	_, _, s = stalledUploadWith(t, notsentLowat)
	if s.notsent < notsentLowat/2 || !s.writeBlocked() {
		t.Fatalf("with a lowat of %d the waiting writer left %d unsent", notsentLowat, s.notsent)
	}
}

// What the rule of stalled.go reads of a real kernel besides the window: the memory the socket
// holds, what it has sent, and the socket still in the dump once its peer has ended its side.
//
// Mutations it catches: CLOSE_WAIT or the memory not asked for; the memory read from another
// attribute or value.
func TestDumpShowsTheMemoryOfAStalledSocketWhosePeerEndedItsSide(t *testing.T) {
	cli, peer, s := stalledUpload(t)
	if !s.sentKnown || s.sent+1 < s.acked || s.mem < uint64(s.notsent) {
		t.Fatalf("sent %d (known %v), acked %d, memory %d, notsent %d", s.sent, s.sentKnown, s.acked, s.mem, s.notsent)
	}
	port := s.remote.Port()
	if err := peer.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		var all []diagSock
		if err := dumpTCP(context.Background(), afInet, func(b []byte) error {
			var e error
			all, e = parseDiag(b, all)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		for _, got := range all {
			if got.remote.Port() == port && got.inode == s.inode && got.state == tcpCloseWait {
				if !got.waiting() || got.mem == 0 {
					t.Fatalf("%+v", got)
				}
				_ = cli.Close()
				return
			}
		}
	}
	t.Fatal("the socket is not in the dump as CLOSE_WAIT")
}

// closedWithData closes the writer of a stalled upload, which the kernel then keeps with what
// waits in it, and returns it as the dump shows it then.
//
// Mutations it catches: the closed states not asked for; the cgroup not sent or not read; a
// closed socket not found by its id.
func closedWithData(t *testing.T, cli net.Conn, s diagSock) diagSock {
	t.Helper()
	if err := cli.Close(); err != nil {
		t.Fatal(err)
	}
	var seen []diagSock
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		var all []diagSock
		if err := dumpTCP(context.Background(), afInet, func(b []byte) error {
			var e error
			all, e = parseDiag(b, all)
			return e
		}); err != nil {
			t.Fatal(err)
		}
		seen = seen[:0]
		for _, got := range all {
			if got.id == s.id {
				if got.closed() && got.waiting() && got.mem > 0 {
					return got
				}
				seen = append(seen, got)
			}
		}
	}
	t.Fatalf("the closed socket is not in the dump with its data: %+v", seen)
	return diagSock{}
}

// A socket closed with data unsent stays, with its id and its cgroup, and holds its memory: what
// a slot's exit socket is after Xray has closed it.
func TestDumpShowsAClosedSocketThatStillHoldsData(t *testing.T) {
	cli, _, s := stalledUpload(t)
	if s.cgroup == 0 {
		t.Fatal("the dump does not say the socket's cgroup")
	}
	got := closedWithData(t, cli, s)
	if got.cgroup != s.cgroup {
		t.Fatalf("cgroup %d once closed, %d before", got.cgroup, s.cgroup)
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
	if s.writeBlocked() {
		t.Fatalf("a socket that was written nothing is read as blocking a write: %+v", s)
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
