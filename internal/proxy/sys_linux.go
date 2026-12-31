//go:build linux

package proxy

import (
	"bufio"
	"bytes"
	"errors"
	"net"
	"os"
	"strconv"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// linuxSys reads the kernel's view of a socket: TCP_INFO for the bytes it carried,
// SIOCINQ for what waits in it, and memory.stat for the cgroup's socket memory.
type linuxSys struct{}

// NewSys is the production Sys.
func NewSys() Sys { return linuxSys{} }

func tcpFD(c net.Conn, f func(fd int)) bool {
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return false
	}
	raw, err := tc.SyscallConn()
	if err != nil {
		return false
	}
	return raw.Control(func(fd uintptr) { f(int(fd)) }) == nil
}

func (linuxSys) Moved(c net.Conn) (uint64, bool) {
	var n uint64
	var good bool
	ok := tcpFD(c, func(fd int) {
		ti, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		if err == nil {
			n, good = ti.Bytes_acked+ti.Bytes_received, true
		}
	})
	return n, ok && good
}

func (linuxSys) Waiting(c net.Conn) (int, bool) {
	var n int
	var good bool
	ok := tcpFD(c, func(fd int) {
		v, err := unix.IoctlGetInt(fd, unix.SIOCINQ)
		if err == nil {
			n, good = v, true
		}
	})
	return n, ok && good
}

// Gone reads the state: a socket that a reset or the kernel's own timeout has ended is in
// TCP_CLOSE (unix.BPF_TCP_CLOSE is the kernel's number for it).
func (linuxSys) Gone(c net.Conn) bool {
	var gone bool
	tcpFD(c, func(fd int) {
		ti, err := unix.GetsockoptTCPInfo(fd, unix.IPPROTO_TCP, unix.TCP_INFO)
		gone = err == nil && ti.State == unix.BPF_TCP_CLOSE
	})
	return gone
}

func (linuxSys) SockMem(path string) (uint64, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		f := bytes.Fields(sc.Bytes())
		if len(f) == 2 && string(f[0]) == "sock" {
			return strconv.ParseUint(string(f[1]), 10, 64)
		}
	}
	return 0, errors.New("proxy: no sock line in memory.stat")
}

func (linuxSys) Queued(c net.Conn) (int, bool) {
	var n int
	var good bool
	ok := tcpFD(c, func(fd int) {
		v, err := unix.IoctlGetInt(fd, unix.SIOCOUTQ)
		if err == nil {
			n, good = v, true
		}
	})
	return n, ok && good
}

// The words of SO_MEMINFO (SK_MEMINFO_VARS of them) and the two that hold data: what has
// been received and not read, and what is queued to be sent.
const (
	skMemInfoWords      = 9
	skMemInfoRmemAlloc  = 0
	skMemInfoWmemQueued = 5
)

func (linuxSys) Held(c net.Conn) (int, bool) {
	var v [skMemInfoWords]uint32
	size := uint32(unsafe.Sizeof(v))
	var good bool
	ok := tcpFD(c, func(fd int) {
		_, _, errno := unix.Syscall6(unix.SYS_GETSOCKOPT, uintptr(fd), unix.SOL_SOCKET, unix.SO_MEMINFO,
			uintptr(unsafe.Pointer(&v[0])), uintptr(unsafe.Pointer(&size)), 0)
		good = errno == 0 && size >= 4*(skMemInfoWmemQueued+1)
	})
	return int(v[skMemInfoRmemAlloc]) + int(v[skMemInfoWmemQueued]), ok && good
}

// tuneClient sets TCP_USER_TIMEOUT 60 s on an accepted socket (5.4): a peer that
// stops acknowledging cannot hold its buffers longer.
func tuneClient(c net.Conn) { setUserTimeout(c, time.Minute) }

// tuneSocks sets it on the SOCKS leg too, with 128 KiB buffers.
func tuneSocks(c net.Conn) {
	setUserTimeout(c, time.Minute)
	if tc, ok := c.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(128 << 10)
		_ = tc.SetWriteBuffer(128 << 10)
	}
}

func setUserTimeout(c net.Conn, d time.Duration) {
	tcpFD(c, func(fd int) {
		_ = syscall.SetsockoptInt(fd, syscall.IPPROTO_TCP, unix.TCP_USER_TIMEOUT, int(d.Milliseconds()))
	})
}
