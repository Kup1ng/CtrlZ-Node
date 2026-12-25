package listen

import (
	"net"
	"syscall"
)

// grantedReadBuffer is the size the kernel gave a socket, in the units it was asked
// in: Linux keeps and reports twice the value of SO_RCVBUF (socket(7)), so half of
// what it reports is what compares with the request.
func grantedReadBuffer(conn *net.UDPConn) (int, bool) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, false
	}
	var size int
	var serr error
	if err := raw.Control(func(fd uintptr) {
		size, serr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	}); err != nil || serr != nil {
		return 0, false
	}
	return size / 2, true
}
