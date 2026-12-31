//go:build !linux

package listen

import "net"

// grantedReadBuffer: a node runs on Linux only. Elsewhere (development and tests)
// the size is not read back, so nothing is said about it.
func grantedReadBuffer(*net.UDPConn) (int, bool) { return 0, false }
