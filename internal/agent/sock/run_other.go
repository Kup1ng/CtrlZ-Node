//go:build !linux

package sock

import "net"

// ProcessRun names no process off Linux: it reads SO_PEERCRED, and the node runs on Ubuntu only.
func ProcessRun(net.Conn) ([16]byte, bool) { return [16]byte{}, false }
