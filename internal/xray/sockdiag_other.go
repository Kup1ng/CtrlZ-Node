//go:build !linux

package xray

import (
	"context"
	"errors"
)

// dumpTCP has no kernel to ask off Linux: the node runs on Linux only, and a build for
// another host (development) counts nothing and says so on every count.
func dumpTCP(context.Context, uint8, func([]byte) error) error {
	return errors.New("socket count: NETLINK_SOCK_DIAG exists on Linux only")
}

func endTCP(context.Context, []diagSock) (int, error) {
	return 0, errors.New("end socket: SOCK_DESTROY exists on Linux only")
}
