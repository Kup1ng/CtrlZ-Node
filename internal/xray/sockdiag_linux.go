//go:build linux

package xray

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/unix"
)

// recvWait bounds one read of the dump, so a kernel that stops answering ends the count
// with an error and the loop's context is looked at between reads.
const recvWait = 5 * time.Second

// dumpTCP asks the kernel for the established TCP sockets of one family over
// NETLINK_SOCK_DIAG and hands each datagram of the answer to fn, so a node with tens of
// thousands of sockets never holds the whole dump. The unit allows AF_NETLINK for the
// agent (packaging/systemd/ctrlz-agent.service).
func dumpTCP(ctx context.Context, family uint8, fn func([]byte) error) error {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_INET_DIAG)
	if err != nil {
		return fmt.Errorf("socket count: netlink: %w", err)
	}
	defer unix.Close(fd)
	tv := unix.NsecToTimeval(int64(recvWait))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return fmt.Errorf("socket count: netlink: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("socket count: netlink: %w", err)
	}
	if err := unix.Sendto(fd, diagRequest(family, 1), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return fmt.Errorf("socket count: netlink: %w", err)
	}
	buf := make([]byte, 1<<16)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("socket count: netlink: %w", err)
		}
		chunk := buf[:n]
		if err := fn(chunk); err != nil {
			return err
		}
		if endsDump(chunk) {
			return nil
		}
	}
}

// endsDump reports whether a datagram holds the NLMSG_DONE that closes the dump.
func endsDump(b []byte) bool {
	for len(b) >= nlHdrLen {
		n := int(nativeEndian.Uint32(b[0:4]))
		if n < nlHdrLen || n > len(b) {
			return false
		}
		if nativeEndian.Uint16(b[4:6]) == nlmsgDone {
			return true
		}
		next := (n + 3) &^ 3
		if next >= len(b) {
			return false
		}
		b = b[next:]
	}
	return false
}
