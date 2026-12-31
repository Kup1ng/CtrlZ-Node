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

// dumpTCP asks the kernel for the TCP sockets of one family in the states of diagStates
// over NETLINK_SOCK_DIAG and hands each datagram of the answer to fn, so a node with tens
// of thousands of sockets never holds the whole dump. The unit allows AF_NETLINK for the
// agent (packaging/systemd/ctrlz-agent.service).
func dumpTCP(ctx context.Context, family uint8, fn func([]byte) error) error {
	return dumpRequest(ctx, diagRequest(family, 1), fn)
}

// dumpRequest sends one dump request and reads its answer. A lab test sends one of its own,
// for the states that the agent does not ask for.
func dumpRequest(ctx context.Context, request []byte, fn func([]byte) error) error {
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
	if err := unix.Sendto(fd, request, 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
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

// endTCP aborts each socket with SOCK_DESTROY (CONFIG_INET_DIAG_DESTROY, and the
// CAP_NET_ADMIN that the agent unit has for nftables): the writer that waits on it gets an
// error and the peer a reset. It returns how many it ended, and stops at the first
// refusal, since the next would meet the same one. A socket that has gone meanwhile is no
// refusal.
func endTCP(ctx context.Context, socks []diagSock) (int, error) {
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_INET_DIAG)
	if err != nil {
		return 0, fmt.Errorf("end socket: netlink: %w", err)
	}
	defer unix.Close(fd)
	tv := unix.NsecToTimeval(int64(recvWait))
	if err := unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &tv); err != nil {
		return 0, fmt.Errorf("end socket: netlink: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
		return 0, fmt.Errorf("end socket: netlink: %w", err)
	}
	ended := 0
	buf := make([]byte, 4096)
	for i, s := range socks {
		if err := ctx.Err(); err != nil {
			return ended, err
		}
		seq := uint32(i + 1)
		if err := unix.Sendto(fd, destroyRequest(s, seq), 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}); err != nil {
			return ended, fmt.Errorf("end socket: send: %w", err)
		}
		n, _, err := unix.Recvfrom(fd, buf, 0)
		if err != nil {
			return ended, fmt.Errorf("end socket: receive: %w", err)
		}
		errno, ok := ackErrno(buf[:n], seq)
		if !ok {
			return ended, errors.New("end socket: the kernel's answer is not an acknowledgement")
		}
		switch unix.Errno(errno) {
		case 0:
			ended++
		case unix.ENOENT:
		default:
			return ended, fmt.Errorf("end socket: %w", unix.Errno(errno))
		}
	}
	return ended, nil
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
