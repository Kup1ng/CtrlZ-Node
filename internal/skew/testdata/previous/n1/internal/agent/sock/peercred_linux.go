//go:build linux

package sock

import (
	"errors"
	"fmt"
	"net"
	"syscall"
)

func PeerUID(c net.Conn) (uint32, error) {
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return 0, errors.New("sock: not a unix connection")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("sock: raw connection: %w", err)
	}
	var cred *syscall.Ucred
	var gerr error
	if err := raw.Control(func(fd uintptr) {
		cred, gerr = syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
	}); err != nil {
		return 0, fmt.Errorf("sock: control: %w", err)
	}
	if gerr != nil {
		return 0, fmt.Errorf("sock: SO_PEERCRED: %w", gerr)
	}
	return cred.Uid, nil
}

func UIDCheck(uid uint32) PeerCheck { return UIDsCheckWith(PeerUID, uid) }
