//go:build !linux

package sock

import (
	"errors"
	"net"
)

func PeerUID(net.Conn) (uint32, error) {
	return 0, errors.New("sock: peer credentials need Linux")
}

func UIDCheck(uid uint32) PeerCheck { return UIDsCheckWith(PeerUID, uid) }
