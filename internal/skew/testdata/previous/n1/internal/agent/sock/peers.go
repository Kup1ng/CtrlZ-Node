package sock

import (
	"errors"
	"fmt"
	"net"
	"os/user"
	"strconv"
)

const (
	UserDNS   = "ctrlz-dns"
	UserAgent = "ctrlz-agent"
	UserProxy = "ctrlz-proxy"
	UserBlock = "ctrlz-block"

	UserXray = "ctrlz-xray"
)

type UIDGetter func(net.Conn) (uint32, error)

func UIDsCheckWith(get UIDGetter, uids ...uint32) PeerCheck {
	allowed := make(map[uint32]struct{}, len(uids))
	for _, u := range uids {
		allowed[u] = struct{}{}
	}
	return func(c net.Conn) error {
		uid, err := get(c)
		if err != nil {
			return err
		}
		if _, ok := allowed[uid]; !ok {
			return errors.New("sock: peer uid is not an expected one")
		}
		return nil
	}
}

func UIDsCheck(uids ...uint32) PeerCheck { return UIDsCheckWith(PeerUID, uids...) }

func LookupUIDs(lookup func(name string) (*user.User, error), names ...string) ([]uint32, error) {
	if lookup == nil {
		lookup = user.Lookup
	}
	out := make([]uint32, 0, len(names))
	for _, n := range names {
		u, err := lookup(n)
		if err != nil {
			return nil, fmt.Errorf("sock: account %q: %w", n, err)
		}
		id, err := strconv.ParseUint(u.Uid, 10, 32)
		if err != nil {
			return nil, fmt.Errorf("sock: account %q has no numeric uid", n)
		}
		out = append(out, uint32(id))
	}
	return out, nil
}

func UsersCheck(withRoot bool, names ...string) (PeerCheck, error) {
	uids, err := LookupUIDs(nil, names...)
	if err != nil {
		return nil, err
	}
	if withRoot {
		uids = append(uids, 0)
	}
	return UIDsCheck(uids...), nil
}

type Who int

const (
	WhoProxy Who = iota + 1
	WhoRoot
)

func PeerRole(get UIDGetter, c net.Conn, proxyUID uint32) (Who, error) {
	uid, err := get(c)
	if err != nil {
		return 0, err
	}
	switch uid {
	case 0:
		return WhoRoot, nil
	case proxyUID:
		return WhoProxy, nil
	}
	return 0, errors.New("sock: peer uid is not an expected one")
}

func (w Who) May(t string) bool {
	switch w {
	case WhoProxy:
		return MayProxySend(t)
	case WhoRoot:
		return MayRootSend(t)
	}
	return false
}
