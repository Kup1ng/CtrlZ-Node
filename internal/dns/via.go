package dns

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// Via is the dialer of the DoH upstreams that go through a location (p4b-proxy 8.3):
// a SOCKS5 CONNECT to a target address through the best config of the location, over
// the loopback SOCKS inbound that the agent's `locations` list names. The nftables
// chain socks_guard lets the uid of dns reach those inbounds (5.5).
//
// It also ends what it opened: dns closes these connections when their SOCKS address
// leaves the list, as it ends those of `proxy` (4.6), so a config that was deleted or
// disabled, or a replaced generation after its drain, takes the upstream's connections
// with it and the next exchange dials a config that is still there.
type Via struct {
	view atomic.Pointer[locView]
	// known is the set of locations that have at least one config in the list, healthy
	// or not. A location absent from it was removed from the node.
	known atomic.Pointer[map[uint32]bool]

	mu    sync.Mutex
	conns map[*viaConn]struct{}

	// dial reaches a SOCKS address; a test replaces it.
	dial func(ctx context.Context, addr string) (net.Conn, error)
}

// Errors of Dial. They carry no address.
var (
	ErrViaNoList  = errors.New("dns: no locations list yet")
	ErrViaRemoved = errors.New("dns: the location is not on this node")
	ErrViaNoCfg   = errors.New("dns: the location has no healthy config")
	errViaSocks   = errors.New("dns: socks refused")
)

// NewVia returns a dialer with no list: it refuses every dial until the first one.
func NewVia() *Via {
	return &Via{conns: map[*viaConn]struct{}{}, dial: func(ctx context.Context, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", addr)
	}}
}

// OnAgent takes the `locations` message and ends the connections on addresses that
// the list no longer holds.
func (v *Via) OnAgent(m *sock.Msg) {
	if m.Type != sock.TypeLocations || m.Locations == nil {
		return
	}
	lv := newLocView(m.Locations)
	known := map[uint32]bool{}
	for _, c := range m.Locations.Configs {
		known[c.Location] = true
	}
	v.view.Store(lv)
	v.known.Store(&known)
	var gone []*viaConn
	v.mu.Lock()
	for c := range v.conns {
		// Ended too: the address now serves another location than the one the dial was for.
		if loc, ok := lv.locOf[c.socks]; !lv.held[c.socks] || ok && loc != c.loc {
			gone = append(gone, c)
		}
	}
	v.mu.Unlock()
	for _, c := range gone {
		_ = c.Close()
	}
}

// Dial opens a connection to target through the best config of location (6.4): the
// healthy config of the lowest priority number with the lowest latency. With none, the
// dial fails and the member fails over by P4 7.7.
func (v *Via) Dial(ctx context.Context, location uint32, target netip.AddrPort) (net.Conn, error) {
	lv := v.view.Load()
	if lv == nil {
		return nil, ErrViaNoList
	}
	if k := v.known.Load(); k != nil && !(*k)[location] {
		return nil, ErrViaRemoved
	}
	var socks string
	if location <= 0xFFFF && lv.usable() {
		if cs := lv.byLoc[uint16(location)]; len(cs) > 0 {
			socks = cs[0].socks
		}
	}
	if socks == "" {
		return nil, ErrViaNoCfg
	}
	raw, err := v.dial(ctx, socks)
	if err != nil {
		return nil, err
	}
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(10 * time.Second)
	}
	if err := socksConnectIP(raw, target, dl); err != nil {
		_ = raw.Close()
		return nil, err
	}
	c := &viaConn{Conn: raw, socks: socks, loc: location, owner: v}
	v.mu.Lock()
	v.conns[c] = struct{}{}
	v.mu.Unlock()
	// A list that dropped the address between the lookup and here ends this one too.
	if cur := v.view.Load(); cur != nil && !cur.held[socks] {
		_ = c.Close()
		return nil, ErrViaNoCfg
	}
	return c, nil
}

// Open is the number of connections held, for tests and counters.
func (v *Via) Open() int {
	v.mu.Lock()
	defer v.mu.Unlock()
	return len(v.conns)
}

type viaConn struct {
	net.Conn
	socks string
	loc   uint32 // the location the dial was made for
	owner *Via
	once  sync.Once
}

func (c *viaConn) Close() error {
	c.once.Do(func() {
		c.owner.mu.Lock()
		delete(c.owner.conns, c)
		c.owner.mu.Unlock()
	})
	return c.Conn.Close()
}

// socksConnectIP is a SOCKS5 CONNECT to an address, no authentication. The inbounds
// are on loopback and reachable only by the accounts of socks_guard (5.5). Xray
// answers before its own dial to the exit is done, so success here says nothing of
// the target: the TLS handshake that follows does.
func socksConnectIP(c net.Conn, target netip.AddrPort, deadline time.Time) error {
	_ = c.SetDeadline(deadline)
	defer c.SetDeadline(time.Time{})
	ip := target.Addr().Unmap()
	req := []byte{5, 1, 0, 5, 1, 0}
	if ip.Is4() {
		a := ip.As4()
		req = append(req, 1)
		req = append(req, a[:]...)
	} else {
		a := ip.As16()
		req = append(req, 4)
		req = append(req, a[:]...)
	}
	req = append(req, byte(target.Port()>>8), byte(target.Port()))
	if _, err := c.Write(req); err != nil {
		return err
	}
	var g [2]byte
	if _, err := io.ReadFull(c, g[:]); err != nil {
		return err
	}
	if g[0] != 5 || g[1] != 0 {
		return errViaSocks
	}
	var h [4]byte
	if _, err := io.ReadFull(c, h[:]); err != nil {
		return err
	}
	if h[0] != 5 || h[1] != 0 {
		return errViaSocks
	}
	var skip int
	switch h[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return err
		}
		skip = int(l[0]) + 2
	default:
		return errViaSocks
	}
	_, err := io.CopyN(io.Discard, c, int64(skip))
	return err
}
