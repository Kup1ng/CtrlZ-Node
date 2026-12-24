package resolve

import (
	"context"
	"net"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/miekg/dns"
)

// A doh upstream that goes through a location (p4b-proxy 8.3).
//
// The client is the DoH client of doh.go with one change: its dialer makes a SOCKS5
// CONNECT to bootstrap_ip and the upstream's port through the best config of the
// location. The TLS name and the certificate check stay the client's, and so do the
// loop checks of SC 5.2a, which run on the config before any client is built.
//
// The identified client gets the bounds the free pool has (p4b-proxy 12): eight
// connections, 512 exchanges in flight and ten dials a second with a burst of eight.
// The 512 are the streams of the client's gate (gate.go), which shares them out by
// account: a second bound around the gate, one that knew no account, let one account
// or two fill the row and fail every other lookup and the health check. Without the
// bounds a flood of misses would use up the ports of an exit and stop
// every tenant's Redirect through it, which is why only DoH (many queries on one
// connection) may take this path.
const (
	viaConns     = dohMaxConns
	viaInflight  = 512
	viaDialRate  = 10 // a second
	viaDialBurst = 8
)

// boundedDoH is the upstream the Upstream type holds for such a row.
type boundedDoH struct{ c *dohClient }

func newViaDoH(c *dohClient, bootstrap netip.Addr, cfg Config) *boundedDoH {
	return newViaDoHRate(c, bootstrap, cfg, time.Second/viaDialRate)
}

// newViaDoHRate is newViaDoH with the pace of the dials given, so a test can run it
// in milliseconds.
func newViaDoHRate(c *dohClient, bootstrap netip.Addr, cfg Config, every time.Duration) *boundedDoH {
	port := 443
	if u, err := parseHostPort(c.url); err == nil {
		port = u
	}
	target := netip.AddrPortFrom(bootstrap, uint16(port))
	lim := newDialLimit(every, viaDialBurst)
	via, loc := cfg.Via, cfg.ViaLocation
	c.gate = newStreamGate(viaConns, viaInflight/viaConns)
	// net/http dials again for a request it cannot place while its connections are busy,
	// whatever MaxConnsPerHost says of HTTP/2, so the bound is held here: no dial while
	// the pool has its connections, and a new one only at the dial rate. A pool that has
	// them all is told as in the direct client, so the gate learns a server with few
	// streams; a dial over the rate is tried again briefly (Exchange).
	c.tr.DialContext = func(ctx context.Context, _, _ string) (net.Conn, error) {
		if c.poolOpen() >= viaConns {
			return nil, errDialBound
		}
		if !lim.allow() {
			return nil, errRedial
		}
		return c.dial(viaConns, func() (net.Conn, error) { return via(ctx, loc, target) })
	}
	return &boundedDoH{c: c}
}

func (b *boundedDoH) Exchange(ctx context.Context, req *dns.Msg) (*dns.Msg, error) {
	return retryRedial(ctx, b.c, req)
}

func (b *boundedDoH) Address() string { return b.c.Address() }

func (b *boundedDoH) Close() error { return b.c.Close() }

// parseHostPort reads the port of a DoH URL, 443 when it has none.
func parseHostPort(raw string) (int, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return 0, err
	}
	if p := u.Port(); p != "" {
		return strconv.Atoi(p)
	}
	return 443, nil
}
