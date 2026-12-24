package field

import (
	"context"
	"crypto/tls"
	"net"
	"net/netip"
	"sort"
	"time"

	"github.com/quic-go/quic-go"
)

// ReachRow is one port of one node address, tried Repeat times (15.8, Reach).
type ReachRow struct {
	Target   string  `json:"target"`  // dns, proxy or free: which of the node addresses
	Service  string  `json:"service"` // plain, doh, dot, doq, doh3, http, tls, quic
	Network  string  `json:"network"` // udp or tcp
	Port     int     `json:"port"`
	Expect   string  `json:"expect"` // open, or closed (UDP 443 on PROXY_IP, T-056)
	Attempts int     `json:"attempts"`
	Reached  int     `json:"reached"`
	Result   string  `json:"result"` // reached, refused_unclaimed, or the commonest failure kind
	Expected bool    `json:"as_expected"`
	Rcode    int     `json:"rcode,omitempty"`
	MinMs    float64 `json:"min_ms,omitempty"`
	MedMs    float64 `json:"median_ms,omitempty"`
}

type attempt struct {
	kind  string
	rcode int
	d     time.Duration
}

type reachSpec struct {
	target, service, network string
	port                     int
	expect                   string
	plainDNS                 bool // an answer REFUSED is "this line is not claimed" (D82)
	try                      func(ctx context.Context) attempt
}

// RunReach tries every port of 15.8 and the free address.
func (c *Config) RunReach(ctx context.Context) []ReachRow {
	q := &Querier{c}
	pt := c.Ports
	ask := func(p Proto, ip netip.Addr) func(context.Context) attempt {
		return func(ctx context.Context) attempt {
			r := q.Ask(ctx, p, ip, c.DNSName)
			if !r.OK() {
				return attempt{kind: r.Kind, d: r.Failed}
			}
			return attempt{kind: KindOK, rcode: r.Rcode, d: r.Total}
		}
	}
	var specs []reachSpec
	specs = append(specs,
		reachSpec{"dns", "plain", "udp", pt.Plain, "open", true, ask(PlainUDP, c.DNSIP)},
		reachSpec{"dns", "plain", "tcp", pt.Plain, "open", true, ask(PlainTCP, c.DNSIP)},
		reachSpec{"dns", "doh", "tcp", pt.DoH, "open", false, ask(DoH, c.DNSIP)},
		reachSpec{"dns", "doh3", "udp", pt.DoH3, "open", false, ask(DoH3, c.DNSIP)},
		reachSpec{"dns", "dot", "tcp", pt.DoT, "open", false, ask(DoT, c.DNSIP)},
		reachSpec{"dns", "doq", "udp", pt.DoQ, "open", false, ask(DoQ, c.DNSIP)},
	)
	if c.FreeIP.IsValid() {
		specs = append(specs,
			reachSpec{"free", "plain", "udp", pt.Plain, "open", false, ask(PlainUDP, c.FreeIP)},
			reachSpec{"free", "plain", "tcp", pt.Plain, "open", false, ask(PlainTCP, c.FreeIP)},
		)
	}
	specs = append(specs,
		reachSpec{"proxy", "http", "tcp", pt.ProxyHTTP, "open", false, func(ctx context.Context) attempt { return c.tcpConnect(ctx, pt.ProxyHTTP) }},
		reachSpec{"proxy", "tls", "tcp", pt.ProxyTLS, "open", false, func(ctx context.Context) attempt { return c.tcpConnect(ctx, pt.ProxyTLS) }},
		reachSpec{"proxy", "quic", "udp", pt.ProxyQUIC, "closed", false, c.quicHandshake},
	)

	rows := make([]ReachRow, len(specs))
	for i, s := range specs {
		rows[i] = c.reachOne(ctx, s)
	}
	return rows
}

func (c *Config) reachOne(ctx context.Context, s reachSpec) ReachRow {
	row := ReachRow{Target: s.target, Service: s.service, Network: s.network, Port: s.port, Expect: s.expect, Attempts: c.Repeat}
	var times []float64
	fails := map[string]int{}
	refused := 0
	for i := 0; i < c.Repeat && ctx.Err() == nil; i++ {
		a := s.try(ctx)
		if a.kind != KindOK {
			fails[a.kind]++
			continue
		}
		row.Reached++
		row.Rcode = a.rcode
		if s.plainDNS && a.rcode == 5 {
			refused++
		}
		times = append(times, ms(a.d))
	}
	st := statsOf(times)
	row.MinMs, row.MedMs = st.MinMs, st.MedMs
	switch {
	case row.Reached > 0 && refused == row.Reached:
		row.Result = "refused_unclaimed"
	case row.Reached > 0:
		row.Result = "reached"
	default:
		row.Result = commonest(fails)
	}
	if s.expect == "open" {
		// REFUSED on DNS_IP is the node answering: the line reaches it, but is not
		// claimed. The owner is told to press the claim link; it is not a block.
		row.Expected = row.Reached > 0
	} else {
		row.Expected = row.Reached == 0
	}
	return row
}

func commonest(m map[string]int) string {
	if len(m) == 0 {
		return KindOther
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys[0]
}

// tcpConnect is a plain connect to a PROXY_IP port, closed at once.
func (c *Config) tcpConnect(ctx context.Context, port int) attempt {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	start := time.Now()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", c.proxyAddr(port))
	if err != nil {
		return attempt{kind: classify(err), d: time.Since(start)}
	}
	_ = conn.Close()
	return attempt{kind: KindOK, d: time.Since(start)}
}

// quicHandshake tries a QUIC handshake with h3 on PROXY_IP. UDP 443 is closed there
// on purpose, so a browser falls back to TCP for a redirected site (T-056), and the
// row expects it to fail.
func (c *Config) quicHandshake(ctx context.Context) attempt {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	start := time.Now()
	qc, err := quic.DialAddr(ctx, c.proxyAddr(c.Ports.ProxyQUIC), &tls.Config{
		ServerName:         c.NoGrantName,
		NextProtos:         []string{"h3"},
		InsecureSkipVerify: true, //nolint:gosec // only whether the port answers is measured
		MinVersion:         tls.VersionTLS13,
	}, &quic.Config{HandshakeIdleTimeout: c.Timeout})
	if err != nil {
		return attempt{kind: classify(err), d: time.Since(start)}
	}
	_ = qc.CloseWithError(0, "")
	return attempt{kind: KindOK, d: time.Since(start)}
}
