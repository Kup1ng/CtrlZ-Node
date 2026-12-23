package field

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

// InjectionRow is one resolver path asked for one name that the line is known to
// answer with a made-up address. Only the class of the answer is kept.
type InjectionRow struct {
	Path     string  `json:"path"`
	Name     string  `json:"name"`
	Attempts int     `json:"attempts"`
	Failed   int     `json:"failed"`
	NXDomain int     `json:"nxdomain,omitempty"`
	Injected int     `json:"injected"`          // answers with an address in 10.10.34.0/24
	Private  int     `json:"other_private"`     // private, loopback or link-local, not injected
	Refused  int     `json:"refused,omitempty"` // Plain DNS on DNS_IP of an unclaimed line
	MedMs    float64 `json:"median_ms,omitempty"`
}

// InjectionReport is the Injection part.
type InjectionReport struct {
	Rows []InjectionRow `json:"rows"`
	// InjectedPaths lists the paths on which any name came back injected: the answer
	// to "which paths does the DPI reach".
	InjectedPaths []string `json:"injected_paths"`
}

type injPath struct {
	name string
	ask  func(ctx context.Context, name string) Reply
}

// systemLookup asks the resolver of this laptop, the one a browser here uses.
func systemLookup(ctx context.Context, name string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip4", name)
}

var injectedNet = netip.MustParsePrefix("10.10.34.0/24")

// RunInjection asks each resolver path for each name (15.8, Injection).
func (c *Config) RunInjection(ctx context.Context) *InjectionReport {
	q := &Querier{c}
	enc := func(p Proto, ip netip.Addr) func(context.Context, string) Reply {
		return func(ctx context.Context, n string) Reply { return q.Ask(ctx, p, ip, n) }
	}
	paths := []injPath{{"system", func(ctx context.Context, n string) Reply {
		ctx, cancel := context.WithTimeout(ctx, c.Timeout)
		defer cancel()
		start := time.Now()
		a, err := c.Lookup(ctx, n)
		var de *net.DNSError
		switch {
		case errors.As(err, &de) && de.IsNotFound:
			return Reply{Kind: KindOK, Rcode: 3, TTL: -1, Total: time.Since(start)}
		case err != nil:
			return Reply{Kind: classify(err), TTL: -1, Failed: time.Since(start)}
		}
		return Reply{Kind: KindOK, A: a, TTL: -1, Total: time.Since(start)}
	}}}
	paths = append(paths,
		injPath{"plain-udp", enc(PlainUDP, c.DNSIP)},
		injPath{"plain-tcp", enc(PlainTCP, c.DNSIP)},
	)
	if c.FreeIP.IsValid() {
		paths = append(paths, injPath{"free-udp", enc(PlainUDP, c.FreeIP)}, injPath{"free-tcp", enc(PlainTCP, c.FreeIP)})
	}
	paths = append(paths,
		injPath{"doh", enc(DoH, c.DNSIP)}, injPath{"dot", enc(DoT, c.DNSIP)},
		injPath{"doq", enc(DoQ, c.DNSIP)}, injPath{"doh3", enc(DoH3, c.DNSIP)},
	)
	for i, r := range c.Resolvers {
		// Named by number: the address of a resolver is not for the report.
		paths = append(paths, injPath{fmt.Sprintf("resolver%d", i+1), func(ctx context.Context, n string) Reply {
			return q.AskResolver(ctx, r, n)
		}})
	}

	rep := &InjectionReport{InjectedPaths: []string{}}
	for _, p := range paths {
		hit := false
		for _, name := range c.InjectionNames {
			row := InjectionRow{Path: p.name, Name: name}
			var times []float64
			for i := 0; i < c.Repeat && ctx.Err() == nil; i++ {
				row.Attempts++
				r := p.ask(ctx, name)
				if !r.OK() {
					row.Failed++
					continue
				}
				times = append(times, ms(r.Total))
				if r.Rcode == 3 {
					row.NXDomain++
				}
				if r.Rcode == 5 {
					row.Refused++
				}
				inj, priv := false, false
				for _, a := range r.A {
					switch {
					case injectedNet.Contains(a):
						inj = true
					case a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast() || a.IsUnspecified():
						priv = true
					}
				}
				if inj {
					row.Injected++
				} else if priv {
					row.Private++
				}
			}
			row.MedMs = statsOf(times).MedMs
			hit = hit || row.Injected > 0
			rep.Rows = append(rep.Rows, row)
		}
		if hit {
			rep.InjectedPaths = append(rep.InjectedPaths, p.name)
		}
	}
	return rep
}
