package unbound

// The same walk a resolver with an empty cache makes, made without one. It tells "this Unbound
// cannot resolve" from "nothing can be reached from here" (a national cut, a broken line), so that
// the second never takes a good package back (p6-ops 7.3). A process left running the old package
// would not do for this: its cache answers what a new process has to fetch, and the agent restarts
// it onto the new files within seconds of an install (restartIfStale).

import (
	"context"
	"errors"
	"io"
	mrand "math/rand/v2"
	"net/netip"
	"os"
	"time"

	"github.com/miekg/dns"
)

const (
	// outsideTries is how many root servers, and how many servers of each referral, are asked: one
	// lost datagram or one dead server must not read as a cut.
	outsideTries   = 3
	outsideTimeout = 2 * time.Second
)

// RootServers reads the IPv4 addresses of the root servers, port 53, from a root hints file.
func RootServers(hints string) ([]netip.AddrPort, error) {
	f, err := os.Open(hints)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	zp := dns.NewZoneParser(io.LimitReader(f, 64<<10), ".", "")
	var out []netip.AddrPort
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		if a, is := rr.(*dns.A); is {
			if ip, fine := netip.AddrFromSlice(a.A.To4()); fine {
				out = append(out, netip.AddrPortFrom(ip, 53))
			}
		}
	}
	if err := zp.Err(); err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, errors.New("unbound: the root hints name no server")
	}
	return out, nil
}

// ProbeOutside asks a root server for a random name under com, net or org and follows the referral
// one step. nil means the outside answers. Only the walk a real hierarchy gives counts: a referral
// with glue from the root, then an authoritative answer, neither offering recursion. A root never
// answers for such a name itself, so whatever does is a box on the way that took port 53 over, and
// it is not the outside. One who is on the path and forges both steps can still make a good package
// look broken and hold a node on the older one; the exit then says so and the old set serves.
func ProbeOutside(ctx context.Context, roots []netip.AddrPort) error {
	name, err := randomName()
	if err != nil {
		return err
	}
	for i, n := range mrand.Perm(len(roots)) {
		if i == outsideTries {
			break
		}
		r, err := askAuthority(ctx, roots[n], name)
		if err != nil {
			continue
		}
		for _, next := range glue(r, roots[n].Port()) {
			if a, err := askAuthority(ctx, next, name); err == nil && a.Authoritative {
				return nil
			}
		}
	}
	return errors.New("no server outside answers")
}

// askAuthority asks without recursion and takes NOERROR or NXDOMAIN from a server that does not
// offer to recurse.
func askAuthority(ctx context.Context, at netip.AddrPort, name string) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(name, dns.TypeA)
	q.RecursionDesired = false
	q.SetEdns0(probeUDP, false)
	c := &dns.Client{Net: "udp", Timeout: outsideTimeout}
	r, _, err := c.ExchangeContext(ctx, q, at.String())
	if err != nil {
		return nil, err
	}
	if !r.Response || r.RecursionAvailable || r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
		return nil, errors.New("not an answer of an authority")
	}
	return r, nil
}

// glue is the IPv4 addresses a referral gives for its servers, at most outsideTries, on port.
func glue(r *dns.Msg, port uint16) []netip.AddrPort {
	referral := false
	for _, rr := range r.Ns {
		if _, ok := rr.(*dns.NS); ok {
			referral = true
		}
	}
	if !referral {
		return nil
	}
	var out []netip.AddrPort
	for _, rr := range r.Extra {
		if a, ok := rr.(*dns.A); ok && len(out) < outsideTries {
			if ip, fine := netip.AddrFromSlice(a.A.To4()); fine {
				out = append(out, netip.AddrPortFrom(ip, port))
			}
		}
	}
	return out
}
