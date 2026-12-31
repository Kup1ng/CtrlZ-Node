package unbound

// The health probe of a node resolver: what a root one-shot asks an Unbound before and after it
// installs a new package (p6-ops 7.3, 11.4). Three questions, by what each needs:
//
//   - `localhost. A` is answered from the zone Unbound builds in, before the validator and the
//     iterator. It needs nothing, so it always holds, and it says nothing about resolving: an
//     Unbound whose validation or recursion is broken answers it too.
//   - `. SOA` goes through the iterator and is validated against the trust anchor. With the local
//     root zone in the configuration it needs no network.
//   - a fresh random name under com, net or org needs the network.
//
// What the last two may be held against is the caller's (internal/upgrade): a failure that the
// line out of the country explains must not take a good package back.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/miekg/dns"
)

// probeName is answered by Unbound itself, from the `localhost.` zone it builds in (the template
// does not switch it off, and probe_lab_test.go holds the real binary to that). So the answer
// needs no root server, no upstream and no line out of the country.
const probeName = "localhost."

// probeTimeout is one try of the localhost question, recursionTimeout one of a question that may
// have to ask other servers. The caller's health budget decides how many tries there are.
const (
	probeTimeout     = 2 * time.Second
	recursionTimeout = 5 * time.Second
)

// probeUDP is the reply size the probe offers, so that no answer to it is truncated.
const probeUDP = 1232

// ProbeLocalhost asks the resolver at addr for `localhost. A` over UDP and takes only what a
// working Unbound gives: a reply to this query, not truncated, NOERROR, the question echoed and
// 127.0.0.1 in the answer. "Something replied" is not enough: a new Unbound that starts and
// answers SERVFAIL or REFUSED to everything would be kept.
func ProbeLocalhost(ctx context.Context, addr string) error {
	r, err := exchange(ctx, addr, probeName, dns.TypeA, probeTimeout)
	if err != nil {
		return err
	}
	if r.Rcode != dns.RcodeSuccess {
		return rcodeError(r, "NOERROR")
	}
	loopback := net.IPv4(127, 0, 0, 1)
	for _, rr := range r.Answer {
		a, ok := rr.(*dns.A)
		if ok && a.Hdr.Class == dns.ClassINET && dns.CanonicalName(a.Hdr.Name) == probeName && a.A.Equal(loopback) {
			return nil
		}
	}
	return errors.New("the answer holds no 127.0.0.1 for localhost")
}

// ProbeRootSOA asks the resolver at addr for `. SOA` and takes NOERROR with the SOA of the root.
// Unbound validates that answer against the trust anchor it loaded, so a broken anchor, validator
// or iterator shows as SERVFAIL.
func ProbeRootSOA(ctx context.Context, addr string) error {
	r, err := exchange(ctx, addr, ".", dns.TypeSOA, recursionTimeout)
	if err != nil {
		return err
	}
	if r.Rcode != dns.RcodeSuccess {
		return rcodeError(r, "NOERROR")
	}
	for _, rr := range r.Answer {
		if soa, ok := rr.(*dns.SOA); ok && soa.Hdr.Name == "." && soa.Hdr.Class == dns.ClassINET {
			return nil
		}
	}
	return errors.New("the answer holds no SOA of the root")
}

// ProbeRandomName asks the resolver at addr for a name nobody has asked before, under com, net or
// org, so no cache can answer it. NOERROR and NXDOMAIN both mean the resolver reached an answer.
func ProbeRandomName(ctx context.Context, addr string) error {
	name, err := randomName()
	if err != nil {
		return err
	}
	r, err := exchange(ctx, addr, name, dns.TypeA, recursionTimeout)
	if err != nil {
		return err
	}
	if r.Rcode != dns.RcodeSuccess && r.Rcode != dns.RcodeNameError {
		return rcodeError(r, "NOERROR or NXDOMAIN")
	}
	return nil
}

// randomName is a fresh name under one of three large zones, so that one zone's trouble is not
// taken for the resolver's on every try.
func randomName() (string, error) {
	var b [17]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	tld := [...]string{"com", "net", "org"}[int(b[16])%3]
	return hex.EncodeToString(b[:16]) + "." + tld + ".", nil
}

// exchange asks addr over UDP and takes only a whole reply to this question. The client drops a
// reply with another id and waits on, so a wrong id ends as a timeout.
func exchange(ctx context.Context, addr, name string, qtype uint16, timeout time.Duration) (*dns.Msg, error) {
	q := new(dns.Msg)
	q.SetQuestion(name, qtype) // recursion desired: the node's access-control refuses a query without it
	q.SetEdns0(probeUDP, false)
	c := &dns.Client{Net: "udp", Timeout: timeout}
	r, _, err := c.ExchangeContext(ctx, q, addr)
	if err != nil {
		return nil, err
	}
	switch {
	case !r.Response || r.Opcode != dns.OpcodeQuery:
		return nil, errors.New("the answer is not a reply to a query")
	case r.Truncated:
		return nil, errors.New("the answer is truncated")
	case len(r.Question) != 1 || !dns.IsFqdn(r.Question[0].Name) || dns.CanonicalName(r.Question[0].Name) != dns.CanonicalName(name) ||
		r.Question[0].Qtype != qtype || r.Question[0].Qclass != dns.ClassINET:
		return nil, errors.New("the answer does not echo the question")
	}
	return r, nil
}

// rcodeError names the code, because the operator reads it in the output of the upgrade that was
// rolled back.
func rcodeError(r *dns.Msg, want string) error {
	return fmt.Errorf("the answer is %s, not %s", dns.RcodeToString[r.Rcode], want)
}
