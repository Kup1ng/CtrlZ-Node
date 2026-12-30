package field

import (
	"context"
	"fmt"
)

// The PROXY_IP block part (T-006): we drop PROXY_IP on the node over SSH at a mark;
// DNS-only and Block answers must go on unchanged, and only the proxy ports go dark.

// PBConn is a connect to a PROXY_IP port.
type PBConn struct {
	Port    int    `json:"port"`
	Outcome string `json:"outcome"`
}

// PBCell is one question by one way of asking. Name is "dns" for the ordinary name
// and "blocked" for the name the Endpoint blocks; the names themselves stay out.
type PBCell struct {
	Path       string `json:"path"`
	Name       string `json:"name"`
	Outcome    string `json:"outcome"`
	Rcode      int    `json:"rcode"`
	Answers    int    `json:"answers"`
	HasProxyIP bool   `json:"answer_is_proxy_ip"`
	Same       *bool  `json:"same_as_before,omitempty"`
}

// PBPhase is the node as measured before the drop, while dropped, and after.
type PBPhase struct {
	Phase string   `json:"phase"`
	Proxy []PBConn `json:"proxy"`
	DNS   []PBCell `json:"dns"`
}

// ProxyBlockReport is the part.
type ProxyBlockReport struct {
	Phases       []PBPhase `json:"phases"`
	ProxyDark    bool      `json:"proxy_dark_while_dropped"`
	DNSUnchanged bool      `json:"dns_unchanged_while_dropped"`
	Notes        []string  `json:"notes,omitempty"`
}

type pbSnap struct {
	phase PBPhase
	sets  map[string]string // path/name -> class of the answer (kind, rcode, any address, PROXY_IP)
}

func (c *Config) pbSnapshot(ctx context.Context, phase string) pbSnap {
	q := &Querier{c}
	s := pbSnap{phase: PBPhase{Phase: phase}, sets: map[string]string{}}
	for _, port := range []int{c.Ports.ProxyHTTP, c.Ports.ProxyTLS} {
		a := c.tcpConnect(ctx, port)
		s.phase.Proxy = append(s.phase.Proxy, PBConn{Port: port, Outcome: a.kind})
	}
	names := []struct{ label, name string }{{"dns", c.DNSName}}
	if c.BlockedName != "" {
		names = append(names, struct{ label, name string }{"blocked", c.BlockedName})
	}
	paths := []struct {
		key string
		p   Proto
	}{{"plain-udp", PlainUDP}, {"plain-tcp", PlainTCP}, {"doh", DoH}, {"dot", DoT}, {"doq", DoQ}, {"doh3", DoH3}}
	for _, p := range paths {
		for _, n := range names {
			r := q.Ask(ctx, p.p, c.DNSIP, n.name)
			cell := PBCell{Path: p.key, Name: n.label, Outcome: r.Kind, Rcode: r.Rcode, Answers: len(r.A), HasProxyIP: c.redirectedTo(r)}
			s.phase.DNS = append(s.phase.DNS, cell)
			s.sets[p.key+"/"+n.label] = fmt.Sprintf("%s|%d|%t|%t", r.Kind, r.Rcode, len(r.A) > 0, cell.HasProxyIP)
		}
	}
	return s
}

// RunProxyBlock measures the node three times: before, while we hold PROXY_IP down,
// and after it is back.
func (c *Config) RunProxyBlock(ctx context.Context, m *marker) *ProxyBlockReport {
	before := c.pbSnapshot(ctx, "before")
	m.Step(ctx, PartProxyBlock, "drop_proxy_ip", "drop PROXY_IP on the node now")
	during := c.pbSnapshot(ctx, "dropped")
	m.Step(ctx, PartProxyBlock, "restore_proxy_ip", "bring PROXY_IP back now")
	after := c.pbSnapshot(ctx, "restored")

	rep := &ProxyBlockReport{ProxyDark: true, DNSUnchanged: true}
	// "Dark while dropped" proves the drop only when every proxy port answered before it.
	for _, pc := range before.phase.Proxy {
		if pc.Outcome != KindOK {
			rep.ProxyDark = false
			rep.Notes = append(rep.Notes, "PROXY_IP did not answer on every proxy port before the drop: proxy_dark_while_dropped is false because the drop was not measured")
			break
		}
	}
	for _, s := range []*pbSnap{&during, &after} {
		for i := range s.phase.DNS {
			cell := &s.phase.DNS[i]
			same := before.sets[cell.Path+"/"+cell.Name] == s.sets[cell.Path+"/"+cell.Name]
			cell.Same = &same
			if s.phase.Phase == "dropped" && !same {
				rep.DNSUnchanged = false
			}
		}
	}
	for _, pc := range during.phase.Proxy {
		if pc.Outcome == KindOK {
			rep.ProxyDark = false
		}
	}
	rep.Phases = []PBPhase{before.phase, during.phase, after.phase}
	if c.BlockedName == "" {
		// Without it the comparison covers the plain name only: say so, or a reader
		// takes dns_unchanged as proof that Block answers survived the drop.
		rep.Notes = append(rep.Notes, "no --blocked-name: the Block answer was not measured, dns_unchanged covers the plain name only")
	}
	return rep
}
