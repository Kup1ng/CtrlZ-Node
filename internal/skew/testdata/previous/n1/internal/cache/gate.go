package cache

import (
	"net/netip"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
)

type Gate struct {
	Allow []netip.Prefix
}

type Verdict struct {
	OK    bool
	Class netclass.Class
}

var privateSuffixes = []string{
	"local", "localhost", "lan", "home", "internal", "intranet", "corp", "private",
	"localdomain", "home.arpa", "in-addr.arpa", "ip6.arpa", "invalid",
}

func publicName(n names.Name) bool {
	if n.Labels() < 2 {
		return false
	}
	for _, s := range privateSuffixes {
		sn, err := names.FromString(s)
		if err != nil {
			continue
		}
		if n.Labels() >= sn.Labels() && string(n.SuffixWire(sn.Labels())) == string(sn.Wire()) {
			return false
		}
	}
	return true
}

func (g *Gate) allowed(a netip.Addr) bool {
	for _, p := range g.Allow {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func (g *Gate) Check(qname names.Name, a *policy.TrueAnswer) Verdict {
	public := publicName(qname)
	for _, sec := range [][]policy.RR{a.Answer, a.Authority} {
		for i := range sec {
			for _, addr := range rrAddrs(&sec[i]) {
				c := netclass.ClassOf(addr)
				bad := c == netclass.Injected || (public && (c == netclass.Private || c == netclass.CGNAT || c == netclass.Loopback))
				if bad && !g.allowed(addr) {
					return Verdict{Class: c}
				}
			}
		}
	}
	return Verdict{OK: true}
}

func rrAddrs(r *policy.RR) []netip.Addr {
	if a, ok := r.Addr(); ok {
		return []netip.Addr{a}
	}
	if r.Type == policy.TypeHTTPS || r.Type == policy.TypeSVCB {
		return svcHints(r.Data)
	}
	return nil
}

func svcHints(d []byte) []netip.Addr {
	if len(d) < 3 {
		return nil
	}
	off := 2
	for off < len(d) {
		l := int(d[off])
		switch {
		case l == 0:
			off++
			goto params
		case l&0xC0 == 0xC0:
			off += 2
			goto params
		case l&0xC0 != 0:
			return nil
		}
		off += 1 + l
	}
	return nil
params:
	var out []netip.Addr
	for off+4 <= len(d) {
		key := int(d[off])<<8 | int(d[off+1])
		n := int(d[off+2])<<8 | int(d[off+3])
		off += 4
		if off+n > len(d) {
			return out
		}
		v := d[off : off+n]
		off += n
		switch {
		case key == 4 && n%4 == 0:
			for i := 0; i+4 <= n; i += 4 {
				out = append(out, netip.AddrFrom4([4]byte(v[i:i+4])))
			}
		case key == 6 && n%16 == 0:
			for i := 0; i+16 <= n; i += 16 {
				out = append(out, netip.AddrFrom16([16]byte(v[i:i+16])))
			}
		}
	}
	return out
}

func PublicName(n names.Name) bool { return publicName(n) }
