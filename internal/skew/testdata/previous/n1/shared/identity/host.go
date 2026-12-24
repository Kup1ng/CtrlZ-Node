package identity

import (
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/names"
)

type HostKind uint8

const (
	HostOutOfZone HostKind = iota
	HostApex
	HostVerify
	HostReserved
	HostMalformed
	HostResolver
)

func (k HostKind) String() string {
	switch k {
	case HostOutOfZone:
		return "out_of_zone"
	case HostApex:
		return "apex"
	case HostVerify:
		return "verify"
	case HostReserved:
		return "reserved"
	case HostMalformed:
		return "malformed"
	case HostResolver:
		return "resolver"
	}
	return "unknown"
}

type Host struct {
	Kind   HostKind
	Label  string
	Name   string
	RID    string
	Client string
}

func reservedName(s string) bool {
	switch s {

	case "verify", "myip", "_acme-challenge", "_acme-challenge.verify", "ns1", "ns2", "ns3", "ns4":
		return true
	}
	return false
}

func ParseHost(host string, zones []names.Name) Host {
	host = lowerASCII(host)
	host = stripPort(host)
	host = strings.TrimSuffix(host, ".")

	var zone string
	var left string
	var apex bool
	for i := range zones {
		z := zones[i].String()
		if host == z {
			zone, apex = z, true
			break
		}
		if strings.HasSuffix(host, "."+z) {
			zone = z
			left = host[:len(host)-len(z)-1]
			break
		}
	}
	if zone == "" {
		return Host{Kind: HostOutOfZone}
	}
	if apex {
		return Host{Kind: HostApex}
	}
	if label, ok := strings.CutSuffix(left, ".verify"); ok && ValidVerifyLabel(label) {
		return Host{Kind: HostVerify, Label: label}
	}
	if reservedName(left) {
		return Host{Kind: HostReserved, Name: left}
	}
	if strings.Contains(left, ".") || len(left) < ResolverIDLen {
		return Host{Kind: HostMalformed}
	}
	rid := left[:ResolverIDLen]
	if !ValidResolverID(rid) {
		return Host{Kind: HostMalformed}
	}
	if len(left) == ResolverIDLen {
		return Host{Kind: HostResolver, RID: rid}
	}
	if left[ResolverIDLen] != '-' || !ValidClient(left[ResolverIDLen+1:]) {
		return Host{Kind: HostMalformed}
	}
	return Host{Kind: HostResolver, RID: rid, Client: left[ResolverIDLen+1:]}
}

func lowerASCII(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
			b := []byte(s)
			for j := i; j < len(b); j++ {
				if b[j] >= 'A' && b[j] <= 'Z' {
					b[j] += 'a' - 'A'
				}
			}
			return string(b)
		}
	}
	return s
}

func stripPort(h string) string {
	i := strings.LastIndexByte(h, ':')
	if i < 0 || strings.Count(h, ":") != 1 || i == len(h)-1 {
		return h
	}
	for j := i + 1; j < len(h); j++ {
		if h[j] < '0' || h[j] > '9' {
			return h
		}
	}
	return h[:i]
}

type DoHPath struct {
	Form   byte
	RID    string
	Token  string
	Client string
}

func ParseDoHPath(path string) (DoHPath, error) {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		path = path[:i]
	}
	if !strings.HasPrefix(path, "/") {
		return DoHPath{}, ErrBadPath
	}
	segs := strings.Split(lowerASCII(path[1:]), "/")
	switch len(segs[0]) {
	case DoHTokenLen:
		if len(segs) > 2 || !ValidDoHToken(segs[0]) {
			return DoHPath{}, ErrBadPath
		}
		p := DoHPath{Form: 'A', Token: segs[0]}
		if len(segs) == 2 {
			if !ValidClient(segs[1]) {
				return DoHPath{}, ErrBadPath
			}
			p.Client = segs[1]
		}
		return p, nil
	case ResolverIDLen:
		if len(segs) < 2 || len(segs) > 3 || !ValidResolverID(segs[0]) || !ValidDoHToken(segs[1]) {
			return DoHPath{}, ErrBadPath
		}
		p := DoHPath{Form: 'B', RID: segs[0], Token: segs[1]}
		if len(segs) == 3 {
			if !ValidClient(segs[2]) {
				return DoHPath{}, ErrBadPath
			}
			p.Client = segs[2]
		}
		return p, nil
	}
	return DoHPath{}, ErrBadPath
}

type DoHTarget struct {
	RID    string
	Token  string
	Client string
}

func ResolveDoH(path, authority string, zones []names.Name) (DoHTarget, error) {
	p, err := ParseDoHPath(path)
	if err != nil {
		return DoHTarget{}, err
	}
	h := ParseHost(authority, zones)
	t := DoHTarget{Token: p.Token, Client: p.Client}
	switch p.Form {
	case 'A':
		if h.Kind != HostResolver {
			return DoHTarget{}, ErrBadPath
		}
		t.RID = h.RID
	case 'B':
		t.RID = p.RID
		if h.Kind != HostResolver || h.RID != p.RID {
			return t, nil
		}
	}
	if t.Client == "" {
		t.Client = h.Client
	}
	return t, nil
}
