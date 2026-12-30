package policy

import (
	"encoding/binary"
	"net/netip"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/names"
)

type SynthIn struct {
	Name   names.Name
	QType  uint16
	Action Action
	Eff    *blob.Effective

	TargetKind TargetKind
	V4, V6     netip.Addr
	Host       names.Name
	HostAnswer *TrueAnswer

	Proxy []netip.Addr
}

type SynthOut struct {
	Answer    Answer
	WantGrant bool
	GrantKind uint8
}

func Synthesize(in *SynthIn) SynthOut {
	qt := in.QType
	if qt == TypeANY {
		qt = TypeA
	}
	if in.Action == ActionBlock {
		return synthBlock(in, qt)
	}
	return synthRedirect(in, qt)
}

func synthBlock(in *SynthIn, qt uint16) SynthOut {
	e := in.Eff
	ttl := e.BlockTTL
	switch e.BlockResponse {
	case blob.BlockNXDomain:
		return SynthOut{Answer: negative(in.Name, RCodeNXDomain, ttl)}
	case blob.BlockRefused:
		return SynthOut{Answer: Answer{RCode: RCodeRefused}}
	case blob.BlockBranded:
		if qt == TypeA {
			return proxyAnswer(in, ttl, GrantBlockPage)
		}
		return SynthOut{Answer: negative(in.Name, RCodeNoError, ttl)}
	case blob.BlockCustom:
		switch qt {
		case TypeA:
			if e.BlockV4 != ([4]byte{}) {
				return SynthOut{Answer: addrAnswer(in.Name, TypeA, ttl, e.BlockV4[:])}
			}
		case TypeAAAA:
			if e.BlockV6 != ([16]byte{}) {
				return SynthOut{Answer: addrAnswer(in.Name, TypeAAAA, ttl, e.BlockV6[:])}
			}
		}
		return SynthOut{Answer: negative(in.Name, RCodeNoError, ttl)}
	}

	switch qt {
	case TypeA:
		return SynthOut{Answer: addrAnswer(in.Name, TypeA, ttl, make([]byte, 4))}
	case TypeAAAA:
		return SynthOut{Answer: addrAnswer(in.Name, TypeAAAA, ttl, make([]byte, 16))}
	}
	return SynthOut{Answer: negative(in.Name, RCodeNoError, ttl)}
}

func synthRedirect(in *SynthIn, qt uint16) SynthOut {
	ttl := in.Eff.RedirectTTL
	switch in.TargetKind {
	case TargetIP:
		switch {
		case qt == TypeA && in.V4.IsValid():
			a := in.V4.As4()
			return SynthOut{Answer: addrAnswer(in.Name, TypeA, ttl, a[:])}
		case qt == TypeAAAA && in.V6.IsValid():
			a := in.V6.As16()
			return SynthOut{Answer: addrAnswer(in.Name, TypeAAAA, ttl, a[:])}
		}
		return SynthOut{Answer: negative(in.Name, RCodeNoError, ttl)}
	case TargetHost:
		cname := RR{Name: in.Name, Type: TypeCNAME, Class: ClassIN, TTL: ttl, Data: append([]byte(nil), in.Host.Wire()...)}
		out := Answer{Answer: []RR{cname}}
		if (qt == TypeA || qt == TypeAAAA) && in.HostAnswer != nil && !in.HostAnswer.Failed {
			for i := range in.HostAnswer.Answer {
				r := in.HostAnswer.Answer[i]
				if r.Type == qt || r.Type == TypeCNAME {
					r.TTL = ttl
					out.Answer = append(out.Answer, r)
				}
			}
		}
		return SynthOut{Answer: out}
	}

	if qt == TypeA {
		return proxyAnswer(in, ttl, GrantRedirect)
	}
	return SynthOut{Answer: negative(in.Name, RCodeNoError, ttl)}
}

func proxyAnswer(in *SynthIn, ttl uint32, kind uint8) SynthOut {
	if ttl > MaxProxyTTL {
		ttl = MaxProxyTTL
	}
	var rrs []RR
	for _, a := range in.Proxy {
		if a.Is4() {
			v := a.As4()
			rrs = append(rrs, RR{Name: in.Name, Type: TypeA, Class: ClassIN, TTL: ttl, Data: v[:]})
		}
	}
	if len(rrs) == 0 {
		if kind == GrantBlockPage {
			return SynthOut{Answer: addrAnswer(in.Name, TypeA, in.Eff.BlockTTL, make([]byte, 4))}
		}
		return SynthOut{Answer: Answer{RCode: RCodeServFail}}
	}
	return SynthOut{Answer: Answer{Answer: rrs}, WantGrant: true, GrantKind: kind}
}

func addrAnswer(n names.Name, typ uint16, ttl uint32, data []byte) Answer {
	return Answer{Answer: []RR{{Name: n, Type: typ, Class: ClassIN, TTL: ttl, Data: append([]byte(nil), data...)}}}
}

func negative(qname names.Name, rcode uint16, ttl uint32) Answer {
	return Answer{RCode: rcode, Authority: []RR{SyntheticSOA(qname, ttl)}}
}

func SyntheticSOA(qname names.Name, ttl uint32) RR {
	d := []byte("\x02ns\x07invalid\x00\x0ahostmaster\x07invalid\x00")
	d = binary.BigEndian.AppendUint32(d, 1)
	d = binary.BigEndian.AppendUint32(d, 3600)
	d = binary.BigEndian.AppendUint32(d, 600)
	d = binary.BigEndian.AppendUint32(d, 86400)
	d = binary.BigEndian.AppendUint32(d, ttl)
	return RR{Name: qname, Type: TypeSOA, Class: ClassIN, TTL: ttl, Data: d}
}

func HINFOAnswer(qname names.Name) Answer {
	return Answer{Answer: []RR{{Name: qname, Type: TypeHINFO, Class: ClassIN, TTL: 3600, Data: []byte("\x07RFC8482\x00")}}}
}
