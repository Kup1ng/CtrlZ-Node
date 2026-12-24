package policy

import (
	"context"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"
)

const rewriteNegTTL = 60

func copyRRs(in []RR) []RR {
	if in == nil {
		return nil
	}
	return append([]RR(nil), in...)
}

func (ev *eval) shapeBypass(ctx context.Context, f *Final, ans *TrueAnswer, r Resolver) {
	in := ev.in
	if in.QType == TypeANY {

		f.Answer = HINFOAnswer(in.Name)
		return
	}
	if ans == nil || ans.Failed {
		f.Answer = Answer{RCode: RCodeServFail}
		return
	}

	if ev.bogusRefused(ans) {
		f.Answer = Answer{RCode: RCodeServFail}
		return
	}
	out := Answer{RCode: ans.RCode, Answer: copyRRs(ans.Answer), Authority: copyRRs(ans.Authority)}
	val := ans.Validation
	modified := false

	var rewritten names.Name
	isRewritten := false

	if target, ok := ev.rewriteTarget(in.Name); ok {
		switch in.QType {
		case TypeA, TypeAAAA:
			var t *TrueAnswer
			if r != nil {
				t, _ = r.Lookup(ctx, target, in.QType, ev.params)
			}
			f.Flags |= FlagSafeSearch

			if t == nil || t.Failed || ev.bogusRefused(t) {
				f.Answer = Answer{RCode: RCodeServFail}
				return
			}
			rewritten, isRewritten = target, in.QType == TypeAAAA
			out = Answer{RCode: t.RCode, Authority: copyRRs(t.Authority)}
			for _, rr := range t.Answer {
				if rr.Type == in.QType {
					rr.Name = in.Name
					out.Answer = append(out.Answer, rr)
				}
			}
			val = t.Validation
			modified = true
		case TypeHTTPS, TypeSVCB:

			f.Flags |= FlagSafeSearch
			out = negative(in.Name, RCodeNoError, rewriteNegTTL)
			modified = true
		}
	}

	rebind := ev.eff.Rebind && (f.Stage == StageDefault || f.Flags&FlagLocationUnavailable != 0)
	blockRebind := func() {
		so := Synthesize(&SynthIn{Name: in.Name, QType: in.QType, Action: ActionBlock, Eff: ev.eff, Proxy: ev.proxyIPs()})
		f.Action = ActionBlock
		f.Flags |= FlagRebindBlocked
		f.Answer, f.WantGrant, f.GrantKind = so.Answer, so.WantGrant, so.GrantKind

		if f.WantGrant {
			f.PageHash = ev.eff.BlockPageHash
		}
	}
	if rebind && out.RCode == RCodeNoError && hasPrivateAddr(out.Answer) {
		blockRebind()
		return
	}

	if ev.eff.DNS64 && in.QType == TypeAAAA && out.RCode == RCodeNoError && !hasType(out.Answer, TypeAAAA) && r != nil {

		lookupName := in.Name
		if isRewritten {
			lookupName = rewritten
		}
		if t, err := r.Lookup(ctx, lookupName, TypeA, ev.params); err == nil && t != nil && !t.Failed && t.RCode == RCodeNoError && !ev.bogusRefused(t) {

			if rebind && hasPrivateAddr(t.Answer) {
				blockRebind()
				return
			}
			var syn []RR
			found := false
			for _, rr := range t.Answer {
				switch rr.Type {
				case TypeCNAME:

					if !isRewritten {
						syn = append(syn, rr)
					}
				case TypeA:
					if len(rr.Data) == 4 {
						if isRewritten {
							rr.Name = in.Name
						}
						d := make([]byte, 16)
						copy(d, []byte{0x00, 0x64, 0xff, 0x9b})
						copy(d[12:], rr.Data)
						rr.Type, rr.Data = TypeAAAA, d
						syn = append(syn, rr)
						found = true
					}
				}
			}
			if found {
				out.Answer, out.Authority = syn, nil
				modified = true
			}
		}
	}

	if ev.eff.Flatten && (in.QType == TypeA || in.QType == TypeAAAA) && hasType(out.Answer, TypeCNAME) && hasType(out.Answer, in.QType) {
		min := uint32(0xFFFFFFFF)
		for _, rr := range out.Answer {
			if rr.Type != TypeRRSIG && rr.TTL < min {
				min = rr.TTL
			}
		}
		var flat []RR
		for _, rr := range out.Answer {
			if rr.Type == in.QType {
				rr.Name, rr.TTL = in.Name, min
				flat = append(flat, rr)
			}
		}
		out.Answer = flat
		modified = true
	}

	if ev.eff.HasBypassTTL {
		for i := range out.Answer {
			out.Answer[i].TTL = ev.eff.BypassTTL
		}
	}

	if ev.params.ECS.IsValid() {
		out.ECS = &ECSEcho{Source: ev.params.ECS, Scope: ans.ECSScope}
	}

	if val == Bogus && !ev.params.EffectiveCD {
		f.Answer = Answer{RCode: RCodeServFail}
		return
	}
	out.AD = !modified && val == Secure && !ev.params.EffectiveCD && (in.DO || in.AD)
	if !in.DO || modified {
		out.Answer = stripDNSSEC(out.Answer, !in.DO)
		out.Authority = stripDNSSEC(out.Authority, !in.DO)
	}
	f.Answer = out
}

func hasPrivateAddr(rrs []RR) bool {
	for i := range rrs {
		if a, ok := rrs[i].Addr(); ok && netclass.RebindPrivate(a) {
			return true
		}
		if rrs[i].Type == TypeHTTPS || rrs[i].Type == TypeSVCB {
			for _, a := range svcHints(rrs[i].Data) {
				if netclass.RebindPrivate(a) {
					return true
				}
			}
		}
	}
	return false
}

func hasType(rrs []RR, t uint16) bool {
	for i := range rrs {
		if rrs[i].Type == t {
			return true
		}
	}
	return false
}

func stripDNSSEC(rrs []RR, denial bool) []RR {
	out := rrs[:0:0]
	for _, rr := range rrs {
		switch rr.Type {
		case TypeRRSIG:
			continue
		case TypeNSEC, TypeNSEC3:
			if denial {
				continue
			}
		}
		out = append(out, rr)
	}
	return out
}
