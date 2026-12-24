package policy

import (
	"bytes"
	"context"
	"net/netip"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/locations"
	"github.com/Kup1ng/CtrlZ-Shared/names"
)

const MaxCNAMEHops = 32

func Pre(in *Input, st *Stack, env *Env) PreResult {
	return newEval(in, st, env).pre()
}

func (ev *eval) pre() PreResult {
	res := PreResult{Params: ev.params}
	res.Opts = ev.activeOptions()
	ev.initName(&ev.qcv, &ev.in.Name)
	ev.qc = &ev.qcv

	if ev.nact == 0 {

		d := decision{hit: true, action: ActionBypass, stage: StageDefault, ref: Ref{Kind: RefDefault}, target: blob.NoTarget, widenable: true}
		res.Final = ev.seal(ev.baseFinal(d))
		return res
	}
	if d := ev.level1(ev.qc); d.hit {
		return ev.conclude(res, d)
	}
	if ev.st.HasDestGeo {
		res.Deferred = true
		res.Final = ev.baseFinal(decision{})
		res.Final.Flags |= FlagDeferred
		res.Final = ev.seal(res.Final)
		return res
	}

	if d := ev.level2(func() []netip.Addr { return nil }); d.hit {
		return ev.conclude(res, d)
	}
	if d := ev.level3(ev.qc); d.hit {
		return ev.conclude(res, d)
	}
	if d := ev.level4(ev.qc, true); d.hit {
		return ev.conclude(res, d)
	}
	d := ev.defaultDecision()
	ev.tr(5, StageDefault, d.slot, true, "default")
	if !ev.st.Explicit && (d.action == ActionBlock || d.action == ActionRedirect) {

		return ev.conclude(res, d)
	}
	d = ev.neverProxied(d)
	res.Walk = true
	res.held = d
	res.Final = ev.seal(ev.baseFinal(d))
	return res
}

func (ev *eval) conclude(res PreResult, d decision) PreResult {
	f, comp := ev.complete(d, nil)
	switch comp {
	case compDone:
		res.Done = true
	case compNeedHost:
		res.SynthOnly = true
		res.held = d
	}
	res.Final = ev.seal(f)
	return res
}

func Post(ctx context.Context, in *Input, st *Stack, env *Env, pre *PreResult, ans *TrueAnswer, r Resolver) Final {
	ev := newEval(in, st, env)
	ev.initName(&ev.qcv, &ev.in.Name)
	ev.qc = &ev.qcv
	return ev.post(ctx, pre, ans, r)
}

func (ev *eval) post(ctx context.Context, pre *PreResult, ans *TrueAnswer, r Resolver) Final {
	ev.trace = pre.Final.Trace
	if pre.SynthOnly {
		return ev.finish(ctx, pre.held, nil, r)
	}
	var d decision
	walk := pre.Walk
	switch {
	case pre.Deferred:
		d, walk = ev.levels2to5(ctx, ans, r)
	case pre.Walk:
		d = pre.held
	default:

		f := pre.Final
		ev.shapeBypass(ctx, &f, ans, r)
		return ev.seal(f)
	}

	if walk && ans != nil && !ans.Failed && !ev.bogusRefused(ans) {

		for i := 1; i < len(ans.Chain) && i <= MaxCNAMEHops; i++ {

			hop := &ans.Chain[i]
			if hd := ev.explicitMatch(hop); hd.hit {
				hd.hop, hd.hopSet, hd.hopName = uint8(i), true, *hop
				d = hd
				ev.tr(0, d.stage, d.slot, true, "cname hop")
				break
			}
		}
	}
	return ev.finish(ctx, d, ans, r)
}

func PostDefault(in *Input, ans *TrueAnswer) Final {
	st := &Stack{}
	var noEnv Env
	pre := Pre(in, st, &noEnv)
	return Post(context.Background(), in, st, &noEnv, &pre, ans, nil)
}

func (ev *eval) bogusRefused(a *TrueAnswer) bool {
	return a != nil && a.Validation == Bogus && !ev.params.EffectiveCD
}

func (ev *eval) levels2to5(ctx context.Context, ans *TrueAnswer, r Resolver) (decision, bool) {
	if d := ev.level2(func() []netip.Addr { return ev.destAddrs(ctx, ans, r) }); d.hit {
		return d, false
	}
	if d := ev.level3(ev.qc); d.hit {
		return d, false
	}
	if d := ev.level4(ev.qc, true); d.hit {
		return d, false
	}
	d := ev.defaultDecision()
	ev.tr(5, StageDefault, d.slot, true, "default")
	return d, true
}

func (ev *eval) finish(ctx context.Context, d decision, ans *TrueAnswer, r Resolver) Final {
	fetch := func() *TrueAnswer {
		if r == nil {
			return nil
		}
		qt := uint16(TypeA)
		if ev.in.QType == TypeAAAA {
			qt = TypeAAAA
		}

		h, err := r.Lookup(ctx, ev.hostTarget(d), qt, ev.params)
		if err != nil {
			return nil
		}
		return h
	}
	f, comp := ev.complete(d, fetch)
	if comp == compBypass {
		ev.shapeBypass(ctx, &f, ans, r)
	}
	return ev.seal(f)
}

func Decide(ctx context.Context, in *Input, st *Stack, env *Env, r Resolver) Final {
	f, _ := DecideWithPre(ctx, in, st, env, r)
	return f
}

func DecideWithPre(ctx context.Context, in *Input, st *Stack, env *Env, r Resolver) (Final, PreResult) {
	pre := Pre(in, st, env)
	if pre.Done {
		return pre.Final, pre
	}
	var ans *TrueAnswer
	if !pre.SynthOnly {
		if in.QType == TypeANY {

			ans = &TrueAnswer{Chain: []names.Name{in.Name}}
		} else {
			a, err := r.Lookup(ctx, in.Name, in.QType, pre.Params)
			if err != nil || a == nil {
				a = &TrueAnswer{Failed: true, RCode: RCodeServFail}
			}
			ans = a
		}
	}
	return Post(ctx, in, st, env, &pre, ans, r), pre
}

type GrantOffer struct {
	Kind     uint8
	Location uint16
	DialHost names.Name
}

func AcceptGrant(in *Input, st *Stack, env *Env, r Resolver, offer GrantOffer) (Final, bool) {
	f := Decide(context.Background(), in, st, env, r)
	if !f.WantGrant || !bytes.Equal(f.DialHost.Wire(), offer.DialHost.Wire()) {
		return f, false
	}
	switch f.Action {
	case ActionBlock:

		return f, offer.Kind == GrantBlockPage
	case ActionRedirect:
		if offer.Kind != GrantRedirect {
			return f, false
		}
		if f.Target == TargetLocation {
			return f, f.Location == offer.Location
		}
		for _, l := range f.Effective {
			if l == offer.Location {
				return f, true
			}
		}
	}
	return f, false
}

type completion uint8

const (
	compDone completion = iota
	compBypass
	compNeedHost
)

func (ev *eval) activeOptions() *blob.Options {
	switch {
	case ev.active[0] && ev.active[1]:
		return ev.st.Merged
	case ev.active[0]:
		return ev.st.Slots[0].Options()
	case ev.active[1]:
		return ev.st.Slots[1].Options()
	}
	return &blob.Options{}
}

func (ev *eval) baseFinal(d decision) Final {
	f := Final{
		Action: d.action, Stage: d.stage, Ref: d.ref, Slot: d.slot,
		Widenable: d.widenable, Flags: d.flags, HopIndex: d.hop,
	}
	if d.hopSet {
		f.Flags |= FlagViaCNAME
	}
	return f
}

func (ev *eval) seal(f Final) Final {
	f.TrafficCat = ev.trafficCat(ev.qc)
	f.Trace = ev.trace
	f.TableMissing = ev.missing
	return f
}

func (ev *eval) proxyIPs() []netip.Addr {
	self := &ev.env.Self
	own := self.ProxyIP.IsValid() && !self.ProxyDown
	peer := self.PeerProxyIP.IsValid() && self.PeerProxyUsable
	var out []netip.Addr
	if own && !(self.ProxyBlocked && peer) {
		out = append(out, self.ProxyIP)
	}
	if peer {
		out = append(out, self.PeerProxyIP)
	}
	if own && self.ProxyBlocked && peer {
		out = append(out, self.ProxyIP)
	}
	return out
}

func (ev *eval) hostTarget(d decision) names.Name {
	p := ev.st.Slots[d.slot-1]
	t := p.Target(d.target)
	n, _ := names.FromCanonicalWire(p.Str(t.HostOff, t.HostLen))
	return n
}

func (ev *eval) complete(d decision, fetch func() *TrueAnswer) (Final, completion) {
	d = ev.neverProxied(d)
	f := ev.baseFinal(d)
	switch d.action {
	case ActionBlock:
		out := Synthesize(&SynthIn{Name: ev.in.Name, QType: ev.in.QType, Action: ActionBlock, Eff: ev.eff, Proxy: ev.proxyIPs()})
		f.Answer, f.WantGrant, f.GrantKind = out.Answer, out.WantGrant, out.GrantKind
		if f.WantGrant {
			f.PageHash = ev.eff.BlockPageHash
		}
		return f, compDone
	case ActionRedirect:
		return ev.completeRedirect(d, f, fetch)
	}
	return f, compBypass
}

func (ev *eval) unavailable(f Final) (Final, completion) {
	f.Action = ActionBypass
	f.Flags |= FlagLocationUnavailable
	return f, compBypass
}

func (ev *eval) completeRedirect(d decision, f Final, fetch func() *TrueAnswer) (Final, completion) {
	if d.flags&FlagLocationUnavailable != 0 || d.slot == 0 || d.target == blob.NoTarget {
		return ev.unavailable(f)
	}
	p := ev.st.Slots[d.slot-1]
	tg := p.Target(d.target)
	f.Target = tg.Kind

	switch tg.Kind {
	case TargetLocation, TargetAuto, TargetRandom:
		if len(ev.proxyIPs()) == 0 {
			return ev.unavailable(f)
		}
	}
	in := SynthIn{Name: ev.in.Name, QType: ev.in.QType, Action: ActionRedirect, Eff: ev.eff, TargetKind: tg.Kind}

	switch tg.Kind {
	case TargetLocation:
		if !ev.locAvailable(tg.Location) {
			return ev.unavailable(f)
		}
		f.Location = tg.Location
	case TargetAuto, TargetRandom:
		cands := locations.Candidates(p.LocSet(tg.SetOff), ev.st.PairLocs, ev.healthy)
		if len(cands) == 0 {
			return ev.unavailable(f)
		}
		f.Effective = cands
		if tg.Kind == TargetAuto {
			if ev.env.Locs == nil {
				return ev.unavailable(f)
			}
			loc, ok := ev.env.Locs.Auto(cands)
			if !ok {
				return ev.unavailable(f)
			}
			f.Location = loc
		} else {
			f.Location = locations.RandomPick(cands, ev.in.EndpointID, ev.in.Name.Wire(), ev.in.Now)
		}
	case TargetIP:
		if tg.HasV4 {
			in.V4 = netip.AddrFrom4(tg.V4)
		}
		if tg.HasV6 {
			in.V6 = netip.AddrFrom16(tg.V6)
		}
	case TargetHost:
		h, err := names.FromCanonicalWire(p.Str(tg.HostOff, tg.HostLen))
		if err != nil {
			return ev.unavailable(f)
		}
		in.Host = h
		qt := ev.in.QType
		if qt == TypeANY {
			qt = TypeA
		}
		if qt == TypeA || qt == TypeAAAA {
			if fetch == nil {
				return f, compNeedHost
			}
			in.HostAnswer = fetch()

			if ev.bogusRefused(in.HostAnswer) {
				f.Answer = Answer{RCode: RCodeServFail}
				return f, compDone
			}
		}
	default:
		return ev.unavailable(f)
	}
	in.Proxy = ev.proxyIPs()
	out := Synthesize(&in)
	f.Answer, f.WantGrant, f.GrantKind = out.Answer, out.WantGrant, out.GrantKind
	if f.WantGrant {

		if t, ok := ev.rewriteTarget(ev.in.Name); ok {
			f.DialHost = t
			f.Flags |= FlagSafeSearch
		}
	}
	return f, compDone
}

func (ev *eval) healthy(id uint16) bool { return ev.env.Locs != nil && ev.env.Locs.Healthy(id) }

func (ev *eval) locAvailable(id uint16) bool {
	return locations.BitmapHas(ev.st.PairLocs, id) && ev.healthy(id)
}

func (ev *eval) rewriteTarget(n names.Name) (names.Name, bool) {
	cat := ev.env.Cat
	if cat == nil {
		return names.Name{}, false
	}
	key := string(n.Wire())
	if ev.eff.SafeSearch {
		if t, ok := cat.Rewrite.SafeSearch[key]; ok {
			return t, true
		}
	}
	if ev.eff.RestrictedYouTube {
		if t, ok := cat.Rewrite.YouTube[key]; ok {
			return t, true
		}
	}
	return names.Name{}, false
}

func (ev *eval) neverProxied(d decision) decision {
	if d.action != ActionRedirect || ev.env.NeverProxied == nil {
		return d
	}
	if !ev.env.NeverProxied(ev.in.Name) && !(d.hopSet && ev.env.NeverProxied(d.hopName)) {
		return d
	}
	d.action = ActionBypass
	d.target = blob.NoTarget
	ev.tr(0, d.stage, d.slot, true, "iranian name: redirect acts as bypass")
	return d
}
