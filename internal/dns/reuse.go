package dns

// The glue of p4b-proxy 5.7 (T-404-proxy-grant-1): a browser may send a second name down an HTTP/2
// connection that proxy judged for the first one. grant.Conns decides (grant/share.go); this file
// shapes the answer of a query that was given a Grant.

import (
	"context"
	"slices"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
)

// endWait is the most an answer waits for the `end` it caused to be written to proxy (rule 2): the
// connection must be gone before the client has the address, and a proxy that has stopped reading
// must not hold a query. A write that takes longer goes on behind the answer.
const endWait = 100 * time.Millisecond

// shapeReuse is what 5.7 makes of an answer that gives our address for a page or for a name with a
// dial host, before anything is known of the client's connections. The query path and the Domain
// Test both use it, so the test shows what a client gets.
//
// The TTL is cut (rule 4), so that what rule 3 does to a connection opened after the answer lasts
// two minutes at most. And only this node's own address stays, while our proxy is one the answer
// may name: a browser reuses a connection whose address is any one of the answer, and this node
// sees no connection of the pair peer, so the peer's address would send a blocked or an unsafe
// name down a sibling connection that is open there. A page needs no second address, the name
// stays blocked without one; a strict name loses the failover inside an answer and gets it from
// the next query, at most a TTL later.
func shapeReuse(f *sharedpolicy.Final, self *sharedpolicy.SelfAddrs) {
	if !f.WantGrant || (f.GrantKind != grant.KindBlockPage && len(f.DialHost.Wire()) == 0) {
		return
	}
	capTTL(f, grant.ReuseTTL)
	if self.ProxyDown || self.ProxyBlocked || !self.ProxyIP.IsValid() {
		return
	}
	own := func(rr sharedpolicy.RR) bool { a, ok := rr.Addr(); return ok && a == self.ProxyIP }
	if !slices.ContainsFunc(f.Answer.Answer, own) {
		return // a down answer that 6.5 gave the peer's address to
	}
	f.Answer.Answer = slices.DeleteFunc(f.Answer.Answer, func(rr sharedpolicy.RR) bool {
		_, address := rr.Addr()
		return address && !own(rr)
	})
}

// capTTL cuts the answer's records to at most secs. The records are copied: the evaluator's slice
// is not written into.
func capTTL(f *sharedpolicy.Final, secs uint32) {
	answer := slices.Clone(f.Answer.Answer)
	for i := range answer {
		answer[i].TTL = min(answer[i].TTL, secs)
	}
	f.Answer.Answer = answer
}

// answerTTL is the longest time a client keeps the answer: what the note of it covers.
func answerTTL(f *sharedpolicy.Final) (ttl uint32) {
	for _, rr := range f.Answer.Answer {
		ttl = max(ttl, rr.TTL)
	}
	return ttl
}

// reuse asks what 5.7 makes of the answer of a Grant and notes what the client will cache.
func (g *Grants) reuse(req *listen.Request, qn *names.Name, res *grant.PutResult, f *sharedpolicy.Final, noPage bool) grant.ReuseResult {
	g.conns.SetWidth(g.facts().Width, g.asn)
	return g.conns.Answered(&grant.Reuse{Endpoint: res.Holder.Endpoint, Client: res.Holder.Client, Account: res.Holder.Account,
		Source: req.Source.Addr().Unmap(), Name: qn.Wire(), Out: res.Out, TTL: answerTTL(f), Validated: req.Validated,
		NoPage: noPage})
}

// named says that the decision is of the site itself, which the customer named, and not of a list
// or a default that names thousands (grant.PageKept). A match on a CNAME names the target, and the
// site that was asked may well be one that works.
func named(f *sharedpolicy.Final) bool {
	return (f.Stage == sharedpolicy.StageRule || f.Stage == sharedpolicy.StageService) &&
		f.Flags&sharedpolicy.FlagViaCNAME == 0
}

// pageStands says whether the policy gives a Branded page for this name at all (p4b-proxy 5.7
// rule 1, T-404-proxy-grant-1). The note of a page refuses the connections of the name's site
// (rule 3), so it matters before anything has happened whether that site is one that works. The
// answer is read from the policy, for the main domain of the family, and not from recent traffic:
// what a client did some hours ago says nothing about its next visit.
//
// A block that a list, a country rule or the Default Rule gave has a page only where the main
// domain is blocked too: a tracker under a site that is allowed or redirected gets 0.0.0.0. A
// block the customer named has one unless the main domain goes through a location (a fixed one,
// Auto or Random), so youtube.com blocked as a Service beside google.com redirected to a location
// refuses nothing. A redirect to an address or a host never gives our address, so no connection of
// that site can be refused or carry the name. What a rule on a single subdomain does is not seen
// here; the mark of 5.7 is for that.
func (h *Handler) pageStands(ctx context.Context, in *sharedpolicy.Input, stack *sharedpolicy.Stack, d *routed,
	f *sharedpolicy.Final, qn *names.Name) bool {
	byName := named(f)
	// A name no frame carries has no page, so a domain test, which makes no Put, says what a
	// query gets (4.2, the host rule).
	if !sock.HostName(qn.String()) || !grant.PageKept(qn.Wire(), byName) {
		return false
	}
	site, err := names.FromString(grant.Family(qn.Wire()))
	if err != nil {
		return false
	}
	if site.Equal(qn) {
		return true // the decision in hand is the site's own
	}
	of := *in
	of.Name, of.Trace = site, false
	// As the node would answer with every location and its own proxy up: a page must not come and
	// go with a location's health, and this pick moves no hysteresis state.
	up := *d.env
	up.Locs, up.Self.ProxyDown = allUp{}, false
	// Pre tells without a lookup except where a rule asks for the destination's country, and, for
	// a named block, where it leaves a redirect to the CNAME walk and so names no target.
	pre := sharedpolicy.Pre(&of, stack, &up)
	final := pre.Final
	if pre.Deferred || byName && pre.Walk && final.Action == sharedpolicy.ActionRedirect {
		// The block in hand waited for no name server of the site, so its page does not for long
		// either (the wait of 5.3): a client left waiting asks its second resolver. The fetch goes
		// on, so a later query finds it.
		short, cancel := context.WithTimeout(ctx, aWait)
		defer cancel()
		final = sharedpolicy.Decide(short, &of, stack, &up, d.look)
		if short.Err() != nil {
			return false // what an unanswered lookup decided gives no page
		}
	}
	if byName {
		return !redirectsToLocation(&final)
	}
	return final.Action == sharedpolicy.ActionBlock
}

// endBefore sends `end` and waits for the write, for endWait at most.
func (g *Grants) endBefore(ids []uint64) {
	if len(ids) == 0 {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		g.end(ids, nil)
	}()
	t := time.NewTimer(endWait)
	defer t.Stop()
	select {
	case <-done:
	case <-t.C:
	}
}
