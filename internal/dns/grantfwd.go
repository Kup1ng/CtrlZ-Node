package dns

import (
	"context"
	"crypto/rand"
	"net/netip"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	peerv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/pairid"
	"github.com/Kup1ng/CtrlZ-Node/internal/resolve/account"
)

// The pair side of Grants (p4b-proxy 4.5): what dns hands the agent to forward to
// the pair node (grant_out), and what the agent hands dns from it (grant_in).

const (
	fwdRate       = 500 // a second, each way (12)
	fwdPerTick    = fwdRate / 50
	fwdAnswerWait = 15 * time.Second
	waitAccepted  = 60 * time.Second
	waitRefused   = 30 * time.Second
	grantInAnswer = 8 * time.Second // the agent answers a grant_in as accepted=false after this

	// While this node is behind, what its pair sends waits in one list, and only a listed offer
	// is decided again. One account has a part of it, or what it makes the pair send would get
	// every other account's offer forgotten.
	maxWaiting = 2048
	waitShare  = maxWaiting / 4

	// A decision can ask upstream, and the name server it asks can be the tenant's own, so one
	// account holds only a part of the places: of the grant_in under judgement and of the offers
	// judged again.
	inShare        = 64 // of the 256 grant_in places
	redecideAtOnce = 16
	redecideShare  = 4
	redecideWait   = 2 * time.Second // the lookups of one offer judged again
)

type waitFwd struct {
	fwd      *peerv1.GrantForward
	sender   [16]byte
	accepted bool
	arrived  uint64 // grant.Holder.Arrived
	until    time.Time
	share    [16]byte // the account it counts under while it waits (waitShareOf)
}

// offer queues a forward of a holder decided here: the peer holds no copy, or its
// copy is past half its life, or its acceptance is to be confirmed (res.Ask) (the table said so).
// The channel is closed once the answer is in the table; nil when nothing could be built.
func (g *Grants) offer(sv *Serving, st *epState, src netip.Addr, qn *names.Name, res *grant.PutResult) <-chan struct{} {
	out, h := res.Out, &res.Holder
	var gid [16]byte
	_, _ = rand.Read(gid[:])
	bits := byte(32)
	if src.Is6() {
		bits = 128
	}
	f := &peerv1.GrantForward{
		GrantId: gid[:], EndpointId: st.id[:], SourcePrefix: append(src.AsSlice(), bits), NameWire: qn.Wire(),
		Location: uint32(out.Location), GrantKind: uint32(out.Kind),
		// The holder's expiry is on the table's clock; the peer reads hub time.
		ExpiresAt:       g.h.now().Add(g.table.Left(h)).Unix(),
		SenderConfigSeq: sv.img.Seq(), DialHostWire: []byte(out.Dial),
	}
	if h.Client != ([16]byte{}) {
		f.ClientHash = h.Client[:]
	}
	b, err := proto.Marshal(f)
	if err != nil {
		return nil
	}
	it := &grant.FwdItem{ID: gid, Payload: b, Account: h.Account, New: h.SentAt == 0, Done: make(chan struct{}),
		Ask: res.Ask, Down: res.Down,
		// A wide outage offers every active holder once a minute. Those offers give way to the
		// forwards that create or renew a copy for a location that works.
		Later: res.Ask || res.Down && res.Alone,
		Name:  append([]byte(nil), qn.Wire()...), Src: src, Endpoint: st.id, Client: h.Client}
	done := it.Done // the item belongs to the queue from the next line on
	if !g.fwd.Offer(it) {
		if it.Ask {
			// An ask that never left says nothing of the peer: the acceptance keeps the age it has.
			close(done)
		} else {
			g.sent(it, sock.GrantUnsent)
		}
	}
	return done
}

// sent records what became of a forward. It is called once for each item: by the refusal of the
// queue, or by whoever took it out of the queue's unanswered ones.
func (g *Grants) sent(it *grant.FwdItem, result string) {
	// An answer of the node that was the pair peer before says nothing of the one that is (4.5).
	if result != sock.GrantUnsent && !g.table.PeerAnswers() {
		result = sock.GrantUnsent
	}
	switch {
	case it.Ask && result != sock.GrantAccepted:
		g.table.Doubt(it.Name, it.Src, it.Endpoint, it.Client)
	case it.Down && result == sock.GrantRefused:
		// The peer most likely has the location down too. It is asked again as after a forward that
		// did not reach it: the ten minutes of a refusal would outlast its outage, and ours.
		g.table.Sent(it.Name, it.Src, it.Endpoint, it.Client, sock.GrantUnsent)
	default:
		g.table.Sent(it.Name, it.Src, it.Endpoint, it.Client, result)
	}
	if it.Done != nil {
		close(it.Done)
	}
	for _, done := range it.Replaced {
		close(done)
	}
}

// sendForwards moves queued forwards to the agent at the rate of 500 a second; a
// forward the agent cannot take is unsent (4.5).
func (g *Grants) sendForwards() {
	now := g.h.steady()
	for i := 0; i < fwdPerTick; i++ {
		it, ok := g.fwd.Next(now)
		if !ok {
			return
		}
		if !g.send(&sock.Msg{Type: sock.TypeGrantOut, GrantOut: &sock.GrantOut{Forward: it.Payload}}) {
			if _, mine := g.fwd.Answer(it.ID); mine {
				g.sent(it, sock.GrantUnsent)
			}
		}
	}
}

func (g *Grants) expireForwards() {
	for _, it := range g.fwd.Expire(g.h.steady(), fwdAnswerWait) {
		g.sent(it, sock.GrantUnsent)
	}
}

// OnAgent takes the P4b messages the agent sends dns.
func (g *Grants) OnAgent(m *sock.Msg) {
	switch m.Type {
	case sock.TypeLocations:
		if m.Locations != nil {
			g.OnLocations(m.Locations)
		}
	case sock.TypePeerRun:
		if p := m.PeerRun; p != nil && len(p.Node) == 16 && len(p.Run) == 16 {
			g.table.PeerRun([16]byte(p.Node), [16]byte(p.Run))
		}
	case sock.TypeGrantSent:
		if m.GrantSent != nil && len(m.GrantSent.GrantID) == 16 {
			if it, ok := g.fwd.Answer([16]byte(m.GrantSent.GrantID)); ok {
				g.sent(it, m.GrantSent.Result)
			}
		}
	case sock.TypeGrantIn:
		if m.GrantIn == nil || len(m.GrantIn.Sender) != 16 {
			return
		}
		in := m.GrantIn
		account := g.accountOfIn(in.Forward)
		if !g.takeIn(account) {
			g.replyIn(in.Forward, false) // too many at once: a refusal the sender retries
			return
		}
		// Numbered here, where forwards come one at a time: their goroutines start in any order.
		arrived := g.arrivals.Add(1)
		go func() {
			defer g.leaveIn(account)
			g.replyIn(in.Forward, g.acceptForwardAt(in.Forward, [16]byte(in.Sender), arrived))
		}()
	}
}

// accountOfForward is the account whose share a forward counts in: that of its Endpoint in the
// image, or the Endpoint itself while the image does not know it (no lookup is made then).
func accountOfForward(sv *Serving, ep []byte) (id [16]byte) {
	if len(ep) != 16 {
		return id
	}
	id = [16]byte(ep)
	if sv != nil {
		if e, ok := sv.img.ByEndpointID(id); ok {
			return accountOf(e.Record, id)
		}
	}
	return id
}

func (g *Grants) accountOfIn(b []byte) [16]byte {
	f := &peerv1.GrantForward{}
	if proto.Unmarshal(b, f) != nil {
		return [16]byte{} // refused by acceptForward before anything is asked
	}
	return accountOfForward(g.h.srv.Load(), f.EndpointId)
}

// takeIn takes a grant_in place for the account: false when its share or all are in use.
func (g *Grants) takeIn(account [16]byte) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inBy[account] >= inShare {
		return false
	}
	select {
	case g.fsem <- struct{}{}:
	default:
		return false
	}
	g.inBy[account]++
	return true
}

func (g *Grants) leaveIn(account [16]byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inBy[account]--; g.inBy[account] <= 0 {
		delete(g.inBy, account)
	}
	<-g.fsem
}

// replyIn answers a grant_in with the id inside the forward.
func (g *Grants) replyIn(b []byte, ok bool) {
	f := &peerv1.GrantForward{}
	if proto.Unmarshal(b, f) != nil || len(f.GrantId) != 16 {
		return
	}
	g.send(&sock.Msg{Type: sock.TypeGrantRes, GrantRes: &sock.GrantRes{GrantID: f.GrantId, Accepted: ok}})
}

// inRate is the receiving rate of 500 a second.
func (g *Grants) inRate() bool {
	sec := int64(g.h.steady().Sub(g.start) / time.Second)
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.inSec != sec {
		g.inSec, g.inN = sec, 0
	}
	g.inN++
	return g.inN <= fwdRate
}

// acceptForwardAt is the receiver's order of 4.5: validation, the rate, then a look at
// the sender and the pair, 4b for the source, never-proxied and AcceptGrant. A
// receiver behind the sender's config_seq decides with what it has, keeps an accepted
// Grant short, and decides again when its image reaches that seq.
func (g *Grants) acceptForwardAt(b []byte, sender [16]byte, arrived uint64) bool {
	f := &peerv1.GrantForward{}
	if proto.Unmarshal(b, f) != nil || wire.ValidateGrantForward(f, g.h.now().Unix()) != nil {
		g.table.Count("fwd_invalid")
		return false
	}
	if !g.inRate() {
		g.table.Count("fwd_rate")
		return false
	}
	sv := g.h.srv.Load()
	if sv == nil {
		return false
	}
	behind := f.SenderConfigSeq > sv.img.Seq()
	ok := g.decideForward(context.Background(), f, sender, arrived, behind)
	if behind {
		until := g.h.steady().Add(waitRefused)
		if ok {
			until = g.h.steady().Add(waitAccepted)
		}
		g.await(waitFwd{fwd: f, sender: sender, accepted: ok, arrived: arrived, until: until,
			share: waitShareOf(sv, [16]byte(f.EndpointId))})
	}
	if !ok {
		g.table.Count("fwd_refused")
	}
	// A copy kept for 60 s is not the copy the sender would credit for half a holder
	// life when it hears "accepted". The sender hears a refusal instead, marks the
	// holder alone and offers it again later, by which time this node's image has
	// usually caught up and the copy was put back at full life by redecide (4.5).
	return ok && !behind
}

// waitShareOf is the account a waiting offer counts under. The Endpoints that the image does not
// know count as one account together: Endpoints made while this node is behind would otherwise
// bring their owner a share each.
func waitShareOf(sv *Serving, ep [16]byte) [16]byte {
	if e, ok := sv.img.ByEndpointID(ep); ok {
		return accountOf(e.Record, ep)
	}
	return [16]byte{}
}

// await lists an offer to be decided again once the image reaches its sender's seq, unless the
// list or the account's share of it is full. An offer left out has been decided and answered like
// any other; nothing decides it again. The share is counted from the list itself, so no second
// count can drift from it.
func (g *Grants) await(w waitFwd) {
	g.mu.Lock()
	defer g.mu.Unlock()
	held := 0
	for i := range g.waiting {
		if g.waiting[i].share == w.share {
			held++
		}
	}
	if held >= waitShare || len(g.waiting) >= maxWaiting {
		g.table.Count("fwd_wait_full")
		return
	}
	g.waiting = append(g.waiting, w)
}

// decideForward judges one forward and, when it passes, writes the holder. Every lookup of
// the decision ends with ctx. short keeps the holder for 60 s only.
func (g *Grants) decideForward(ctx context.Context, f *peerv1.GrantForward, sender [16]byte, arrived uint64, short bool) bool {
	h := g.h
	sv := h.srv.Load()
	if sv == nil || len(f.EndpointId) != 16 {
		return false
	}
	now := h.now()
	ep, ok := sv.img.ByEndpointID([16]byte(f.EndpointId))
	if !ok {
		return false
	}
	st := sv.endpoint(ep)
	if st.degraded || st.view == nil {
		return false
	}
	rec := st.rec
	self := g.facts().Self

	// The sender is the pair peer of the Endpoint's pair in this node's own image: the
	// agent cannot judge it for a forward that is ahead of its image.
	pt := sv.img.PairTable()
	p := pairid.Of(pt, rec.PairId)
	if p == nil || len(p.Primary) != 16 || len(p.Fallback) != 16 {
		return false
	}
	a, b := [16]byte(p.Primary), [16]byte(p.Fallback)
	if self == sender || !(self == a && sender == b || self == b && sender == a) {
		return false
	}
	live := false
	for _, n := range pt.GetNodes() {
		if len(n.NodeId) == 16 && [16]byte(n.NodeId) == sender && len(n.SpkiSha256) != 0 {
			live = true
		}
	}
	if !live {
		return false
	}

	// 4b for the source: Require Authorized IPs, admin_state, revocations.
	pfx := f.SourcePrefix
	src, _ := netip.AddrFromSlice(pfx[:len(pfx)-1])
	src = src.Unmap()
	applied := sv.img.Seq()
	if rec.AdminState != commonv1.AdminState_ADMIN_STATE_ENABLED || g.grantsRevoked(sv, st.id) {
		return false
	}
	var claim [16]byte
	// A node address has no identity here either (identify, SC 5.2a (b)): a claim that
	// spans it must not make a forwarded source count as authorized, or a misbehaving
	// peer could pass 4b through it where a query from the same address would not.
	if ce, ok := sv.prefixes.lookup(src); ok && !sv.nodeIPs[src] && ce.EndpointID == st.id && rec.LegacyDns &&
		!h.rev.acts(policyv1.RevocationKind_REVOCATION_KIND_CLAIM, ce.ID, applied, now) {
		claim = ce.ID
	}
	if rec.RequireAuthorizedIps && claim == ([16]byte{}) && !inAny(st.authorized, src) {
		return false
	}
	qn, err := names.FromCanonicalWire(f.NameWire)
	if err != nil {
		return false
	}
	if f.GrantKind == uint32(grant.KindRedirect) && h.cfg.NeverProxied(qn) {
		return false
	}
	var client [16]byte
	if len(f.ClientHash) == 16 {
		client = [16]byte(f.ClientHash)
		known := false
		for _, c := range rec.Clients {
			if len(c.ClientHash) == 16 && [16]byte(c.ClientHash) == client {
				known = true
			}
		}
		if !known {
			return false // a client of another Endpoint: the stack cannot be judged
		}
	}

	in := &sharedpolicy.Input{Name: qn, QType: sharedpolicy.TypeA, Now: now.Unix(), Src: src,
		Protocol: evalProtocol(listen.TCP), EndpointID: st.id}
	if h.cfg.Geo != nil {
		in.SrcCountry = h.cfg.Geo.Country(src)
	}
	stack, _ := sharedpolicy.SelectStack(st.view, client, now.Unix())
	env := h.envFor(sv, st)
	// A location that is down or out of the set grants nothing (6.5 item 3). Where Pre has
	// already judged it, say so here: the lookup that would only shape the refused Bypass hangs
	// while the node's way out is down, and holds one of the forward places that the Grants of
	// working locations need too.
	if pre := sharedpolicy.Pre(in, stack, &env); !pre.Walk && !pre.Deferred && bypassedForLocation(&pre.Final) {
		return false
	}
	var dial names.Name
	if len(f.DialHostWire) > 0 {
		if dial, err = names.FromCanonicalWire(f.DialHostWire); err != nil {
			return false
		}
	}
	// The host rule before any lookup: a forwarded Put is refused for what a Put is (4.2).
	dialled := qn
	if f.GrantKind == uint32(grant.KindRedirect) && len(f.DialHostWire) > 0 {
		dialled = dial
	}
	if !carried(qn, dialled) {
		return false
	}
	offer := sharedpolicy.GrantOffer{Kind: uint8(f.GrantKind), Location: uint16(f.Location), DialHost: dial}
	// The forward's lookups count in the holder's account, as its query's did on the
	// sender.
	ctx = account.With(ctx, accountOf(rec, st.id))
	ctx = account.WithSource(ctx, account.Source{Endpoint: st.id}) // the sender forwards proven sources only
	// A CNAME walk that failed is not waited for again by the passes below.
	look := &onceResolver{inner: boundResolver{ctx: ctx, inner: h.cfg.Resolver}}
	fin, ok := sharedpolicy.AcceptGrant(in, stack, &env, look, offer)
	if !ok {
		return false
	}
	out := grant.Outcome{Kind: uint8(f.GrantKind), Dial: string(f.DialHostWire)}
	if out.Kind == grant.KindRedirect {
		out.Location = uint16(f.Location)
		dn := qn
		if len(f.DialHostWire) > 0 {
			dn = dial
		}
		if g.unsafe(dn, sharedpolicy.ResolveParams{}) {
			return false
		}
	} else {
		out.Page = fin.PageHash
	}
	req := &grant.PutReq{
		Name: qn.Wire(), Source: src, ASN: g.asn(src), Out: out,
		Holder: holderFor(st, &fin, claim, client, sender), Validated: true, // the sender writes only holders of validated sources
		EndpointCap: int(rec.GrantCap), Privileged: claim != ([16]byte{}) || inAny(st.authorized, src),
		// f.ExpiresAt is hub time: what is left of it is what the table counts down.
		ExpiresAt: g.table.After(time.Unix(f.ExpiresAt, 0).Sub(h.now())), Joins: g.joins(in, stack, &env, look),
	}
	req.Holder.Set = g.ruleSet(ctx, in, stack, &env, look, &fin)
	req.Holder.Arrived = arrived
	if short {
		req.Short = waitAccepted
	}
	res := g.table.Put(req)
	if res.Verdict == grant.Ok && out.Kind == grant.KindRedirect {
		g.warmA(dialOrName(qn, out), accountOf(rec, st.id))
	}
	return res.Verdict == grant.Ok
}

// boundResolver ends every lookup of one decision with the decision's context. AcceptGrant
// takes none, so the deadline travels in the resolver it is given.
type boundResolver struct {
	ctx   context.Context
	inner sharedpolicy.Resolver
}

func (b boundResolver) Lookup(_ context.Context, n names.Name, qtype uint16, p sharedpolicy.ResolveParams) (*sharedpolicy.TrueAnswer, error) {
	return b.inner.Lookup(b.ctx, n, qtype, p)
}

// holderKey is the holder that an offer writes or removes.
type holderKey struct {
	ep, client, sender [16]byte
	src, name          string
}

type rejudge struct {
	w       waitFwd
	key     holderKey
	account [16]byte
}

// redecide judges the offers that waited for the image: each is decided again once
// the image is at or above its sender's seq. A forward that was taken for a minute
// and is now refused is removed.
//
// It only hands them to goroutines of their own. Its caller is a pass, which the worker of
// the Grants and LinkUp make: a lookup waited for there would hold the forwards, the
// revocations and the proxy's config of every tenant behind one tenant's slow name server.
func (g *Grants) redecide() {
	g.mu.Lock()
	defer g.mu.Unlock()
	for len(g.judging) < redecideAtOnce {
		j, ok := g.takeWaiting()
		if !ok {
			return
		}
		go g.judgeWaiting(j)
	}
}

// takeWaiting removes from the waiting list the offers whose time has passed and, of those
// that are due, the oldest that has a place: under its account's share, and with no other
// offer of its holder being judged, so that they end in the order they came. g.mu is held.
func (g *Grants) takeWaiting() (next rejudge, found bool) {
	sv := g.h.srv.Load()
	if sv == nil {
		return next, false
	}
	now := g.h.steady()
	seq := sv.img.Seq()
	keep := g.waiting[:0]
	for _, w := range g.waiting {
		if !now.Before(w.until) {
			continue
		}
		if !found && w.fwd.SenderConfigSeq <= seq {
			j := rejudge{w: w, account: accountOfForward(sv, w.fwd.EndpointId), key: holderKey{sender: w.sender,
				src: string(w.fwd.SourcePrefix), name: string(w.fwd.NameWire)}}
			copy(j.key.ep[:], w.fwd.EndpointId)
			copy(j.key.client[:], w.fwd.ClientHash)
			if !g.judging[j.key] && g.judgingBy[j.account] < redecideShare {
				g.judging[j.key] = true
				g.judgingBy[j.account]++
				next, found = j, true
				continue
			}
		}
		keep = append(keep, w)
	}
	clear(g.waiting[len(keep):])
	g.waiting = keep
	return next, found
}

// judgeWaiting judges one offer and then, in the same place, the next that may be judged.
func (g *Grants) judgeWaiting(j rejudge) {
	for ok := true; ok; {
		g.judgeAgain(j.w)
		g.mu.Lock()
		delete(g.judging, j.key)
		if g.judgingBy[j.account]--; g.judgingBy[j.account] <= 0 {
			delete(g.judgingBy, j.account)
		}
		j, ok = g.takeWaiting()
		g.mu.Unlock()
	}
}

func (g *Grants) judgeAgain(w waitFwd) {
	ctx, cancel := context.WithTimeout(context.Background(), g.redecideFor)
	defer cancel()
	ok := g.decideForward(ctx, w.fwd, w.sender, w.arrived, false)
	if w.accepted && !ok {
		var c [16]byte
		if len(w.fwd.ClientHash) == 16 {
			c = [16]byte(w.fwd.ClientHash)
		}
		pfx := w.fwd.SourcePrefix
		if a, okA := netip.AddrFromSlice(pfx[:len(pfx)-1]); okA {
			g.table.Drop(w.fwd.NameWire, a.Unmap(), [16]byte(w.fwd.EndpointId), c, w.sender, w.arrived)
		}
	}
}
