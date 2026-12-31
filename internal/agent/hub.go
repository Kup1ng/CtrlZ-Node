package agent

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sort"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/control"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/zonekeys"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/nodecfg"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/push"
)

// PanelStaleAfter is the one threshold of SC 8a.5, in seconds.
const PanelStaleAfter = push.PanelStaleAfter

// hubNow is the node's clock plus the offset from the latest ServerTime, in Unix
// seconds (8a.4 Clock); before any ServerTime it is the node's own clock. A node
// whose clock was moved still follows the hub, and anti-rollback by version keeps
// an old push from being replayed under a wrong clock.
func (a *Agent) hubNow() int64 { return a.now().Unix() + a.hubOffset.Load() }

// elapsed is how long the agent has run. See Config.Elapsed.
func (a *Agent) elapsed() time.Duration {
	if a.cfg.Elapsed != nil {
		return a.cfg.Elapsed()
	}
	return a.now().Sub(a.started) // both carry the monotonic reading of time.Now
}

// stamp is elapsed() as the atomics keep it: one more, so that 0 is "never".
func (a *Agent) stamp() int64 { return int64(a.elapsed()) + 1 }

// since is the time passed after a stamp. Since "never" it is all the agent has
// run.
func (a *Agent) since(stamp int64) time.Duration {
	return a.elapsed() - time.Duration(max(stamp-1, 0))
}

// steadyUnix is Unix seconds that count on from the start of the agent: the wall
// time of the start plus what has passed, so that a later step of the node clock is
// not in it. It is what push.Writer times "table in use" with.
func (a *Agent) steadyUnix() int64 { return a.started.Add(a.elapsed()).Unix() }

// ---- callbacks that run on the receive loop: memory only, no waiting.

func (a *Agent) onServerTime(now int64) {
	off := now - a.now().Unix()
	a.hubOffset.Store(off)
	a.lastST.Store(a.stamp())
	a.facts.ServerTime()
	if off > 2 || off < -2 {
		a.al.Alert(alert.Alert{Code: alert.Skew, Detail: "the node clock differs from the hub's by more than 2 s"})
	}
	a.pokeTable()
}

func (a *Agent) onHeadNotice(seq uint64, _ bool) {
	for {
		cur := a.highHead.Load()
		if seq <= cur {
			break
		}
		if a.highHead.CompareAndSwap(cur, seq) {
			a.headNews.Store(true)
			a.cuts.interrupt() // the entry goes before the Retry
			break
		}
	}
	select {
	case a.logWake <- struct{}{}:
	default:
	}
}

func (a *Agent) onFreeOff(version uint64) {
	a.facts.FreeDNSOff(version)
	a.pokeTable()
}

func (a *Agent) onStream(up bool) {
	a.streamUp.Store(up)
	if !up {
		a.downSince.Store(a.stamp())
	}
	a.pokeTable()
}

func (a *Agent) pokeTable() {
	select {
	case a.tablePoke <- struct{}{}:
	default:
	}
}

// panelStale is SC 8a.5. The rule is push.Status.PanelStale, the one the vector
// group pair-table-apply runs; the agent only reads its own clocks for it.
func (a *Agent) panelStale() bool {
	down, since := a.controlClocks()
	return a.push.Status().PanelStale(push.StaleClocks{StreamDownFor: down, SinceServerTime: since, HubNow: a.hubNow()})
}

// controlClocks are the two clocks of the first sentence of SC 8a.5: how long no
// Control stream has been open (zero while one is), and how long since the last valid
// ServerTime (since the start, before the first).
func (a *Agent) controlClocks() (streamDownFor, sinceServerTime time.Duration) {
	if !a.streamUp.Load() {
		streamDownFor = a.since(a.downSince.Load())
	}
	// Before the first ServerTime the stamp is "never", which counts from the start.
	return streamDownFor, a.since(a.lastST.Load())
}

// hubWatchLoop tells the owner that the hub cannot be reached. Until now a node cut
// off from the panel fell into local mode (SC 8a.5) and said nothing: no admin Hold,
// withdrawal or revocation flag reaches such a node, and the only trace was the
// missing Heartbeat at the hub.
func (a *Agent) hubWatchLoop(ctx context.Context) {
	every := a.cfg.HubWatchEvery
	if every <= 0 {
		every = 5 * time.Second
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.checkHub()
		}
	}
}

// checkHub raises hub_unreachable once when no Control stream has been open, or no
// valid ServerTime has come, for PanelStaleAfter (the two clocks that make PanelStale,
// SC 8a.5; the spec names no time of its own for an alert), and reports the condition
// over once both are back. One line each, never one per retry: the stream is opened
// again every second or more, and a line for each would be the journal flooded by a
// hub that is simply down. The other causes of PanelStale (a refused or expired push)
// have alerts of their own.
//
// hubLost moves only when the line was written. The journal holds one line a minute for
// a key, so a loss that follows a clear within the minute of the first alert would be
// dropped, hubLost would say "raised" and the last line would read "cleared" for as long
// as the node stays cut off (CA-r1-1). While the line is held back the state stays and
// the next 5 s look asks again.
func (a *Agent) checkHub() {
	down, since := a.controlClocks()
	lost := down >= PanelStaleAfter || since >= PanelStaleAfter
	switch {
	case lost && !a.hubLost:
		if alert.Raise(a.al, alert.Alert{Code: alert.HubUnreachable, Detail: "no Control stream or ServerTime from the hub for 30 s; the node answers in local mode"}) {
			a.hubLost = true
		}
	case !lost && a.hubLost:
		if alert.TryClear(a.al, alert.HubUnreachable) {
			a.hubLost = false
		}
	}
}

// ---- the table writer: one goroutine, nothing else changes the flag map.

func (a *Agent) onPush(ctx context.Context, env *signv1.Envelope) {
	res := a.push.ApplyPush(env, a.hubNow())
	switch {
	case res.Accepted:
	case res.Refusal == hubv1.PushRefusal_PUSH_REFUSAL_LOWER_VERSION || res.Refusal == hubv1.PushRefusal_PUSH_REFUSAL_EXPIRED:
		// a lower version or an expired push alerts on its own (8a.4)
		a.al.Alert(alert.Alert{Code: alert.PushRefused, Detail: res.Refusal.String()})
	default:
		a.al.Alert(alert.Alert{Code: alert.PushRefused, Detail: res.Refusal.String()})
	}
	a.pokeTable()
}

// ---- work apart from the loop

const (
	// revocationTTL is what a Revocation with no expiry gets: the hub's own lifetime
	// for one (5.5). A revocation that never ends would outlive the entry that
	// replaces it.
	revocationTTL = 15 * time.Minute
	// maxRevocationIDs bounds the ids held, so the whole list stays a frame the
	// agent socket can carry (8 MiB) and a reconnecting dns never fails on it.
	maxRevocationIDs = 100_000
	// maxRevocationKeys bounds the (rev_seq, kind) keys too. A key costs about 100 bytes of
	// JSON whatever it holds, so 100,000 keys of one id each would pass the id bound and
	// still exceed the 8 MiB frame; 10,000 keys and 100,000 ids together stay near 4 MiB.
	maxRevocationKeys = 10_000
	// revocationMargin is how far past the hub's own lifetime a revocation may reach:
	// the hub renews every 5 minutes, so nothing legitimate asks for more, and an
	// expires_at far in the future would otherwise pin a revocation for good.
	revocationMargin = 5 * time.Minute
	// rearmWithin is how close to its end a revocation the hub no longer renews is
	// extended by the agent (see dropAppliedRevocations).
	rearmWithin = 60
	// maxAcmeChallenges bounds the challenges held: each is a slot of the socket's
	// snapshot, whose queue has a fixed length.
	maxAcmeChallenges = 64
	acmeTTL           = time.Hour
)

// onRevocation keeps a Revocation and acknowledges it. A revocation acts until
// the node has applied an entry at or above its rev_seq (5.5), so one for an entry
// already applied is not kept. One entry gives several, of different kinds and with
// one seq, so they are kept by (seq, kind) and the ids of two messages of one key
// are merged.
func (a *Agent) onRevocation(ctx context.Context, r *policyv1.Revocation) {
	now := a.hubNow()
	if r.ExpiresAt != 0 && r.ExpiresAt <= now {
		return // a revocation that already expired is of no use and needs no answer
	}
	if r.RevSeq > a.imageAckSeq.Load() {
		c := proto.Clone(r).(*policyv1.Revocation)
		if limit := now + int64((revocationTTL+revocationMargin)/time.Second); c.ExpiresAt == 0 {
			c.ExpiresAt = now + int64(revocationTTL/time.Second)
		} else if c.ExpiresAt > limit {
			c.ExpiresAt = limit
		}
		a.keepHubRevocation(c)
		a.publishRevocations()
	}
	a.ctl.Report(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_RevocationAck{RevocationAck: &hubv1.RevocationAck{RevSeq: r.RevSeq}}})
}

// keepRevocation merges r into the map under a.mu and enforces the id bound by
// dropping the lowest rev_seq first: the oldest is the one this node is most likely
// to have applied the entry of already.
func (a *Agent) keepRevocation(r *policyv1.Revocation) {
	k := revKey{r.RevSeq, r.Kind}
	// The bound holds for one key too: the loop below only ever drops whole keys, so a
	// hub that keeps sending new ids under one (rev_seq, kind) would grow that entry
	// past what the agent socket's frame can carry, and dns would never keep a socket.
	// What does not fit is dropped and alerted, the oldest-first rule of the loop below
	// being impossible with one key.
	overflow := false
	if old := a.revs[k]; old != nil {
		have := make(map[string]struct{}, len(old.Ids))
		for _, id := range old.Ids {
			have[string(id)] = struct{}{}
		}
		for _, id := range r.Ids {
			if _, ok := have[string(id)]; ok {
				continue
			}
			if len(old.Ids) >= maxRevocationIDs {
				overflow = true
				break
			}
			old.Ids = append(old.Ids, id)
			a.revIDs++
			have[string(id)] = struct{}{}
		}
		old.ExpiresAt = max(old.ExpiresAt, r.ExpiresAt)
	} else {
		if len(r.Ids) > maxRevocationIDs {
			r.Ids, overflow = r.Ids[:maxRevocationIDs], true
		}
		a.revs[k] = r
		a.revIDs += len(r.Ids)
	}
	if overflow {
		a.al.Alert(alert.Alert{Code: alert.RevocationOverflow, Detail: "one revocation holds more ids than the node keeps: the rest were dropped"})
	}
	// revIDs counts the ids held, kept up as they come and go so the common message costs
	// no scan of the list; it is exact again whenever a bound is found exceeded.
	if a.revIDs <= maxRevocationIDs && len(a.revs) <= maxRevocationKeys {
		return
	}
	total := 0
	for _, x := range a.revs {
		total += len(x.Ids)
	}
	a.revIDs = total
	if total <= maxRevocationIDs && len(a.revs) <= maxRevocationKeys || len(a.revs) <= 1 {
		return
	}
	// Over a bound: drop the lowest rev_seq first, and a tenth of the key bound past it in
	// one pass, so a hub that keeps sending new keys pays a sort once every thousand
	// messages and not a scan of the whole list for each.
	keys := make([]revKey, 0, len(a.revs))
	for kk := range a.revs {
		keys = append(keys, kk)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i].seq != keys[j].seq {
			return keys[i].seq < keys[j].seq
		}
		return keys[i].kind < keys[j].kind
	})
	for _, kk := range keys {
		if len(a.revs) <= 1 || total <= maxRevocationIDs-maxRevocationIDs/10 && len(a.revs) <= maxRevocationKeys-maxRevocationKeys/10 {
			break
		}
		total -= len(a.revs[kk].Ids)
		a.revIDs = total
		delete(a.revs, kk)
	}
	a.al.Alert(alert.Alert{Code: alert.RevocationOverflow, Detail: "revocations over the bound: the oldest were dropped"})
}

// dropAppliedRevocations ends every revocation whose entry's image dns has confirmed
// opening (imageAckSeq) and every expired one the hub still renews.
//
// The hub renews a revocation only while the node's Heartbeat applied_seq is below its
// rev_seq (5.5), and applied_seq is the committed seq, which moves before the image is
// swapped. A revocation whose entry is committed but whose image dns has not confirmed
// (the swap failed, or dns cannot open the image) is therefore one the hub has stopped
// renewing while the old image still serves what the entry changed. Letting it expire
// would end it at the hub's 15 minutes whatever the disk is doing, so the agent extends
// it itself, for as long as the image is missing.
func (a *Agent) dropAppliedRevocations() {
	applied, committed, now := a.imageAckSeq.Load(), a.app.AppliedSeq(), a.hubNow()
	changed := false
	a.mu.Lock()
	for k, r := range a.revs {
		switch {
		case k.seq <= applied:
			a.revIDs -= len(r.Ids)
			delete(a.revs, k)
			changed = true
		case r.ExpiresAt == 0 || r.ExpiresAt > now+rearmWithin:
		case k.seq <= committed:
			r.ExpiresAt = now + int64(revocationTTL/time.Second)
			changed = true
		case r.ExpiresAt <= now:
			a.revIDs -= len(r.Ids)
			delete(a.revs, k)
			changed = true
		}
	}
	a.mu.Unlock()
	if changed {
		a.publishRevocations()
	}
}

func (a *Agent) onAcme(ctx context.Context, c *hubv1.AcmeChallenge) {
	if n := len(c.TokenId); n == 0 || n > wire.MaxAcmeTokenID || c.Fqdn == "" || len(c.Fqdn) > 253 || len(c.Value) > 255 {
		return
	}
	now := a.hubNow()
	if c.ExpiresAt != 0 && c.ExpiresAt <= now {
		return
	}
	if c.ExpiresAt == 0 {
		c = proto.Clone(c).(*hubv1.AcmeChallenge)
		c.ExpiresAt = now + int64(acmeTTL/time.Second)
	}
	a.mu.Lock()
	key := hex.EncodeToString(c.TokenId)
	a.acmes[key] = c
	a.acmeN++
	a.acmeSeq[key] = a.acmeN
	var dropped []*hubv1.AcmeChallenge
	for len(a.acmes) > maxAcmeChallenges {
		// The one that expires first goes: it is the least likely to be still wanted.
		// A tie (every challenge sent with no expiry gets now+1h in one second) goes to
		// the oldest arrival, and the challenge just taken is never the victim: it is
		// about to be acked, and one that is then unanswerable fails the certificate
		// order. Without this the random map order picked it now and then, and it was
		// published below though no longer held, so nothing ever ended it.
		var oldK string
		var old *hubv1.AcmeChallenge
		for k, x := range a.acmes {
			if k == key {
				continue
			}
			if old == nil || x.ExpiresAt < old.ExpiresAt || x.ExpiresAt == old.ExpiresAt && a.acmeSeq[k] < a.acmeSeq[oldK] {
				oldK, old = k, x
			}
		}
		if old == nil {
			break
		}
		delete(a.acmes, oldK)
		delete(a.acmeSeq, oldK)
		dropped = append(dropped, old)
	}
	a.mu.Unlock()
	for _, d := range dropped {
		// dns has the challenge already: tell it with a removal (an expired challenge is
		// one to dns), and keep the removal out of the snapshot a new dns gets.
		_ = a.srv.Publish(&sock.Msg{Type: sock.TypeAcme, Acme: &sock.Acme{TokenID: d.TokenId, ExpiresAt: sock.AcmeRemoved}})
		a.srv.Forget(&sock.Msg{Type: sock.TypeAcme, Acme: &sock.Acme{TokenID: d.TokenId}})
	}
	_ = a.srv.Publish(&sock.Msg{Type: sock.TypeAcme, Acme: &sock.Acme{TokenID: c.TokenId, FQDN: c.Fqdn, Value: c.Value, ExpiresAt: c.ExpiresAt}})
	a.ctl.Report(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_AcmeAck{AcmeAck: &hubv1.AcmeAck{TokenId: c.TokenId}}})
}

func (a *Agent) onNodeConfig(ctx context.Context, c *hubv1.NodeConfig) {
	if err := wire.ValidateNodeConfig(c); err != nil {
		a.al.Alert(alert.Alert{Code: alert.ConfigFallback, Detail: "a NodeConfig did not validate"})
		return
	}
	// The root rotation comes first and stands on its own (p6-ops 4.2): a chain is applied whatever
	// else this config does, and a config that is refused for its version still carries a chain
	// the node may have missed.
	a.applyRootChain(c)
	// One apply at a time: this worker and the retry of a bind address that was not local
	// (bindmove.go) both apply a config.
	a.cfgApplyMu.Lock()
	defer a.cfgApplyMu.Unlock()
	// A hub from before D82 still puts its proof_key at field 12, which is reserved here and so is kept as an unknown
	// field. It is dropped at the door, in place, so no part of the node (the store, dns, a part) ever holds it (S-r1-1).
	nodecfg.DropUnknown(c)
	// A NodeConfig is applied only above the highest version applied (L1), which is
	// persisted with the config, so a replay of an older one changes nothing.
	// What the agent keeps, and what dns gets, is the config without its Xray
	// fragments (7.5): they hold the credentials of the exits. Only a FragmentPart gets
	// the whole config, below, and nothing else does.
	// A new bind address that is not on this host is applied as the old one (9.1): the rest of
	// the config goes in, and bind_error says what waits. held is what the hub sent.
	held := c
	c, bv := a.localize(held)
	kept := nodecfg.Strip(c)
	cur := a.cfgVersion.Load()
	if c.Version < cur {
		// Never silent: the hub's version floor is its own record of what it sent (and the
		// version the Heartbeat reports trails the applied one while a dns restart is owed),
		// so a hub whose record was lost (its clock stepped back) sends configs this node
		// will keep refusing, and the owner must see it (N4-r1-5).
		a.al.Alert(alert.Alert{Code: alert.ConfigFallback, Detail: "a NodeConfig below the applied version was refused"})
		return
	}
	if c.Version == cur {
		// The hub resends its build of the stored version to a new stream. Nothing is
		// stored or restarted for it, and dns needs nothing: its copy holds no secret
		// and is what it already has. The parts have no other source for the Xray
		// fragments after a restart of the agent that their own files could not give
		// back, so they get the build once per run, when it is the content that is
		// stored. It is the same version, which is why Part.Config must be idempotent.
		stored := a.nodeCfg.Load()
		if stored == nil {
			return
		}
		if !proto.Equal(stored, kept) && sameButBinds(stored, kept) && !bv.whole {
			// The same config whose new bind address was not local when it was stored (or the
			// agent restarted since) and is now: apply it with the address.
			a.applyBound(ctx, held, c, kept, bv)
			return
		}
		// Compared before the once-per-run return: a hub that lost its record can build other
		// content under the applied version at any time of the run, and it must see the refusal
		// then too (N4-r2-3). Only an identical resend is silent. A refused build is not held
		// either: the bind retry would apply it 30 s later and undo the refusal (B10N-r2-3).
		if !proto.Equal(stored, kept) && !sameButBinds(stored, kept) {
			a.al.Alert(alert.Alert{Code: alert.ConfigFallback, Detail: "a NodeConfig with other content under the applied version was refused"})
			return
		}
		// Nothing is stored for this resend, but what is held and what bind_error says follow
		// it. The version served before a stand-in is not known after a restart: none.
		a.noteBindHeldNow(held, bv, 0)
		if !proto.Equal(stored, kept) {
			// Only the bind addresses differ and they still wait: the same config as stored.
			return
		}
		if a.cfgTaken.Load() {
			return
		}
		a.cfgTaken.Store(true)
		a.partsConfig(c, kept)
		return
	}
	if bv.whole {
		// Not even a stand-in can be stored (it would not validate, or dns and proxy would
		// share an address): the config waits whole, and bind_error says so. The retry loop
		// looks again every 30 s.
		a.noteBindHeldNow(held, bv, 0)
		return
	}
	a.applyBound(ctx, held, c, kept, bv)
}

// applyBound stores a NodeConfig, makes it the applied one and hands it to the parts.
// held is the hub's config, bv what localize found in it.
func (a *Agent) applyBound(ctx context.Context, held, c, kept *hubv1.NodeConfig, bv bindVerdict) {
	a.cfgTaken.Store(true)
	if !a.storeNodeConfig(ctx, held, c, kept, bv) {
		return
	}
	a.partsConfig(c, kept)
	a.afterConfigCerts()
	a.afterConfig(ctx)
}

// storeNodeConfig marks the owed restart, stores the config and makes it the applied one. It is a
// function of its own so owedMu is released by defer: the control queue recovers a panicking
// callback, and a lock left held would stall systemLoop (restart, nft, host checks) and every
// later NodeConfig with no alert (N4-r2-2).
func (a *Agent) storeNodeConfig(ctx context.Context, held, c, kept *hubv1.NodeConfig, bv bindVerdict) bool {
	// owedMu is held from the marker to the moment the config is the applied one, so
	// restartDNSIfDue, which clears the marker, never sees the marker written and the flag not
	// yet set (N4-r1-7).
	a.owedMu.Lock()
	defer a.owedMu.Unlock()
	// The restart dns is owed is written down before the config is stored: if the
	// agent dies after the store, the next run must not take the stored config for
	// the one dns was started with (that is what dnsKey is computed from at start).
	a.mu.Lock()
	// A NoSystem agent (a lab run) has no systemLoop to make the restart and no unit to
	// restart, so it can never pay the debt: it would hold every clear back for good.
	// Only a Plain-only dns is restarted onto a config (7.2). A dns that runs the full path
	// follows a moved bind address itself (9.1, dnsrole/bind.go), with no restart.
	owed := !a.cfg.NoSystem && a.dnsKey == "" && dnsKeyOf(c) != ""
	a.mu.Unlock()
	if owed {
		a.markDNSRestartOwed()
	}
	// The hold the new addresses call for is on disk, and dns has it, before the config
	// is stored or handed on, and the role lock is kept until the config is the applied
	// one: a node must never open an address it is not holding for, and a clear for the
	// old addresses must not land between the two (SC 5.2b, S-r2-4, N-r1-1).
	return a.applyWithRole(kept, func() bool {
		prevDNS, prevProxy := a.dnsIP(), a.proxyIP()
		if err := a.ncs.Save(c); err != nil {
			a.al.Alert(alert.Alert{Code: alert.ConfigFallback, Detail: "a NodeConfig could not be stored"})
			return false
		}
		// The version served before this config, for a stand-in that is stored with it: it
		// is the version the Heartbeat keeps reporting until the hub's address is applied.
		prior := a.cfgVersion.Load()
		if prior == c.Version {
			prior = 0
		}
		a.cfgVersion.Store(c.Version)
		a.nodeCfg.Store(kept)
		a.role.cfgSeq = control.SeqOf(ctx) // under role.mu, with the config
		// dns binds its listeners once, at its start, from the NodeConfig on disk: a
		// first config ends its Plain-only fallback, and a new bind address moves it. The
		// restart is owed from the moment the config is the applied one, inside the role
		// lock, so a clear handled right after the apply already sees it owed (N-r2-5).
		a.mu.Lock()
		if key := dnsKeyOf(c); key != a.dnsKey {
			plain := a.dnsKey == ""
			a.dnsKey = key
			if plain {
				a.dnsRestart.Store(!a.cfg.NoSystem)
			} else if !a.cfg.NoSystem {
				a.beginDNSMove(prevDNS)
			}
		}
		if np, ok := addrOf(c.ProxyBindIp); ok && prevProxy.IsValid() && np != prevProxy.Unmap() && !a.cfg.NoSystem {
			a.beginProxyMove(prevProxy.Unmap())
		}
		a.lastApplied = c.Version
		prior = min(prior, a.servedVersion.Load())
		a.setBindHeld(held, bv, prior)
		a.syncServedLocked()
		a.mu.Unlock()
		if a.srv != nil {
			if b, err := proto.Marshal(kept); err == nil {
				_ = a.srv.Publish(&sock.Msg{Type: sock.TypeConfig, Config: &sock.Config{NodeConfig: b}})
			}
		}
		return true
	})
}

// onCertBundle takes a CertBundle. The hub sends one once a stream, so a bundle that
// is refused for the moment only is held and offered again, never dropped: its zone
// may be named by a NodeConfig that has not been handled yet (separate workers), its
// dates are judged by a node clock that may be off, and the disk may be full.
func (a *Agent) onCertBundle(ctx context.Context, cb *hubv1.CertBundle) {
	// A block intermediate is for the block part, not for a zone (p4b-proxy 10.3).
	if cb.GetUse() == hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE {
		a.blockBundle(cb)
		return
	}
	a.certMu.Lock()
	defer a.certMu.Unlock()
	h := &heldBundle{cb: cb, at: a.now()}
	if !a.acceptBundle(h) {
		a.holdBundle(h)
	}
}

// holdBundle keeps h to be offered again. The same bundle held before, and one that
// waits for its dates under the same names, give way to it, so renewals do not use
// the bound up. certMu is held by the caller.
func (a *Agent) holdBundle(h *heldBundle) {
	a.pending = slices.DeleteFunc(a.pending, func(o *heldBundle) bool {
		return proto.Equal(o.cb, h.cb) || h.sans != nil && o.sans != nil && sameSANs(o.sans, h.sans)
	})
	a.pending = append(a.pending, h)
	if len(a.pending) > maxHeldBundles {
		a.pending = a.pending[1:]
		a.al.Alert(alert.Alert{Code: alert.CertBundleRefused, Detail: "too many certificate bundles wait to be taken"})
	}
}

// offerHeld offers every held bundle again, the oldest first, so that of two for the
// same names the newer stays. certMu is held by the caller.
func (a *Agent) offerHeld() {
	held := a.pending
	a.pending = nil
	for _, h := range held {
		if !a.acceptBundle(h) {
			a.pending = append(a.pending, h)
		}
	}
}

// retryHeldBundles is offerHeld on the sweep: a date is reached, and a clock is set
// right, with no message from anyone.
func (a *Agent) retryHeldBundles() {
	a.certMu.Lock()
	defer a.certMu.Unlock()
	a.offerHeld()
	if a.refusalUnsaid {
		a.sayRefusal()
	}
}

// sayRefusal writes the line of a zone bundle that was refused for good. A block
// intermediate's refusal has the same code and can repeat every minute, so a line the
// bound held back is asked again on the sweep until it is written. certMu is held by
// the caller.
func (a *Agent) sayRefusal() {
	a.refusalUnsaid = !alert.Raise(a.al, alert.Alert{Code: alert.CertBundleRefused, Detail: "a zone CertBundle was refused"})
}

// acceptBundle reports whether h is settled: taken, or refused for good (and
// alerted). False means it should be held. certMu is held by the caller.
func (a *Agent) acceptBundle(h *heldBundle) bool {
	c, err := a.zk.Accept(h.cb)
	h.sans = nil
	if errors.Is(err, zonekeys.ErrNotValidNow) {
		// It never takes the place of a certificate that is inside its dates: with a
		// panel clock ahead, the new leaf is one that clients would refuse. With no such
		// certificate it is taken as it is, as LoadAll takes a stored one: a client
		// judges the dates, and a node clock that is off must not leave the zone with
		// no certificate at all.
		now := a.now()
		a.mu.Lock()
		valid := slices.ContainsFunc(a.zoneKeys, func(z *zonekeys.Cert) bool { return sameSANs(z.SANs, c.SANs) && z.ValidAt(now) })
		a.mu.Unlock()
		if valid {
			h.sans = c.SANs
			if !h.said {
				// Raise: a line held back by the one-a-minute bound is asked again at the
				// next offer.
				h.said = alert.Raise(a.al, alert.Alert{Code: alert.CertBundleDates, Detail: "a CertBundle outside its dates by the node clock waits; the certificate held stays"})
			}
			return false
		}
		if err = a.zk.Keep(h.cb, c); err == nil {
			a.al.Alert(alert.Alert{Code: alert.CertBundleDates, Detail: "a CertBundle outside its dates by the node clock was taken: none inside its dates is held for its names"})
		}
	}
	if errors.Is(err, zonekeys.ErrStore) {
		// A refusal of the moment like the others: a disk that was full takes the
		// bundle at a later offer. The names let a newer bundle take its place.
		h.sans = c.SANs
		if !h.unstored {
			detail := "a zone CertBundle could not be written to disk; it is tried again"
			// The errno alone: it says why, and holds no path and nothing of the bundle.
			var no syscall.Errno
			if errors.As(err, &no) {
				detail += ": " + no.Error()
			}
			h.unstored = alert.Raise(a.al, alert.Alert{Code: alert.CertBundleUnstored, Detail: detail})
		}
		return false
	}
	if err != nil {
		if errors.Is(err, zonekeys.ErrNoZones) || errors.Is(err, zonekeys.ErrNotLiveZone) {
			return false
		}
		a.sayRefusal()
		return true
	}
	a.mu.Lock()
	kept := a.zoneKeys[:0:0]
	for _, z := range a.zoneKeys {
		if !sameSANs(z.SANs, c.SANs) {
			kept = append(kept, z)
		}
	}
	a.zoneKeys = append(kept, c)
	a.mu.Unlock()
	// What waited for the dates of these names is older than what was just taken:
	// offered later, it would put the older certificate back.
	a.pending = slices.DeleteFunc(a.pending, func(o *heldBundle) bool { return o.sans != nil && sameSANs(o.sans, c.SANs) })
	a.publishZoneKey(c)
	return true
}

// afterConfigCerts is what a stored NodeConfig does to the zone certificates: the
// keys of a zone that is no longer live go (the file, the probe roots, the
// snapshot dns gets), and the held bundles are offered again. It takes certMu after
// the config is stored, so a bundle that was refused against the old zones is
// already in the held list when it runs.
func (a *Agent) afterConfigCerts() {
	a.certMu.Lock()
	defer a.certMu.Unlock()
	zs := a.zones()
	var gone []*zonekeys.Cert
	a.mu.Lock()
	kept := a.zoneKeys[:0:0]
	for _, z := range a.zoneKeys {
		if len(zs) == 0 || zonekeys.Live(z.SANs, zs) {
			kept = append(kept, z)
		} else {
			gone = append(gone, z)
		}
	}
	a.zoneKeys = kept
	a.mu.Unlock()
	for _, z := range gone {
		if a.srv != nil {
			a.srv.Forget(&sock.Msg{Type: sock.TypeZoneKey, ZoneKey: &sock.ZoneKey{SANs: z.SANs}})
		}
	}
	// The file goes last: it is what a restart reads, and a dns that connects once the
	// file is gone must not be handed the snapshot slot of the retired key.
	a.zk.Prune(zs)
	a.offerHeld()
}

// loadZoneKeys is the start of the zone certificates: what is stored, with no hub. A
// bundle that does not load is said aloud, or a node cut off from the hub would serve
// no certificate for the zone and nothing about why (NODE-STATE-3). It runs in New,
// before there is another goroutine.
func (a *Agent) loadZoneKeys() {
	certs, bad := a.zk.LoadAll()
	a.zoneKeys, a.zkLost = certs, bad > 0
	if a.zkLost {
		a.al.Alert(alert.Alert{Code: alert.CertBundleUnreadable, Detail: "a stored zone certificate could not be loaded at start"})
	}
}

// retryZoneKeys loads the stored bundles again while one of them did not load, since
// what refused it can pass: a read that failed once, or a NodeConfig on disk that was
// a generation old and did not name the zone yet. Without it the node would wait for
// the hub to send the bundle again. A certificate already held is not replaced: what
// came since the start is at least as new as the file. It does not alert again.
func (a *Agent) retryZoneKeys() {
	a.certMu.Lock()
	defer a.certMu.Unlock()
	if !a.zkLost {
		return
	}
	certs, bad := a.zk.LoadAll()
	a.zkLost = bad > 0
	var found []*zonekeys.Cert
	a.mu.Lock()
	for _, c := range certs {
		if !slices.ContainsFunc(a.zoneKeys, func(z *zonekeys.Cert) bool { return sameSANs(z.SANs, c.SANs) }) {
			a.zoneKeys = append(a.zoneKeys, c)
			found = append(found, c)
		}
	}
	a.mu.Unlock()
	for _, c := range found {
		a.publishZoneKey(c)
	}
}

func sameSANs(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (a *Agent) publishZoneKey(c *zonekeys.Cert) {
	if a.srv == nil {
		return
	}
	_ = a.srv.Publish(&sock.Msg{Type: sock.TypeZoneKey, ZoneKey: &sock.ZoneKey{SANs: c.SANs, ChainPEM: c.ChainPEM, Key: c.KeyDER, NotAfter: c.NotAfter}})
}

// ---- the Heartbeat

// heartbeat builds the Heartbeat that is due. It reads atomics and the push
// writer's copy of its report state, and takes no lock that Apply, a fetch or the
// table writer's disk write holds (L11).
func (a *Agent) heartbeat() *hubv1.Heartbeat {
	st := a.push.Status()
	pv := &hubv1.PeerView{PairTableVersion: st.Version, Peers: a.probe.PeerView(), LastRefusal: st.LastRefusal, Refusals: st.Refusals}
	pvb, err := proto.Marshal(pv)
	if err != nil {
		pvb = nil
	}
	hb := &hubv1.Heartbeat{
		NodeTime:     a.now().Unix(),
		AppliedSeq:   a.app.AppliedSeq(),
		NodeVersion:  a.cfg.Version,
		BlobMajorMax: uint32(blob.Major),
		// The version dns acknowledged, not the one wanted: the hub's lag alert compares it with the
		// released one (p6-catalog 11.2).
		CatalogVersion: a.catAcked.Load(),
		Quarantined:    a.quarantined.Load(),
		PeerView:       pvb,
		// The version dns runs on, not the version applied: the hub reads a change of it as
		// "the restart is done" and only then judges the new bind addresses afresh (N-r2-1, N-r2-2).
		NodeConfigVersion: a.servedVersion.Load(),
		// Which new bind address waits or has not come up, if any (p4b-proxy 9.1).
		BindError: a.bindError(),
	}
	if v := a.unbVersion.Load(); v != nil {
		hb.UnboundVersion = *v
	}
	if s := a.dnsStats.Load(); s != nil && a.now().Sub(s.at) < 30*time.Second {
		hb.Qps = min(s.s.QPS, wire.MaxHeartbeatQPS)
		hb.CacheHitPermille = min(s.s.CacheHitPermille, 1000)
		hb.Isolated = s.s.Isolated
		hb.Upstreams = upstreamHealth(s.s.Upstreams)
		// What dns reports is not trusted to be well formed: the hub refuses a
		// Heartbeat that fails its door and then judges this node silent. If the
		// dns-supplied part is the reason, the Heartbeat goes out without it.
		if wire.ValidateHeartbeat(hb) != nil {
			hb.Upstreams, hb.Qps, hb.CacheHitPermille, hb.Isolated = nil, 0, 0, false
		}
	}
	a.spoolReport(&hb.SpoolBytes, &hb.SpoolDroppedRows)
	a.heartbeatHost(hb)
	return a.partsHeartbeat(hb)
}

// upstreamHealth turns dns's list into what a Heartbeat may carry: ids of 16
// bytes, no id twice (the local Unbound's reserved id above all), at most
// MaxHeartbeatItems of them.
func upstreamHealth(in []sock.Health) []*hubv1.UpstreamHealth {
	var out []*hubv1.UpstreamHealth
	seen := make(map[string]struct{}, len(in))
	for _, u := range in {
		if len(u.ID) != 16 || len(out) >= wire.MaxHeartbeatItems {
			continue
		}
		if _, dup := seen[string(u.ID)]; dup {
			continue
		}
		seen[string(u.ID)] = struct{}{}
		out = append(out, &hubv1.UpstreamHealth{Id: u.ID, Healthy: u.Healthy, LatencyMs: u.LatencyMS})
	}
	return out
}

// alertDroppedBundles says in one line, on the sweep, how many CertBundles a full queue
// dropped since the last line: a dropped zone bundle comes again only with the next
// stream or renewal, so it must not go without a trace (p4-nodes 7.3). A line that the
// one-a-minute bound holds back is asked again with the whole count. It names no account,
// zone or address, and the receive loop, which drops, logs nothing.
func (a *Agent) alertDroppedBundles() {
	a.sayDroppedBundles(a.ctl.Stats())
}

func (a *Agent) sayDroppedBundles(st control.Stats) {
	zone, block := st.ZoneCertsDropped-a.zoneDropsSaid, st.BlockCertsDropped-a.blockDropsSaid
	if zone == 0 && block == 0 {
		return
	}
	detail := fmt.Sprintf("CertBundles dropped from a full queue: %d of a zone, %d block intermediates", zone, block)
	if alert.Raise(a.al, alert.Alert{Code: alert.CertBundlesDropped, Detail: detail}) {
		a.zoneDropsSaid, a.blockDropsSaid = st.ZoneCertsDropped, st.BlockCertsDropped
	}
}

// alertStaleBundles says once, for each CertBundle that has waited longer than the
// grace for a NodeConfig that names its zone, that it names no live zone. A bundle
// that only overtook its NodeConfig is settled within moments and never reaches this.
// One that waits for its dates has its own line (acceptBundle).
func (a *Agent) alertStaleBundles() {
	grace := a.cfg.HeldBundleGrace
	if grace == 0 {
		grace = 30 * time.Second
	}
	a.certMu.Lock()
	defer a.certMu.Unlock()
	for _, h := range a.pending {
		if h.sans == nil && !h.alerted && a.now().Sub(h.at) >= grace {
			h.alerted = alert.Raise(a.al, alert.Alert{Code: alert.CertBundleRefused, Detail: "a CertBundle names no live zone"})
		}
	}
}

// keepHubRevocation merges a revocation dated in hub time into the held ones.
//
// A key still waiting for its rebase holds a node-dated expiry (see
// rebaseLoadedRevocations). Merging a hub-dated one into it would take the max of two
// clocks and then be shifted by the offset a second time, so the renewal is put into
// the node's clock first: the rebase that follows moves the merged value back to hub
// time, and nothing reaches dns in a new order.
func (a *Agent) keepHubRevocation(c *policyv1.Revocation) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, loaded := a.revUnsynced[revKey{c.RevSeq, c.Kind}]; loaded {
		c.ExpiresAt -= a.hubOffset.Load()
	}
	a.keepRevocation(c)
}
