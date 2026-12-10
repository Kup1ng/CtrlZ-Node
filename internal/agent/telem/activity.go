package telem

import (
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// Limits of the activity heartbeat (p4-nodes 5.7, D31).
const (
	// ActivityEvery is how often a batch goes out.
	ActivityEvery = 60 * time.Second
	// MaxPendingKeys bounds the keys held between two flushes and the keys
	// remembered as already sent: the hub tracks at most 500,000 per node.
	MaxPendingKeys = 500_000
	// MaxBatchEntries is the hub's per-batch cap (200,000, D31); a larger window
	// goes out over several flushes.
	MaxBatchEntries = 200_000
	// MaxBatchBytes bounds a batch by its encoded size as well. 200,000 entries are 15 to
	// 20 MB, and no spec names the hub's receive cap for NodeHub, which may be gRPC's
	// default 4 MiB: a batch over it would be refused whole and requeued whole every
	// period, for good. What does not fit goes out in the next flushes.
	MaxBatchBytes = 3 << 20
	// DefaultLabelLimit is how many distinct client labels an Endpoint may hold pending
	// before a flush has told the aggregator its record's clients and client_cap. Until
	// then it cannot tell a known label from junk, so every label counts.
	DefaultLabelLimit = 1000
	// MaxKeysPerEndpoint bounds the keys one Endpoint may hold pending. A key is (label,
	// claim or source hash, protocol), so labels alone do not bound it: one tenant with
	// many clients and authorized prefixes could otherwise fill the map every tenant shares.
	MaxKeysPerEndpoint = 20_000
	// AcceptedIdle is how long an admitted label that the record does not list keeps its
	// place against client_cap after it was last sent. The record lists only clients with a
	// profile or an analytics level (P3 3.2), so the auto rows the hub made from these
	// labels never appear in it and the record cannot tell the node which rows are gone
	// (deleted by the tenant, or removed by the cleanup of P5). Time is the only signal the
	// node has: without it the set only grew, and after client_cap labels had been admitted
	// over the life of the agent every new label was dropped until it restarted.
	AcceptedIdle = 24 * time.Hour
	// DefaultLabel is the client every Plain DNS entry and every unlabelled encrypted query
	// carries (P3 3.3, dns.defaultClient). It is the schema's default client row, the place
	// overflow traffic goes to, so client_cap never applies to it. The record lists it only
	// when the tenant gave it a profile or a level, and a cap that dropped it would drop the
	// whole entry, claim_id included: the claim would look idle and ip_claim_take could hand
	// its address to another tenant.
	DefaultLabel = "default"
)

// Report is one thing dns saw: a query that passed step 4b (SC 7.6, Activity).
// It holds no name. Exactly one of ClaimID and SourceIPHash may be set, or neither.
type Report struct {
	EndpointID   [16]byte
	ClientLabel  string // "default" when the query named no client
	ClaimID      []byte // 16 bytes or empty
	SourceIPHash []byte // 16 bytes or empty
	Protocol     commonv1.Protocol
	At           time.Time
}

type key struct {
	ep       [16]byte
	label    string
	claim    string
	hash     string
	protocol commonv1.Protocol
}

type span struct{ first, last int64 }

// EndpointInfo is what the applied state says about one Endpoint.
type EndpointInfo struct {
	// Clients holds identity.ClientHash of every client of the record.
	Clients map[[16]byte]struct{}
	// Cap is the record's client_cap.
	Cap uint32
}

// Records looks up the Endpoints of a flush in one call, so a flush takes the
// applied-state lock once. An Endpoint the node holds no record of is absent
// from the result.
type Records interface {
	Lookup(eps [][16]byte) map[[16]byte]EndpointInfo
}

// Activity collects Reports and turns them into ActivityBatches.
type Activity struct {
	now   func() time.Time
	newID func() uint64
	rec   Records

	mu       sync.Mutex
	pending  map[key]span
	sent     map[key]int64                 // latest bucket already sent for a key
	accepted map[[16]byte]map[string]int64 // label -> unix second it was last sent
	// eps is the intake state per Endpoint (see Add), refreshed at every flush.
	eps     map[[16]byte]*epState
	maxKeys int    // MaxPendingKeys; a field so a test can use a small map
	epKeys  int    // MaxKeysPerEndpoint, likewise
	dropped uint64 // reports or entries dropped, counted with no name
	invalid uint64
	// lossEps holds the Endpoints that lost a key of activity since the last batch that went
	// out, and lossMore says that a loss has no Endpoint to name: more than 20,000 of them, or a
	// drop in dns before the agent (p5-analytics 5.5). The hub reads both to mark the Endpoints
	// whose client cleanup would run on incomplete activity, and to leave the hour out of its
	// coverage check. A label dropped at client_cap is no loss: it has no client row to clean.
	lossEps  map[[16]byte]struct{}
	lossMore bool
	dnsDrops uint64 // the last count of dropped activity that dns reported
}

// epState is what intake knows of one Endpoint.
type epState struct {
	// learned is true once a flush has read the record; clients and cap are then its
	// own. Before that every label counts, against DefaultLabelLimit.
	learned bool
	clients map[[16]byte]struct{}
	cap     uint32
	// counted holds the pending labels that count against the limit: those the record
	// lacks (every label while the record is not learned).
	counted map[string]struct{}
	keys    int // pending keys of this Endpoint
}

// isKnown reports whether label never counts against client_cap (spec 7.3), so junk
// labels cannot crowd out a real client's activity: a label the record lists, and
// DefaultLabel whether or not the record lists it (and before the record is learned).
func (st *epState) isKnown(label string) bool {
	if label == DefaultLabel {
		return true
	}
	if !st.learned {
		return false
	}
	_, ok := st.clients[identity.ClientHash(label)]
	return ok
}

func (st *epState) limit() int {
	if !st.learned {
		return DefaultLabelLimit
	}
	return int(st.cap)
}

// NewActivity returns an aggregator. now and newID default like NewFreeCounters.
func NewActivity(rec Records, now func() time.Time, newID func() uint64) *Activity {
	if now == nil {
		now = time.Now
	}
	if newID == nil {
		newID = randomID
	}
	return &Activity{now: now, newID: newID, rec: rec, pending: map[key]span{}, sent: map[key]int64{}, accepted: map[[16]byte]map[string]int64{},
		eps: map[[16]byte]*epState{}, maxKeys: MaxPendingKeys, epKeys: MaxKeysPerEndpoint,
		lossEps: map[[16]byte]struct{}{}}
}

// lossLocked records that Endpoint ep lost a key of activity. Caller holds a.mu.
func (a *Activity) lossLocked(ep [16]byte) {
	if _, ok := a.lossEps[ep]; ok {
		return
	}
	if len(a.lossEps) >= wire.MaxDroppedEndpoints {
		a.lossMore = true
		return
	}
	a.lossEps[ep] = struct{}{}
}

// NoteDNSDrops takes the count of activity items that dns dropped before the agent saw them
// (its buffer, or the socket), as dns reports it with its stats, since dns started. A count that
// is higher than the last one, or a first count above zero, means a loss with no Endpoint to
// name: the next batch carries dropped_more.
func (a *Activity) NoteDNSDrops(n uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n != a.dnsDrops && n > 0 {
		a.lossMore = true
	}
	a.dnsDrops = n
}

// takeLossLocked moves the loss into batch b. Caller holds a.mu.
func (a *Activity) takeLossLocked(b *telemetryv1.ActivityBatch) {
	for ep := range a.lossEps {
		id := ep
		b.DroppedEndpoints = append(b.DroppedEndpoints, id[:])
	}
	clear(a.lossEps)
	b.DroppedMore, a.lossMore = a.lossMore, false
}

// Add takes one report. It never blocks on anything but its own mutex.
func (a *Activity) Add(r Report) {
	lenOK := func(b []byte) bool { return len(b) == 0 || len(b) == 16 }
	if !names.ValidClientLabel(r.ClientLabel) || !lenOK(r.ClaimID) || !lenOK(r.SourceIPHash) ||
		len(r.ClaimID) != 0 && len(r.SourceIPHash) != 0 ||
		r.Protocol < commonv1.Protocol_PROTOCOL_UDP || r.Protocol > commonv1.Protocol_PROTOCOL_DOH3 {
		a.mu.Lock()
		a.invalid++
		a.mu.Unlock()
		return
	}
	b := bucketOf(r.At)
	k := key{ep: r.EndpointID, label: r.ClientLabel, claim: string(r.ClaimID), hash: string(r.SourceIPHash), protocol: r.Protocol}
	a.mu.Lock()
	defer a.mu.Unlock()
	if last, ok := a.sent[k]; ok && last >= b {
		return // this key and bucket went out already
	}
	if s, ok := a.pending[k]; ok {
		s.first, s.last = min(s.first, b), max(s.last, b)
		a.pending[k] = s
		return
	}
	// The shared map is bounded per Endpoint and as a whole, so a tenant that floods
	// its own Endpoints cannot push out another tenant's reports.
	st := a.eps[k.ep]
	if st == nil {
		st = &epState{counted: map[string]struct{}{}}
		a.eps[k.ep] = st
	}
	// DefaultLabel is not held to the per-Endpoint key bound either: its keys are one per
	// claim, authorized source and protocol, which the Endpoint's own setup bounds, and
	// junk labels must not be able to fill the bound and starve claim activity.
	if st.keys >= a.epKeys && k.label != DefaultLabel {
		a.dropped++
		a.lossLocked(k.ep)
		return
	}
	// client_cap at intake, not only at Flush: the map is shared by every tenant, so
	// labels over one Endpoint's cap that waited for the flush would hold places in it
	// for up to a minute. Only labels the record lacks count, so junk cannot crowd out
	// a known client; before a flush has read the record every label counts.
	known := st.isKnown(k.label)
	_, counted := st.counted[k.label]
	// A label the node admitted at an earlier flush already holds one of the cap's places
	// (the hub's auto row for it is not in the record, so isKnown cannot see it). Counting
	// it like a new label would let junk that arrived first in the window drop its report
	// at intake although Flush would let it through; the bound stays, because accepted is
	// itself held to the cap by admitUnknown.
	_, admitted := a.accepted[k.ep][k.label]
	if !known && !counted && !admitted && len(st.counted) >= st.limit() {
		a.dropped++
		return
	}
	if len(a.pending) >= a.maxKeys && !a.evictFor(k.ep, st, k.label == DefaultLabel) {
		a.dropped++
		a.lossLocked(k.ep)
		return
	}
	if !known && !admitted {
		st.counted[k.label] = struct{}{}
	}
	st.keys++
	a.pending[k] = span{first: b, last: b}
}

// evictFor makes room in the full map for a key of ep by removing one key of an
// Endpoint that holds more than its fair share. An Endpoint at or over its own
// share gets no room: it is the flooder. Caller holds a.mu.
//
// A DefaultLabel key is the claim and authorized-address activity of Plain DNS, the
// signal that keeps an address claim from looking idle (see DefaultLabel). So that an
// Endpoint's own junk keys cannot decide whether that activity goes out, such a key is not
// held to the fair share: it takes the place of a non-default key, of its own Endpoint
// first, else of an Endpoint over its share. And a victim is a non-default key whenever
// one is found; a default key goes only when its Endpoint is over its share and nothing
// better turned up (else one tenant's map full of default keys could never be reclaimed,
// and an Endpoint under its share keeps every claim key it has).
func (a *Activity) evictFor(ep [16]byte, st *epState, isDefault bool) bool {
	fair := a.maxKeys / max(1, len(a.eps))
	if !isDefault && st.keys >= fair {
		return false
	}
	probes := 8
	if isDefault {
		probes = 32
	}
	var other, otherDefault *key // victims of another Endpoint over its share
	// Map iteration starts at a random place, so a few probes find the big
	// Endpoints in proportion to what they hold.
	for try := 0; try < probes; try++ {
		for k := range a.pending {
			v := a.eps[k.ep]
			if v == nil {
				break
			}
			isDefKey := k.label == DefaultLabel
			if k.ep == ep {
				if isDefault && !isDefKey {
					a.evict(k, v)
					return true
				}
			} else if v.keys > fair {
				kc := k
				switch {
				case isDefKey && otherDefault == nil:
					otherDefault = &kc
				case !isDefKey && !isDefault:
					a.evict(k, v)
					return true
				case !isDefKey && other == nil:
					other = &kc
				}
			}
			break
		}
	}
	switch {
	case other != nil:
		a.evict(*other, a.eps[other.ep])
		return true
	case otherDefault != nil && st.keys < fair:
		a.evict(*otherDefault, a.eps[otherDefault.ep])
		return true
	}
	return false
}

// evict removes one pending key and counts it as dropped. Caller holds a.mu.
func (a *Activity) evict(k key, v *epState) {
	delete(a.pending, k)
	v.keys--
	a.dropped++
	a.lossLocked(k.ep)
}

// epStateFor returns the intake state of ep, creating it. Caller holds a.mu.
func (a *Activity) epStateFor(ep [16]byte) *epState {
	st := a.eps[ep]
	if st == nil {
		st = &epState{counted: map[string]struct{}{}}
		a.eps[ep] = st
	}
	return st
}

// place puts a key back in the pending map without the intake caps: it was admitted
// once, and the caller checked the size of the map. Caller holds a.mu.
func (a *Activity) place(k key, s span) {
	st := a.epStateFor(k.ep)
	if _, ok := a.pending[k]; !ok {
		st.keys++
		if !st.isKnown(k.label) {
			st.counted[k.label] = struct{}{}
		}
	}
	a.pending[k] = s
}

// Flush builds the next batch, or nil when there is nothing to send. It asks
// Records about every Endpoint it holds a label for, which may wait behind an
// Apply, so it must not be called from a path that dns or the Control stream
// waits on.
func (a *Activity) Flush() *telemetryv1.ActivityBatch {
	a.mu.Lock()
	if len(a.pending) == 0 {
		// A loss goes out on its own: whoever floods an Endpoint must not be able to keep
		// the hub from hearing of it by making no new activity (p5-analytics 5.5).
		var b *telemetryv1.ActivityBatch
		if len(a.lossEps) > 0 || a.lossMore {
			b = &telemetryv1.ActivityBatch{BatchId: a.newID()}
			a.takeLossLocked(b)
		}
		a.mu.Unlock()
		return b
	}
	take := a.pending
	a.pending = map[key]span{}
	for _, st := range a.eps {
		st.keys = 0
		clear(st.counted)
	}
	eps := map[[16]byte]struct{}{}
	for k := range take {
		eps[k.ep] = struct{}{}
	}
	// The Endpoints that hold admitted labels are looked up too, so the sets can be
	// trimmed against the record (trimAccepted).
	for ep := range a.accepted {
		eps[ep] = struct{}{}
	}
	a.mu.Unlock()

	list := make([][16]byte, 0, len(eps))
	for ep := range eps {
		list = append(list, ep)
	}
	infos := a.rec.Lookup(list)
	nowUnix := a.now().Unix()
	a.trimAccepted(infos, nowUnix)
	a.mu.Lock()
	// What the record says now governs the next window's intake. An Endpoint with no
	// record held and nothing pending is forgotten.
	for ep, st := range a.eps {
		if info, ok := infos[ep]; ok {
			st.learned, st.clients, st.cap = true, info.Clients, info.Cap
		} else {
			st.learned, st.clients = false, nil
		}
		if st.keys == 0 && len(st.counted) == 0 && !st.learned {
			delete(a.eps, ep)
		}
	}
	for ep, info := range infos {
		if a.eps[ep] == nil {
			a.eps[ep] = &epState{learned: true, clients: info.Clients, cap: info.Cap, counted: map[string]struct{}{}}
		}
	}
	a.mu.Unlock()
	b := &telemetryv1.ActivityBatch{BatchId: a.newID()}
	rest := map[key]span{}
	var dropped uint64
	sentNow := map[key]int64{}
	size, full := 0, false
	for k, s := range take {
		if full || len(b.Entries) >= MaxBatchEntries {
			rest[k] = s
			continue
		}
		info, ok := infos[k.ep]
		if !ok {
			dropped++ // a record we do not hold: the hub would refuse the entry by the pair rule anyway
			continue
		}
		_, known := info.Clients[identity.ClientHash(k.label)]
		known = known || k.label == DefaultLabel
		if !known && !a.admitUnknown(k.ep, k.label, info.Cap, nowUnix) {
			dropped++
			continue
		}
		e := &telemetryv1.ActivityEntry{EndpointId: k.ep[:], ClientLabel: k.label, Protocol: k.protocol,
			FirstSeenBucket: s.first, LastSeenBucket: s.last}
		if k.claim != "" {
			e.ClaimId = []byte(k.claim)
		} else if k.hash != "" {
			e.SourceIpHash = []byte(k.hash)
		}
		// 6 bytes cover the field tag and length prefix of the entry in the batch.
		es := proto.Size(e) + 6
		if size+es > MaxBatchBytes {
			full = true
			rest[k] = s
			continue
		}
		size += es
		b.Entries = append(b.Entries, e)
		sentNow[k] = s.last
	}
	a.mu.Lock()
	a.dropped += dropped
	for k, s := range rest {
		if cur, ok := a.pending[k]; ok {
			s.first, s.last = min(s.first, cur.first), max(s.last, cur.last)
		}
		a.place(k, s)
	}
	if len(a.sent)+len(sentNow) > MaxPendingKeys {
		a.sent = map[key]int64{} // only a repeat in one bucket costs a duplicate entry
	}
	for k, last := range sentNow {
		a.sent[k] = last
	}
	a.takeLossLocked(b)
	a.mu.Unlock()
	if len(b.Entries) == 0 && len(b.DroppedEndpoints) == 0 && !b.DroppedMore {
		return nil
	}
	return b
}

// trimAccepted keeps in the admission sets only the labels that still hold a place. A
// label the record lists now has its own client row (the hub made it), so it no longer
// counts against the cap; a label not sent for AcceptedIdle is let go, because the hub's
// row for it may be gone (see AcceptedIdle) and the record does not say; and the set of
// an Endpoint that is gone is dropped.
func (a *Activity) trimAccepted(infos map[[16]byte]EndpointInfo, now int64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	idle := int64(AcceptedIdle / time.Second)
	for ep, set := range a.accepted {
		info, ok := infos[ep]
		if !ok {
			delete(a.accepted, ep)
			continue
		}
		for label, last := range set {
			// last in the future means the node clock was ahead when it was stamped and has
			// stepped back; judging only now-last would hold the place until real time
			// caught up, so such a label is released like an idle one.
			if _, known := info.Clients[identity.ClientHash(label)]; known || last > now || now-last >= idle {
				delete(set, label)
			}
		}
		if len(set) == 0 {
			delete(a.accepted, ep)
		}
	}
}

// admitUnknown allows at most capN distinct labels per Endpoint that its record
// lacks. A label already allowed stays allowed while it keeps being sent (its time is
// renewed). The hub bounds its auto client rows by the same cap, so this keeps the
// traffic to labels from filling the batches, not the table.
func (a *Activity) admitUnknown(ep [16]byte, label string, capN uint32, now int64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	set := a.accepted[ep]
	if _, ok := set[label]; ok {
		set[label] = now
		return true
	}
	if uint32(len(set)) >= capN {
		return false
	}
	if set == nil {
		set = map[string]int64{}
		a.accepted[ep] = set
	}
	set[label] = now
	return true
}

// Dropped is how many reports or entries were dropped (over the cap of labels,
// unknown Endpoint, or a full table), and Invalid how many reports were refused
// at intake.
func (a *Activity) Dropped() (dropped, invalid uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.dropped, a.invalid
}

// Requeue puts a batch that could not be delivered back, so its entries go out
// with the next flush. Without it a failed upload would lose a bucket for good,
// because Flush already counted the entries as sent.
func (a *Activity) Requeue(b *telemetryv1.ActivityBatch) {
	a.mu.Lock()
	defer a.mu.Unlock()
	// The loss the batch carried was not heard: it goes out again with the next one.
	for _, id := range b.GetDroppedEndpoints() {
		if len(id) == 16 {
			a.lossLocked([16]byte(id))
		}
	}
	if b.GetDroppedMore() {
		a.lossMore = true
	}
	for _, e := range b.GetEntries() {
		if len(e.EndpointId) != 16 {
			continue
		}
		k := key{label: e.ClientLabel, claim: string(e.ClaimId), hash: string(e.SourceIpHash), protocol: e.Protocol}
		copy(k.ep[:], e.EndpointId)
		if a.sent[k] == e.LastSeenBucket {
			delete(a.sent, k)
		}
		s := span{first: e.FirstSeenBucket, last: e.LastSeenBucket}
		if cur, ok := a.pending[k]; ok {
			s.first, s.last = min(s.first, cur.first), max(s.last, cur.last)
		} else if len(a.pending) >= a.maxKeys {
			// A default key was admitted once and carries claim activity: it makes room
			// like a fresh one would (evictFor), every other key is dropped.
			if k.label != DefaultLabel || !a.evictFor(k.ep, a.epStateFor(k.ep), true) {
				a.dropped++
				a.lossLocked(k.ep)
				continue
			}
		}
		a.place(k, s)
	}
}
