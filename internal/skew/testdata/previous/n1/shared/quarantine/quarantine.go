package quarantine

import (
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

type Scope uint8

const (
	ScopeEntry  Scope = 1
	ScopeBlob   Scope = 2
	ScopeRecord Scope = 3
)

type Fetcher interface {
	Fetch(hash [32]byte, kind policyv1.BlobKind, size uint64) (data []byte, ok bool)
}

type Failure struct {
	Scope   Scope
	Seq     uint64
	Item    []byte
	Reason  reason.Code
	Section string
	Offset  uint64
}

type State struct {
	AppliedSeq uint64
	Head       [32]byte

	Profiles map[[32]byte]*blob.Profile

	BlockPages map[[32]byte]bool

	Quarantined map[[32]byte]reason.Code

	Wanted map[[32]byte]*policyv1.BlobRef

	WantedCursor [32]byte
	Endpoints    map[[16]byte]*policyv1.EndpointRecord
	Claims       map[[16]byte]*policyv1.ClaimRecord

	Degraded map[[16]byte]bool

	Pending map[[16]byte]*Pending
}

type Pending struct {
	Record *policyv1.EndpointRecord

	Wants map[[32]byte]*policyv1.BlobRef
}

func NewState() *State {
	return &State{
		Profiles: map[[32]byte]*blob.Profile{}, BlockPages: map[[32]byte]bool{}, Quarantined: map[[32]byte]reason.Code{},
		Endpoints: map[[16]byte]*policyv1.EndpointRecord{}, Claims: map[[16]byte]*policyv1.ClaimRecord{}, Degraded: map[[16]byte]bool{},
		Pending: map[[16]byte]*Pending{}, Wanted: map[[32]byte]*policyv1.BlobRef{},
	}
}

type Report struct {
	Advanced bool
	Seq      uint64

	Entry *Failure

	Quarantined []Failure

	Failed []Failure

	Missing [][32]byte

	Promoted [][16]byte

	KeptPrevious [][16]byte

	Degraded [][16]byte

	Applied int
}

func Apply(st *State, stored []byte, fetch Fetcher) (rep Report) {
	defer func() {
		if r := recover(); r != nil {
			rep = Report{Entry: &Failure{Scope: ScopeEntry, Seq: st.AppliedSeq + 1, Reason: reason.Panic}}
		}
	}()

	entry, err := wire.DecodeEntry(stored)
	if err != nil {
		return Report{Entry: failureOf(ScopeEntry, st.AppliedSeq+1, nil, err)}
	}
	rep.Seq = entry.Seq
	if entry.Seq != st.AppliedSeq+1 {
		return Report{Seq: entry.Seq, Entry: &Failure{Scope: ScopeEntry, Seq: entry.Seq, Reason: reason.IndexRange, Section: "seq"}}
	}
	if string(entry.PrevHash) != string(st.Head[:]) {
		return Report{Seq: entry.Seq, Entry: &Failure{Scope: ScopeEntry, Seq: entry.Seq, Reason: reason.HashMismatch, Section: "prev_hash"}}
	}

	ps := newPass(st, fetch, entry.Seq, &rep)
	for _, ref := range entry.PutBlobs {
		ps.obtain(ref)
	}

	for _, ep := range entry.PutEndpoints {
		for _, hb := range bindingHashes(ep) {
			var h [32]byte
			copy(h[:], hb)
			ref := ps.wanted[h]
			if ref == nil {

				ref = &policyv1.BlobRef{Hash: hb, Kind: policyv1.BlobKind_BLOB_KIND_PROFILE}
			}
			ps.obtain(ref)
		}
	}

	if len(entry.DelBlobs) != 0 {
		needed := neededHashes(st.Endpoints, st.Pending)
		for _, h := range entry.DelBlobs {
			var k [32]byte
			copy(k[:], h)
			if !needed[k] {
				delete(ps.wanted, k)
			}
		}
	}

	ps.walkWanted(MaxWantedPerApply)
	newProfiles, newPages, newBad := ps.profiles, ps.pages, ps.bad

	usable := func(h []byte) bool {
		var k [32]byte
		copy(k[:], h)
		_, a := newProfiles[k]
		_, b := st.Profiles[k]
		return a || b
	}

	endpoints := make(map[[16]byte]*policyv1.EndpointRecord, len(st.Endpoints))
	for k, v := range st.Endpoints {
		endpoints[k] = v
	}
	degraded := make(map[[16]byte]bool, len(st.Degraded))
	for k, v := range st.Degraded {
		degraded[k] = v
	}
	for _, id := range entry.DelEndpoints {
		var k [16]byte
		copy(k[:], id)
		delete(endpoints, k)
		delete(degraded, k)
		rep.Applied++
	}
	pending := make(map[[16]byte]*Pending, len(st.Pending))
	for k, v := range st.Pending {
		pending[k] = v
	}
	for _, id := range entry.DelEndpoints {
		var k [16]byte
		copy(k[:], id)
		delete(pending, k)
	}
	refs := map[[32]byte]*policyv1.BlobRef{}
	for _, ref := range entry.PutBlobs {
		var h [32]byte
		copy(h[:], ref.Hash)
		refs[h] = ref
	}
	isBad := func(h [32]byte) bool {
		_, a := st.Quarantined[h]
		_, b := newBad[h]
		return a || b
	}
	for _, ep := range entry.PutEndpoints {
		var k [16]byte
		copy(k[:], ep.EndpointId)

		delete(pending, k)
		if bindingsUsable(ep, usable) {
			endpoints[k] = ep
			delete(degraded, k)
			rep.Applied++
			continue
		}
		if p := pendingOf(st, ep, refs, usable, isBad); p != nil {
			pending[k] = p
			ps.want(p)
		}

		if prev, ok := st.Endpoints[k]; ok && !st.Degraded[k] {
			merged := proto.Clone(ep).(*policyv1.EndpointRecord)
			merged.Base, merged.Schedule, merged.Clients = prev.Base, prev.Schedule, prev.Clients
			endpoints[k] = merged
			rep.KeptPrevious = append(rep.KeptPrevious, k)
		} else {
			endpoints[k] = ep
			degraded[k] = true
			rep.Degraded = append(rep.Degraded, k)
		}
		rep.Applied++
	}
	promote(st, endpoints, degraded, pending, usable, isBad, &rep)
	claims := make(map[[16]byte]*policyv1.ClaimRecord, len(st.Claims))
	for k, v := range st.Claims {
		claims[k] = v
	}
	for _, id := range entry.DelClaims {
		var k [16]byte
		copy(k[:], id)
		delete(claims, k)
		rep.Applied++
	}
	for _, c := range entry.PutClaims {
		var k [16]byte
		copy(k[:], c.ClaimId)
		claims[k] = c
		rep.Applied++
	}

	profiles := make(map[[32]byte]*blob.Profile, len(st.Profiles)+len(newProfiles))
	for k, v := range st.Profiles {
		profiles[k] = v
	}
	for k, v := range newProfiles {
		profiles[k] = v
	}

	if len(entry.DelBlobs) != 0 {
		inUse := neededHashes(endpoints, pending)
		for _, h := range entry.DelBlobs {
			var k [32]byte
			copy(k[:], h)
			if !inUse[k] {
				delete(profiles, k)
				delete(ps.wanted, k)
			}
		}
	}
	pages := make(map[[32]byte]bool, len(st.BlockPages)+len(newPages))
	for k := range st.BlockPages {
		pages[k] = true
	}
	for k := range newPages {
		pages[k] = true
	}

	for _, h := range entry.DelBlobs {
		var k [32]byte
		copy(k[:], h)
		delete(pages, k)
	}
	bad := make(map[[32]byte]reason.Code, len(st.Quarantined)+len(newBad))
	for k, v := range st.Quarantined {
		bad[k] = v
	}
	for k, v := range newBad {
		bad[k] = v
	}
	capWanted(ps.wanted, endpoints, pending)

	st.Endpoints, st.Degraded, st.Claims, st.Pending = endpoints, degraded, claims, pending
	st.Profiles, st.BlockPages, st.Quarantined, st.Wanted = profiles, pages, bad, ps.wanted
	st.WantedCursor = ps.cursor

	storedHash := wire.EntryHash(st.Head, stored)
	st.AppliedSeq, st.Head = entry.Seq, storedHash
	rep.Advanced = true
	return rep
}

func failureOf(scope Scope, seq uint64, item []byte, err error) *Failure {
	f := &Failure{Scope: scope, Seq: seq, Item: item, Reason: reason.CodeOf(err)}
	if f.Reason == "" {
		f.Reason = reason.BadSection
	}
	if re, ok := err.(*reason.Error); ok {
		f.Section, f.Offset = re.Section, re.Offset
	}
	return f
}

func bindingHashes(ep *policyv1.EndpointRecord) [][]byte {
	var out [][]byte
	add := func(s *policyv1.StackRecord) {
		if s == nil {
			return
		}
		out = append(out, s.Profile1Hash)
		if len(s.Profile2Hash) != 0 {
			out = append(out, s.Profile2Hash)
		}
	}
	add(ep.Base)
	if ep.Schedule != nil {
		for _, w := range ep.Schedule.Windows {
			add(w.Stack)
		}
	}
	for _, c := range ep.Clients {
		add(c.Stack)
	}
	return out
}

func bindingsUsable(ep *policyv1.EndpointRecord, usable func([]byte) bool) bool {
	for _, h := range bindingHashes(ep) {
		if !usable(h) {
			return false
		}
	}
	return true
}
