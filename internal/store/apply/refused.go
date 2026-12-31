package apply

// Refused blobs and their way back (SC 9.7 item 6, p4-nodes 7.2a).
//
// quarantine only ever adds to State.Quarantined, and it forgets the put that a refused
// blob held back. This file keeps store.Applied.Refused and Blocked true after every call
// that changes the quarantine state, ends a verdict the panel has no use for, and looks
// at every verdict again when the node runs another build: in Open, or with
// Config.RejudgeAfter in Open what keeps an Endpoint cut and in JudgeAgain the rest. A
// look that fails is still owed: JudgeAgain makes it again.
//
// Like the rest of the state, Refused, Blocked and the quarantine maps are shared with the
// state a rollback keeps, so every function here assigns new maps and edits none.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/quarantine"
	"github.com/Kup1ng/CtrlZ-Shared/reason"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
)

// noteRefusals brings Refused and Blocked up to date with w.Q after a call. pending is the
// pending list as it was before the call, delEps and putEps are the entry's (nil without
// an entry), and fetched is what the call asked each arrived blob for.
//
// A state that waits for JudgeAgain still has the name of the build before. A verdict this
// build adds meanwhile takes the name away: after a rollback that build would else take it
// for its own and never look at a blob that only the newer one refuses.
func (a *Applier) noteRefusals(w *store.Applied, pending map[[16]byte]*quarantine.Pending, delEps [][]byte, putEps []*policyv1.EndpointRecord, fetched map[[32]byte]*policyv1.BlobRef) {
	// A kind lives exactly as long as its verdict.
	refused := map[[32]byte]*policyv1.BlobRef{}
	for h := range w.Q.Quarantined {
		if ref := w.Refused[h]; ref != nil {
			refused[h] = ref
		} else if ref := fetched[h]; ref != nil {
			refused[h] = ref
			if w.Decoder != a.cfg.Decoder {
				w.Decoder = ""
			}
		}
	}
	w.Refused = refused

	blocked := maps.Clone(w.Blocked)
	if blocked == nil {
		blocked = map[[16]byte]*policyv1.EndpointRecord{}
	}
	// A pending record whose blob was refused since is dropped by quarantine. It is still
	// the latest put of its Endpoint, so it is kept here, unless one is kept already: a put
	// ends the entry before it, so a Pending next to an entry is what the repair of a lost
	// blob made from the Endpoint's older record.
	for id, p := range pending {
		if blocked[id] == nil && w.Q.Pending[id] == nil && bindsRefused(p.Record, w.Q) {
			blocked[id] = p.Record
		}
	}
	// The entry's own records come after, deletes first as quarantine applies them: they
	// are newer than anything that was waiting.
	for _, id := range delEps {
		delete(blocked, [16]byte(id))
	}
	for _, ep := range putEps {
		id := [16]byte(ep.EndpointId)
		delete(blocked, id)
		if bindsRefused(ep, w.Q) {
			blocked[id] = ep
		}
	}
	w.Blocked = blocked
}

func bindsRefused(ep *policyv1.EndpointRecord, q *quarantine.State) bool {
	for _, hb := range bindingHashes(ep) {
		if _, bad := q.Quarantined[[32]byte(hb)]; bad {
			return true
		}
	}
	return false
}

// boundHashes is every profile hash that some Endpoint binds, is waiting to bind, or
// would bind were it not refused.
func boundHashes(w *store.Applied) map[[32]byte]bool {
	bound := map[[32]byte]bool{}
	add := func(ep *policyv1.EndpointRecord) {
		for _, hb := range bindingHashes(ep) {
			bound[[32]byte(hb)] = true
		}
	}
	for _, ep := range w.Q.Endpoints {
		add(ep)
	}
	for _, p := range w.Q.Pending {
		add(p.Record)
	}
	for _, ep := range w.Blocked {
		add(ep)
	}
	return bound
}

// endDeletedVerdicts ends the verdict of a blob the panel deleted (del_blobs) when nothing
// binds it, so its set-aside copy does not stay for ever. One that is still bound keeps its
// verdict: forgetting it would have the node fetch and refuse the same bytes again.
func endDeletedVerdicts(w *store.Applied, deleted [][]byte) {
	var bound map[[32]byte]bool
	var drop [][32]byte
	for _, b := range deleted {
		h := [32]byte(b)
		if _, bad := w.Q.Quarantined[h]; !bad {
			continue
		}
		if bound == nil {
			bound = boundHashes(w) // one walk of the Endpoints for the whole entry
		}
		if !bound[h] {
			drop = append(drop, h)
		}
	}
	if len(drop) == 0 {
		return
	}
	bad, refused := maps.Clone(w.Q.Quarantined), maps.Clone(w.Refused)
	for _, h := range drop {
		delete(bad, h)
		delete(refused, h)
	}
	w.Q.Quarantined, w.Refused = bad, refused
}

// setAside answers a fetch from quarantine/. With the files in blobs/ it is all the second
// look may use: it asks the hub for nothing, so it works with the panel gone, and a slow hub
// holds neither the start of the node nor the entries that wait for the look.
type setAside struct{ root *store.Root }

// Fetch implements quarantine.Fetcher. A copy that is gone or rotted is not available,
// which leaves the hash wanted for the ordinary Retry to fetch.
func (s setAside) Fetch(h [32]byte, _ policyv1.BlobKind, _ uint64) ([]byte, bool) {
	b, err := s.root.ReadQuarantined(h)
	return b, err == nil
}

// unrecordedRef says what a hash refused before the kind was recorded is: a block page
// when its bytes are not a CZPB file and pass as a page, a profile otherwise. The bytes are
// the set-aside ones, or the file in blobs/ when the refusal was made of that one.
func (a *Applier) unrecordedRef(h [32]byte) *policyv1.BlobRef {
	ref := &policyv1.BlobRef{Hash: h[:], Kind: policyv1.BlobKind_BLOB_KIND_PROFILE}
	b, err := a.cfg.Root.ReadQuarantined(h)
	if err != nil {
		b, err = a.cfg.Root.ReadBlob(h)
	}
	if err == nil && !bytes.HasPrefix(b, []byte(blob.Magic)) && store.ValidBlockPage(b) == nil {
		ref.Kind = policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE
	}
	return ref
}

// rejudge is the second look made in Open: it saves the result itself, because no image
// is built from it yet. loaded is not changed: on an error it stays the state in use. The
// result, like loaded, is under the old name as long as JudgeAgain or the next start has
// verdicts to look at.
func (a *Applier) rejudge(loaded *store.Applied) (*store.Applied, error) {
	look := a.judged
	if a.cfg.RejudgeAfter > 0 {
		look = a.judgedCut
	}
	next, rec, err := look(loaded)
	if err != nil {
		return nil, err
	}
	if rec == nil {
		return next, nil // there was nothing to look at
	}
	defer rec.cleanup()
	// The set-aside files stay until the save: a cut before it starts over from them.
	if err := rec.persist(loaded.Q, next.Q); err != nil {
		return nil, fmt.Errorf("apply: persist blobs judged again: %w", err)
	}
	if err := a.cfg.Root.SaveApplied(next); err != nil {
		return nil, fmt.Errorf("apply: save the state judged again: %w", err)
	}
	return next, nil
}

// cutLookAgain is how soon after a failed look it is made again for the Endpoints that are
// cut: they have no binding a rollback could lose, so they do not wait out RejudgeAfter once
// more. A full disk that was freed must not leave them without DNS until a restart.
const cutLookAgain = 30 * time.Second

// JudgeAgain makes the second look that Open left for later, once Config.RejudgeAfter has
// passed, and commits it like a Retry. ran is false when nothing was due, or nothing that
// was due had anything to do. It asks the hub for nothing. A look that fails (Result.Err)
// stays owed: it is made again after another RejudgeAfter, and after cutLookAgain for the
// Endpoints that are cut.
func (a *Applier) JudgeAgain() (res Result, ran bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.cfg.Mono()
	full := a.judgeOwed && !now.Before(a.judgeAt)
	if !full && (a.cutAt.IsZero() || now.Before(a.cutAt)) {
		return res, false
	}
	// The next try is set before the work, so that a panic leaves the look owed too.
	a.cutAt = now.Add(cutLookAgain)
	look := a.judgedCut
	if full {
		look, a.judgeAt, ran = a.judged, now.Add(a.cfg.RejudgeAfter), true
	}
	defer func() {
		if r := recover(); r != nil {
			res, ran = Result{Err: errors.New("apply: panic while committing the second look"), Image: res.Image, ImageErr: res.ImageErr}, true
		}
	}()
	a.deleteReleased()
	a.fixImage(&res)
	next, rec, err := look(a.cur)
	if err != nil {
		res.Err = err
		return res, true
	}
	if rec != nil { // nil: no Endpoint is cut for a refused blob
		defer rec.cleanup()
		seq := next.Q.AppliedSeq
		res, ran = a.commit(commitArgs{work: next, rep: quarantine.Report{Seq: seq}, rec: rec, seq: seq, res: res}), true
		if res.Err != nil {
			return res, ran
		}
	}
	a.cutAt = time.Time{}
	// An early look that had every verdict in it saved them under this build's name, and
	// leaves nothing for the whole one.
	a.judgeOwed = a.judgeOwed && !full && a.cur.Decoder != a.cfg.Decoder
	// An image that fixImage built, or could not, is for the caller too.
	return res, ran || res.Image != "" || res.ImageErr != nil
}

// judgedCut is judged for the Endpoints whose own record is refused, so that they are cut,
// and for no others. The wait for JudgeAgain protects an earlier binding, and these have
// none: with the build before put back they are where they were, and without the look they
// would be without DNS for the whole wait, although this build may read their settings. One
// that is cut because a file was lost is not among them: the file can still come from the
// hub, and the build before could serve it. The other verdicts stay as they are, under the
// name of the build that gave them.
func (a *Applier) judgedCut(loaded *store.Applied) (*store.Applied, *recorder, error) {
	mine := loaded.Clone()
	mine.Q.Quarantined, mine.Blocked = map[[32]byte]reason.Code{}, map[[16]byte]*policyv1.EndpointRecord{}
	for id, ep := range loaded.Blocked {
		if own := loaded.Q.Endpoints[id]; !loaded.Q.Degraded[id] || own == nil || !bindsRefused(own, loaded.Q) {
			continue
		}
		mine.Blocked[id] = ep
		for _, hb := range bindingHashes(ep) {
			if why, bad := loaded.Q.Quarantined[[32]byte(hb)]; bad {
				mine.Q.Quarantined[[32]byte(hb)] = why
			}
		}
	}
	if len(mine.Blocked) == 0 {
		return loaded, nil, nil
	}
	next, rec, err := a.judged(mine)
	if err != nil || len(mine.Q.Quarantined) == len(loaded.Q.Quarantined) && len(mine.Blocked) == len(loaded.Blocked) {
		return next, rec, err
	}
	// The maps are the ones judged made for next.
	for h, why := range loaded.Q.Quarantined {
		if _, looked := mine.Q.Quarantined[h]; looked {
			continue
		}
		next.Q.Quarantined[h] = why
		if ref := loaded.Refused[h]; ref != nil {
			next.Refused[h] = ref
		}
	}
	for id, ep := range loaded.Blocked {
		if mine.Blocked[id] == nil {
			next.Blocked[id] = ep
		}
	}
	next.Decoder = loaded.Decoder
	return next, rec, nil
}

// judged gives the verdicts of another build their one second look, in memory, and returns
// the state that results under this build's name with the blobs still staged: the caller
// persists them, saves the state and calls rec.cleanup. loaded is not changed.
//
// The reports of the pass go to nobody. The hub heard of each refusal once, and
// Heartbeat.quarantined still counts what stays refused.
func (a *Applier) judged(loaded *store.Applied) (next *store.Applied, rec *recorder, err error) {
	defer func() {
		// A decoder that panics on hostile bytes costs this step, not the start.
		if recover() != nil {
			err = errors.New("apply: panic while judging refused blobs again")
		}
		if err != nil {
			if rec != nil {
				rec.cleanup()
			}
			next, rec = nil, nil
		}
	}()
	next = loaded.Clone()
	next.Decoder = a.cfg.Decoder
	q := next.Q

	// A profile nothing binds is not worth a look, and once loaded nothing would ever
	// delete it: its verdict is dropped, and a later put that names it fetches it afresh.
	// A block page is bound by profile blobs, not Endpoints, so each gets its look.
	bound := boundHashes(loaded)
	again := map[[32]byte]*policyv1.BlobRef{}
	for h := range q.Quarantined {
		ref := loaded.Refused[h]
		if ref == nil {
			ref = a.unrecordedRef(h)
		}
		if ref.Kind == policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE || bound[h] {
			again[h] = ref
		}
	}

	// Each blocked put becomes the Pending of its Endpoint. It replaces one that the repair
	// of a lost blob made, which holds an older record.
	wanted, pending := maps.Clone(q.Wanted), maps.Clone(q.Pending)
	maps.Copy(wanted, again)
	for id, ep := range loaded.Blocked {
		if q.Endpoints[id] == nil {
			continue // promote would bring a deleted Endpoint back
		}
		p := &quarantine.Pending{Record: ep, Wants: map[[32]byte]*policyv1.BlobRef{}}
		for _, hb := range bindingHashes(ep) {
			h := [32]byte(hb)
			if _, ok := q.Profiles[h]; ok {
				continue
			}
			if wanted[h] == nil {
				wanted[h] = &policyv1.BlobRef{Hash: hb, Kind: policyv1.BlobKind_BLOB_KIND_PROFILE}
			}
			p.Wants[h] = wanted[h]
		}
		pending[id] = p
	}

	// quarantine.Retry walks its whole wanted list, so it is given a state that wants only
	// the hashes being looked at. Every old verdict is off the list here: each is either in
	// `again` or dropped.
	scratch := *q
	scratch.Quarantined = map[[32]byte]reason.Code{}
	scratch.Pending = pending
	scratch.Wanted = maps.Clone(again)
	scratch.WantedCursor = [32]byte{}
	rec = newRecorder(context.Background(), a.cfg.Root, setAside{a.cfg.Root}, 0)
	// A refusal made of a file in blobs/ (a Retry that found a file there which an earlier
	// start could not open) has no set-aside copy.
	rec.disk = true
	// At least one pass, so that a blocked put whose blobs are all held is promoted too.
	for n := 0; n == 0 || n < len(again); n += quarantine.MaxWantedPerRetry {
		quarantine.Retry(&scratch, rec)
	}
	if rec.stageErr != nil {
		// Saving now would end verdicts whose blob was never looked at.
		return nil, rec, fmt.Errorf("apply: stage a refused blob: %w", rec.stageErr)
	}
	for h, ref := range wanted {
		if _, mine := again[h]; !mine {
			scratch.Wanted[h] = ref
		}
	}
	scratch.WantedCursor = q.WantedCursor
	next.Q, next.Refused, next.Blocked = &scratch, nil, nil
	a.noteRefusals(next, pending, nil, nil, rec.fetched)
	reconcileDegraded(next.Q)
	return next, rec, nil
}
