package apply

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
)

// The applied state's side of a cut Endpoint (p4-nodes 7.6a): which ones it marks, and
// putting back a profile file that dns cannot use.

// restoreEvery bounds how often one profile file is looked at again for dns: a file that
// stays bad must not be read (up to 64 MiB) and written every few seconds.
const restoreEvery = 30 * time.Second

// RestoreProfile writes the file of an open profile of the state again from the copy in
// memory, when dns says it cannot use it. The file is replaced by a rename, so dns reads
// either the old bytes or the new ones; the state and the image do not change. unreadable
// means dns could not read the file at all: it is then written even if this process reads it
// well, since what dns cannot open may be the file's mode or owner. It reports whether it
// wrote.
//
// A profile the state does not hold open is not this function's: it is wanted, and Retry
// fetches it, or it was refused, and the same bytes would be refused again.
func (a *Applier) RestoreProfile(h [32]byte, unreadable bool) (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p := a.cur.Q.Profiles[h]
	if p == nil {
		return false, nil
	}
	now := a.cfg.Mono() // the clock of BlobGrace: a step of the node clock is not in it
	if last, ok := a.restored[h]; ok && now.Sub(last) < restoreEvery {
		return false, nil
	}
	if a.restored == nil {
		a.restored = map[[32]byte]time.Time{}
	}
	for k, t := range a.restored {
		if now.Sub(t) >= restoreEvery {
			delete(a.restored, k)
		}
	}
	a.restored[h] = now
	if !unreadable && a.cfg.Root.BlobIntact(h) {
		return false, nil // dns reads it again when its hold ends
	}
	data := p.Bytes()
	if sha256.Sum256(data) != h {
		return false, errors.New("apply: the profile in memory does not hash to its name")
	}
	// As every call that writes: on a full disk the released files are the room it needs.
	a.deleteReleased()
	if err := a.cfg.Root.W.WriteFile(a.cfg.Root.BlobPath(h), data, store.ModeShared); err != nil {
		return false, fmt.Errorf("apply: restore a profile file: %w", err)
	}
	return true, nil
}

// Cut is an enabled Endpoint the state marks Degraded: it has no usable binding, so dns cuts
// its DNS (SC 9.7 item 7). One that is soft_disabled or hard_disabled is not listed: it does
// not answer by its policy either way.
type Cut struct {
	Endpoint [16]byte
	// Reason is the code of a refused profile it binds, or hash_mismatch: the bytes of a
	// profile are not there.
	Reason reason.Code
	// Waiting says a profile it needs is still wanted, so a Retry can end the cut.
	Waiting bool
}

// ServedCuts is the Endpoints that are cut, and the records the list of dns is held against.
// They are the state's, except below the floor: dns then answers by the served image and
// nothing of the state is served, so what the state marks Degraded is not a cut yet, and an
// Endpoint the state lacks or binds differently can be one. The map may be kept: a commit
// replaces the state's and never edits it (store.Applied.Clone rests on the same).
func (a *Applier) ServedCuts() ([]Cut, map[[16]byte]*policyv1.EndpointRecord) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.floorImage == nil {
		return CutEndpoints(a.cur), a.cur.Q.Endpoints
	}
	served := store.NewApplied()
	served.Q.Quarantined = a.cur.Q.Quarantined // for the reason: the image holds none
	for _, id := range a.floorImage.EndpointIDs() {
		if ep, ok := a.floorImage.ByEndpointID(id); ok {
			served.Q.Endpoints[id] = ep.Record
			if ep.Degraded {
				served.Q.Degraded[id] = true
			}
		}
	}
	return CutEndpoints(served), served.Q.Endpoints
}

// Binds reports whether an Endpoint record names the profile h.
func Binds(rec *policyv1.EndpointRecord, h [32]byte) bool {
	return slices.ContainsFunc(bindingHashes(rec), func(b []byte) bool { return bytes.Equal(b, h[:]) })
}

// CutEndpoints lists them in id order.
func CutEndpoints(ap *store.Applied) []Cut {
	var out []Cut
	q := ap.Q
	for id, degraded := range q.Degraded {
		rec := q.Endpoints[id]
		if !degraded || rec == nil || rec.AdminState != commonv1.AdminState_ADMIN_STATE_ENABLED {
			continue
		}
		c := Cut{Endpoint: id, Reason: reason.HashMismatch, Waiting: q.Pending[id] != nil}
		for _, hb := range bindingHashes(rec) {
			if len(hb) != 32 {
				continue
			}
			h := [32]byte(hb)
			if code, ok := q.Quarantined[h]; ok {
				c.Reason = code
			}
			if _, ok := q.Wanted[h]; ok {
				c.Waiting = true
			}
		}
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool { return bytes.Compare(out[i].Endpoint[:], out[j].Endpoint[:]) < 0 })
	return out
}
