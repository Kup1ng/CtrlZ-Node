package apply

import (
	"maps"
	"slices"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
)

// keepServed gives an Endpoint whose latest record is not bound the binding the served image
// has for it (p4-nodes 7.6a). Only while there is a floor: a state file that was lost or
// rolled back has no earlier binding of its own, or an older one, while dns answers by the
// image's. The image's is the healthy earlier version of the owner's rule (Plan.md D167
// item 2), so cutting the Endpoint would be wrong, and so would going back to an older
// binding that the state still holds: the node never serves anything older than the image.
// The latest record stays pending or held back, and takes over when its blobs can be had.
//
// It is called for a snapshot and for the entry that brings the state to the floor, the two
// calls after which an image is built from such a state again. An entry below that needs no
// such step: nothing of it is served.
func (a *Applier) keepServed(w *store.Applied) {
	if a.floorImage == nil {
		return
	}
	// The Endpoints whose latest record is not bound: cut, waiting for a blob, or held back
	// for a refused one.
	unbound := slices.Collect(maps.Keys(w.Q.Degraded))
	unbound = slices.AppendSeq(unbound, maps.Keys(w.Q.Pending))
	unbound = slices.AppendSeq(unbound, maps.Keys(w.Blocked))
	a.takeServed(w, a.floorImage, unbound)
}

// takeServed gives each Endpoint of ids the binding im has for it, when im serves it and
// every file of that binding opens, and returns how many it gave one.
func (a *Applier) takeServed(w *store.Applied, im *image.Image, ids [][16]byte) (taken int) {
	if len(ids) == 0 {
		return 0
	}
	q := w.Q
	// The maps may be shared with the state in use: copies are edited.
	endpoints, degraded := maps.Clone(q.Endpoints), maps.Clone(q.Degraded)
	profiles, wanted := maps.Clone(q.Profiles), maps.Clone(q.Wanted)
	quarantined, refused := maps.Clone(q.Quarantined), maps.Clone(w.Refused)
	files := newServedFiles(a.cfg.Root.ReadBlob)
	for _, id := range ids {
		ep := endpoints[id]
		served, ok := im.ByEndpointID(id)
		if ep == nil || !ok || served.Degraded {
			continue
		}
		// Only the binding is the image's: the rest of the record is the state's.
		merged := proto.Clone(ep).(*policyv1.EndpointRecord)
		merged.Base, merged.Schedule, merged.Clients = served.Record.Base, served.Record.Schedule, served.Record.Clients
		if !files.bind(profiles, merged) {
			continue
		}
		for _, hb := range bindingHashes(merged) {
			h := [32]byte(hb)
			delete(wanted, h)
			// The file opened, so a verdict on it is another build's, one that this build has
			// not looked at yet (JudgeAgain): it must not cut what the image serves.
			delete(quarantined, h)
			delete(refused, h)
		}
		endpoints[id] = merged
		delete(degraded, id)
		taken++
	}
	q.Endpoints, q.Degraded, q.Profiles, q.Wanted = endpoints, degraded, profiles, wanted
	q.Quarantined, w.Refused = quarantined, refused
	// A file opened for one Endpoint is open for every one that binds it, of the same account
	// or of another, and also for one that im does not have.
	reconcileDegraded(q)
	dropServedHolds(w)
	return taken
}

// dropServedHolds ends the hold of a record that its Endpoint is served with now: nothing
// keeps it back, and the next second look may be long away or already made. One that
// differs from what is served stays held, also when its blobs are open: its Endpoint has an
// earlier binding, and JudgeAgain switches it once the upgrade watch has passed.
func dropServedHolds(w *store.Applied) {
	blocked := maps.Clone(w.Blocked)
	maps.DeleteFunc(blocked, func(id [16]byte, rec *policyv1.EndpointRecord) bool {
		return !w.Q.Degraded[id] && !bindsRefused(rec, w.Q) && proto.Equal(w.Q.Endpoints[id], rec)
	})
	w.Blocked = blocked
}

// servedFiles reads the profiles of one takeServed from their files, each of them once,
// whether it can be used or not. Many Endpoints bind the same profile, a file can be 64 MiB,
// and all of it is under the apply lock, where a hard_disable waits.
type servedFiles struct {
	read   func([32]byte) ([]byte, error) // checks the hash
	opened map[[32]byte]*blob.Profile
	bad    map[[32]byte]bool
}

func newServedFiles(read func([32]byte) ([]byte, error)) *servedFiles {
	return &servedFiles{read: read, opened: map[[32]byte]*blob.Profile{}, bad: map[[32]byte]bool{}}
}

// open is the profile of the file of h, nil when it cannot be read or opened.
func (f *servedFiles) open(h [32]byte) *blob.Profile {
	if p := f.opened[h]; p != nil || f.bad[h] {
		return p
	}
	data, err := f.read(h)
	var p *blob.Profile
	if err == nil {
		p, err = blob.Open(data)
	}
	if err != nil {
		f.bad[h] = true
		return nil
	}
	f.opened[h] = p
	return p
}

// bind adds to profiles the ones ep binds that are not there. It adds nothing and reports
// false unless every one of them can be used: a binding that half opens is none. The file is
// what is asked, not the verdicts of the state: one this build gave comes out the same again.
func (f *servedFiles) bind(profiles map[[32]byte]*blob.Profile, ep *policyv1.EndpointRecord) bool {
	got := map[[32]byte]*blob.Profile{}
	for _, hb := range bindingHashes(ep) {
		if len(hb) != 32 {
			return false
		}
		h := [32]byte(hb)
		if _, ok := profiles[h]; ok {
			continue
		}
		p := f.open(h)
		if p == nil {
			return false
		}
		got[h] = p
	}
	maps.Copy(profiles, got)
	return true
}
