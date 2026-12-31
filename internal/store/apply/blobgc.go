package apply

// When a blob file is deleted (p4-nodes 7.2a, SC 9.7 item 8).
//
// dns opens a profile late, by path: the first query of an Endpoint reads the file that the
// image it serves names. So a file may go only when dns serves an image that does not list
// it, and building or publishing such an image proves nothing: dns may be down, may not
// have opened it, or may not have been told yet (the agent names images to dns after a
// whole run of entries). image_ack is the one message that says "opened, and queries are
// served from it", and every build of dns has sent it, so an upgrade of either process
// changes nothing here.
//
// A blob that leaves the state is noted with the first image that does not list it. The
// file goes once an image at or after that one was acknowledged in this run of the agent,
// BlobGrace ago or more. The notes and the acknowledgements are memory only: a restarted
// agent cannot know which image a running dns serves, so it notes what it finds on disk
// again and waits for an acknowledgement of its own.
//
// While no dns acknowledges anything nothing is deleted and blobs/ grows by what the log
// replaces meanwhile. That is accepted: any cap that deleted a file earlier would delete
// one that dns may still open.
//
// An acknowledgement releases only what the state no longer names at all (named): a wanted
// or bound file that the state could not open is the node's own copy of that blob.

import (
	"sync"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/quarantine"
	"github.com/Kup1ng/CtrlZ-Shared/reason"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
)

// DefaultBlobGrace is how long after an acknowledgement the files that only older images
// name are kept: work that took the previous image just before the swap (a pass over the
// Grants, a Domain Test) may still open a profile of it. It is the 60 s the catalogue gives
// its old set (p6-catalog 11.3). Provisional.
const DefaultBlobGrace = 60 * time.Second

// imageID orders images as they are built: by seq, then by the generation of a rebuild.
type imageID struct {
	seq uint64
	gen uint32
}

func (a imageID) before(b imageID) bool {
	return a.seq < b.seq || (a.seq == b.seq && a.gen < b.gen)
}

func imageIDOf(name string) (imageID, bool) {
	seq, gen, ok := image.ParseDirName(name)
	return imageID{seq, gen}, ok
}

// ack is one image dns said it serves, and when it said so.
type ack struct {
	id  imageID
	at  time.Time
	set bool
}

// acks is what the deletion needs from the acknowledgements of this run. Three of them, so
// that a node whose image changes more often than the grace never restarts the wait of one
// that is already counting: ripe has waited out its grace, waiting is counting, and next is
// the newest one that arrived meanwhile.
//
// mu is its own lock and is never held across work: the socket's reader records an
// acknowledgement while an Apply holds Applier.mu.
type acks struct {
	mu                  sync.Mutex
	ripe, waiting, next ack
}

// settle moves on what has waited long enough. mu is held.
func (l *acks) settle(now time.Time, grace time.Duration) {
	for l.waiting.set && now.Sub(l.waiting.at) >= grace {
		l.ripe, l.waiting, l.next = l.waiting, l.next, ack{}
	}
}

func (l *acks) add(id imageID, now time.Time, grace time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.settle(now, grace)
	covered := func(a ack) bool { return a.set && !a.id.before(id) }
	switch {
	case covered(l.ripe) || covered(l.waiting) || covered(l.next):
		// The same image again (a dns that reconnected) must not restart its wait.
	case !l.waiting.set:
		l.waiting = ack{id, now, true}
	default:
		l.next = ack{id, now, true}
	}
}

// released is the newest image whose acknowledgement is at least grace old.
func (l *acks) released(now time.Time, grace time.Duration) (imageID, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.settle(now, grace)
	return l.ripe.id, l.ripe.set
}

// ImageAcked records that dns opened the image of this name and serves from it. It never
// waits for an Apply, so it may be called from the socket's reader.
func (a *Applier) ImageAcked(name string) {
	id, ok := imageIDOf(name)
	if !ok {
		return
	}
	// dns cannot serve an image newer than the current one. Such a name is from before the
	// state and the image were both lost, and its order says nothing about the images
	// built since.
	if cur, ok := a.currentID(); !ok || cur.before(id) {
		return
	}
	a.acks.add(id, a.cfg.Mono(), a.cfg.BlobGrace)
}

// currentID is the image image/current names; false when there is none.
func (a *Applier) currentID() (imageID, bool) {
	name, err := image.CurrentName(a.cfg.Root.Path(store.DirImage))
	if err != nil {
		return imageID{}, false
	}
	return imageIDOf(name)
}

// deleteReleased deletes the noted files that dns has moved past. a.mu is held.
func (a *Applier) deleteReleased() {
	if len(a.doomed) == 0 {
		return
	}
	upTo, ok := a.acks.released(a.cfg.Mono(), a.cfg.BlobGrace)
	if !ok {
		return
	}
	// The current image is built from the state, except while it is ahead of it (the floor)
	// or behind it (a swap that failed). Then what it lists is kept as well. Under the floor
	// that is the image adoptServedImage read and nothing replaces it, so it is not read
	// again for every entry the node catches up on.
	var served map[[32]byte]struct{}
	if a.floor.Load() != 0 {
		served = a.floorSet
	}
	var keep map[[32]byte]bool // built once, and only when a note is ripe
	for h, since := range a.doomed {
		if upTo.before(since) {
			continue
		}
		if a.opened(h) {
			delete(a.doomed, h)
			continue
		}
		if keep == nil {
			keep = named(a.cur)
		}
		if keep[h] {
			continue // the note stays: the file goes once the state has no reason for it
		}
		if served == nil && a.imageStale {
			im, err := image.OpenCurrent(a.cfg.Root.Path(store.DirImage))
			if err != nil {
				return // what it lists is unknown: the next pass tries again
			}
			served = map[[32]byte]struct{}{}
			for _, b := range im.Blobs() {
				served[b] = struct{}{}
			}
		}
		if _, ok := served[h]; ok {
			continue
		}
		if a.cfg.Root.DeleteBlob(h) == nil {
			delete(a.doomed, h)
		}
	}
}

// holdBack is for a state write that reported an error. It can have reached the disk all the
// same (a failed sync of the directory comes after the rename), and the next start then
// reads q, so the files q names must stay although cur does not name them: their notes are
// dropped. The next write that succeeds settles which state is on disk (after).
func (a *Applier) holdBack(q *quarantine.State) {
	for h := range blobsOf(q) {
		if !a.opened(h) {
			delete(a.doomed, h)
			a.unsure[h] = struct{}{}
		}
	}
}

// opened reports whether the state holds the blob open, so every image built from it lists it.
func (a *Applier) opened(h [32]byte) bool {
	_, profile := a.cur.Q.Profiles[h]
	return profile || a.cur.Q.BlockPages[h]
}

// named is every hash the state names: a blob it holds open, one it wants, and every profile
// an Endpoint record binds (current, pending, or held back by a refusal). The file of one of
// these is kept also when the state could not open it: Retry and the second look take it
// from blobs/ before they ask the hub, so a cut Endpoint may be one read away from being
// served (p4-nodes 7.6a). It walks every Endpoint, so a pass builds it once.
func named(w *store.Applied) map[[32]byte]bool {
	keep := boundHashes(w)
	for h := range w.Q.Wanted {
		keep[h] = true
	}
	for h := range blobsOf(w.Q) {
		keep[h] = true
	}
	return keep
}

// noteOrphans notes the blob files that the state does not hold open and no later commit
// will see leave it: what a crash left between promoting a blob and committing the state
// that names it, and what the run before had not deleted yet. They wait like any other,
// because a dns that runs across a restart of the agent may still serve an older image
// that lists them. One the state still wants or binds is noted too and waits longer, until
// nothing names it (deleteReleased). It returns how many it noted that nothing names. skip
// are hashes to leave for the next start (Open).
//
// What image/current lists and the state does not is left out, because a state that was
// lost or damaged is fresh and names nothing while that image still serves, and the floor
// releases those files itself. Not so after a start that kept a stale image: no commit
// will ever see them leave, so they are noted for the first image built after that one.
func (a *Applier) noteOrphans(skip map[[32]byte]reason.Code) int {
	files, err := a.cfg.Root.ListBlobs()
	if err != nil {
		return 0
	}
	listed := map[[32]byte]bool{}
	if im, err := image.OpenCurrent(a.cfg.Root.Path(store.DirImage)); err == nil {
		for _, h := range im.Blobs() {
			listed[h] = true
		}
	}
	// With no image at all any later acknowledgement is of an image built after this.
	since, _ := a.currentID()
	keep := named(a.cur)
	n := 0
	for _, h := range files {
		if _, ok := skip[h]; ok || a.opened(h) {
			continue
		}
		switch {
		case !listed[h]:
			a.doomed[h] = since
		case a.imageStale:
			// A rebuild never reuses a name, so every later image is at or after this.
			a.doomed[h] = imageID{since.seq, since.gen + 1}
		default:
			continue
		}
		if !keep[h] {
			n++
		}
	}
	return n
}
