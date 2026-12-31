package telemetry

import (
	"os"
	"path/filepath"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// maxWaitingFiles is the number of counter windows that may wait in the spool before the
// window grows from 5 to 30 minutes (p5-analytics 4.3): a long outage then costs a sixth of
// the disk.
const maxWaitingFiles = 6

func (r *Recorder) dirOf(n string) string { return filepath.Join(r.cfg.Dir, n) }

func countFiles(dir string) int {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return 0
	}
	n := 0
	for _, e := range ents {
		if strings.HasSuffix(e.Name(), ".cb") {
			n++
		}
	}
	return n
}

func alignDown(t, step int64) int64 { return t - t%step }

// windowLoop swaps the counters at the end of each window on hub time and writes them. The
// window is 5 minutes. At each half hour it is chosen again for the half hour to come:
// 30 minutes while more than 6 files wait in the spool, else 5 minutes. A window never
// straddles a half hour, so a 30-minute one starts on one.
func (r *Recorder) windowLoop(done <-chan struct{}) {
	t := time.NewTicker(r.cfg.Tick)
	defer t.Stop()
	long := false
	begin := func(now time.Time) (start int64, length int64) {
		start = alignDown(now.Unix(), wire.CounterWindowShort)
		if start%wire.CounterWindowLong == 0 {
			long = r.cfg.CountFiles()+r.waitingLost() > maxWaitingFiles
		}
		if long && start%wire.CounterWindowLong == 0 {
			return start, wire.CounterWindowLong
		}
		return start, wire.CounterWindowShort
	}
	start, length := begin(r.cfg.HubNow())
	for {
		select {
		case <-done:
			// The window in progress goes out whole, under its own start: the hub sums two
			// files of one bucket (p5-analytics 4.3, SIGTERM).
			s, l := labelOf(start, length, r.cfg.HubNow())
			r.flushWindow(s, uint32(l))
			return
		case <-t.C:
		}
		now := r.cfg.HubNow()
		r.retryLost(now)
		// A step of hub time to another window ends this one at once, forward or back
		// (p5-analytics 4.7): the offset arrives after dns has started, or is corrected, and a
		// window that waited for the old time to come round would hold its counts for hours.
		if u := now.Unix(); u >= start && u < start+length {
			continue
		}
		s, l := labelOf(start, length, now)
		r.flushWindow(s, uint32(l))
		start, length = begin(now)
	}
}

// labelOf is the bucket a window's counts are written under. Normally its own start. After a
// step of hub time back the start is in the future, and the hub refuses a bucket that far
// ahead (its MaxObservationSkew), which would turn the whole window into a loss. The counts
// were made before now, so they go under the window of the same length that holds now; the hub
// sums files of one bucket (the SIGTERM case of 4.3).
func labelOf(start, length int64, now time.Time) (int64, int64) {
	if now.Unix() >= start {
		return start, length
	}
	return alignDown(now.Unix(), length), length
}

func (r *Recorder) waitingLost() int {
	r.lostMu.Lock()
	defer r.lostMu.Unlock()
	return len(r.waiting)
}

// flushWindow writes the counters of the window that ended. A window that cannot be sealed
// or written becomes a lost marker, which says "this time is missing" and so is not read as
// a quiet one.
func (r *Recorder) flushWindow(start int64, window uint32) {
	now := r.cfg.HubNow()
	cs, gs := rowsOf(r.c.swap(now))
	if len(cs)+len(gs) == 0 {
		return
	}
	if !r.hasKey() {
		r.markLost(start, window, now)
		return
	}
	ok := true
	for len(cs)+len(gs) > 0 {
		var rows telemetryv1.CounterRows
		n := wire.MaxCounterRowItems
		take := min(len(cs), n)
		rows.Counters, cs = cs[:take], cs[take:]
		take = min(len(gs), n-len(rows.Counters))
		rows.Categories, gs = gs[:take], gs[take:]
		if !r.writeCounters(start, window, &rows, now) {
			ok = false
		}
	}
	if !ok {
		// Some of the window is not on disk: the marker tells the reader the window is only
		// partly there. The hub treats a lost batch as a gap, never as a count to add.
		r.markLost(start, window, now)
	}
}

func (r *Recorder) writeCounters(start int64, window uint32, rows *telemetryv1.CounterRows, now time.Time) bool {
	if !r.disk.roomFor(false, now) {
		return false
	}
	id := r.cfg.NewID()
	b, err := r.sealCounters(id, start, window, rows)
	if err != nil {
		return false
	}
	data, err := proto.Marshal(b)
	if err != nil {
		return false
	}
	return writeSpoolFile(r.dirOf(DirCnt), cntName(start, window, id), data) == nil
}

// markLost writes the lost marker of a window, or keeps it in memory until there is room.
func (r *Recorder) markLost(start int64, window uint32, now time.Time) {
	r.lostWindows.Add(1)
	if !r.writeLost(start, window, now) {
		r.lostMu.Lock()
		r.waiting = append(r.waiting, lostWindow{start, window})
		if len(r.waiting) > maxWaitingLost {
			r.waiting = r.waiting[len(r.waiting)-maxWaitingLost:] // the oldest goes first
		}
		r.lostMu.Unlock()
	}
}

func (r *Recorder) writeLost(start int64, window uint32, now time.Time) bool {
	if !r.disk.roomFor(true, now) {
		return false
	}
	id := r.cfg.NewID()
	data, err := proto.Marshal(&telemetryv1.CountersBatch{BatchId: id, BucketStart: start, Window: window, Lost: true})
	if err != nil {
		return false
	}
	return writeSpoolFile(r.dirOf(DirCnt), cntName(start, window, id), data) == nil
}

// retryLost writes the markers that waited for room.
func (r *Recorder) retryLost(now time.Time) {
	r.lostMu.Lock()
	if len(r.waiting) == 0 {
		r.lostMu.Unlock()
		return
	}
	todo := r.waiting
	r.waiting = nil
	r.lostMu.Unlock()
	var left []lostWindow
	for _, w := range todo {
		if !r.writeLost(w.start, w.window, now) {
			left = append(left, w)
		}
	}
	if len(left) > 0 {
		r.lostMu.Lock()
		r.waiting = append(left, r.waiting...)
		if len(r.waiting) > maxWaitingLost {
			r.waiting = r.waiting[len(r.waiting)-maxWaitingLost:]
		}
		r.lostMu.Unlock()
	}
}
