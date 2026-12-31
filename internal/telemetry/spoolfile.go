package telemetry

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Where files go and when dns may write them (p5-analytics 4.4). dns adds files and the
// agent reads and deletes them, so a directory is the one hand-over and no socket carries a
// byte of it.
const (
	DirLog = "log"
	DirCnt = "cnt"

	// Free-space floors. A normal file needs 2 GiB and 10 percent free; a lost marker, which
	// holds no data, is written down to 100 MiB, because it is the one thing that tells the
	// reader a window is missing and not quiet.
	minFreeBytes     = 2 << 30
	minFreePercent   = 10
	minFreeLostBytes = 100 << 20

	// maxWaitingLost is how many lost windows wait in memory when not even the marker can be
	// written; the oldest goes first.
	maxWaitingLost = 1_500

	freeCheckEvery = time.Second
)

// logName is the name of a log file: the time it was cut in milliseconds, its batch id and
// its row count, so the agent can order files and count rows from the name alone.
func logName(ms int64, batchID uint64, rows int) string {
	return fmt.Sprintf("%013d-%016x-%d.lb", ms, batchID, rows)
}

// cntName is the name of a counters file: its window, its length and its batch id.
func cntName(bucketStart int64, window uint32, batchID uint64) string {
	return fmt.Sprintf("%013d-%04d-%016x.cb", bucketStart, window, batchID)
}

// spoolDisk decides, from the free space of the filesystem, whether a file may be written.
// The answer is cached for a second: a statfs for each file would be a syscall on the path
// of a node that writes a file every few seconds, which is cheap, but a flood of lost
// markers is not worth one each.
type spoolDisk struct {
	dir  string
	free func(string) (free, total uint64, err error)

	mu      sync.Mutex
	at      time.Time
	freeB   uint64
	totalB  uint64
	checked bool
}

func (d *spoolDisk) look(now time.Time) (free, total uint64) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if !d.checked || now.Sub(d.at) >= freeCheckEvery || now.Before(d.at) {
		f, t, err := d.free(d.dir)
		if err != nil {
			// An unreadable filesystem is not a reason to stop recording; the write itself
			// will say if the disk is the problem.
			f, t = 1<<50, 1<<51
		}
		d.freeB, d.totalB, d.at, d.checked = f, t, now, true
	}
	return d.freeB, d.totalB
}

// roomFor says whether a file of the given kind may be written now.
func (d *spoolDisk) roomFor(lost bool, now time.Time) bool {
	free, total := d.look(now)
	if lost {
		return free >= minFreeLostBytes
	}
	return free >= minFreeBytes && free*100 >= total*minFreePercent
}

// ensureDirs makes sure the two directories exist and are directories. They are made by the
// package install (dirs.conf), so a missing one means the node is not installed as it must
// be; dns creates nothing outside what its unit may write.
func ensureDirs(root string) error {
	for _, n := range []string{DirLog, DirCnt} {
		fi, err := os.Stat(filepath.Join(root, n))
		if err != nil {
			return fmt.Errorf("telemetry: spool directory %s: %w", n, err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("telemetry: spool %s is not a directory", n)
		}
	}
	return nil
}
