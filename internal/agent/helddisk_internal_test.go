package agent

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/spooler"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
)

const gib = 1 << 30

// heldRig is freeHeldSpace with a filesystem of the spool and a /run that the test sets, and
// a runner that counts the restarts of dns and does what onRestart says.
type heldRig struct {
	t         *testing.T
	a         *Agent
	al        *alert.Memory
	dir       string
	disk, run spooler.Room
	restarts  int
	onRestart func()
}

func newHeldRig(t *testing.T) *heldRig {
	t.Helper()
	r := &heldRig{t: t, al: &alert.Memory{}, dir: t.TempDir(), onRestart: func() {},
		disk: spooler.Room{Free: 50 * gib, Total: 100 * gib},
		run:  spooler.Room{Free: gib, Total: gib, FreeFiles: 1000, Files: 1000}}
	sp, err := spooler.New(spooler.Config{Dir: r.dir, Now: time.Now, ScanLimit: 10,
		FS: func(string) (spooler.Room, error) { return r.disk, nil }})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sp.Close() })
	r.a = &Agent{al: r.al, spool: sp, cfg: Config{
		RunRoom: func() (spooler.Room, error) { return r.run, nil },
		Runner: &fake.Runner{Reply: func(c fake.Call) ([]byte, error) {
			if c.String() != "systemctl restart "+DNSUnit {
				t.Errorf("ran %q", c.String())
			}
			r.restarts++
			r.onRestart()
			return nil, nil
		}}}}
	return r
}

func (r *heldRig) check() { r.a.freeHeldSpace(context.Background()) }

// checkLater is a check once the hour since the last restart is over.
func (r *heldRig) checkLater() {
	r.a.heldRestartAt = r.a.heldRestartAt.Add(-heldRestartEvery)
	r.check()
}

func (r *heldRig) wantRestarts(n int, why string) {
	r.t.Helper()
	if r.restarts != n {
		r.t.Fatalf("%d restarts, want %d: %s", r.restarts, n, why)
	}
}

// A short state disk restarts dns, which frees what it holds deleted, and only as often as that
// can help. Mutations caught: no restart, one at every check, one again while the disk stayed
// short after the last (a disk full for another reason), none ever again after a restart that
// helped, and the alert not cleared.
func TestAShortStateDiskRestartsDNS(t *testing.T) {
	r := newHeldRig(t)
	heldByDNS := false
	r.onRestart = func() {
		if heldByDNS {
			r.disk.Free = 50 * gib
		}
	}

	r.check()
	r.wantRestarts(0, "a disk with room")
	if r.al.Count(alert.StateDiskShort) != 0 {
		t.Fatal("an alert for a disk with room")
	}
	r.disk.Free, heldByDNS = 0, true
	r.check()
	r.wantRestarts(1, "a short disk")
	if r.al.Count(alert.StateDiskShort) != 1 {
		t.Fatal("no alert")
	}
	// Short again at once: not within the hour, then again.
	r.disk.Free = 0
	r.check()
	r.wantRestarts(1, "within the hour")
	r.checkLater()
	r.wantRestarts(2, "a second after an hour")
	r.check()
	if r.al.Cleared(alert.StateDiskShort) != 1 {
		t.Error("the alert stands on a disk with room")
	}
	// Full for another reason: one restart, and no more while it stays short.
	r.disk.Free, heldByDNS = 0, false
	r.checkLater()
	r.checkLater()
	r.checkLater()
	r.wantRestarts(3, "one more for a disk a restart does not free")
}

// A disk that is nearly full for an ordinary reason hovers at the line. A restart that freed
// nothing to speak of is not made again because one check found the disk just above it, only
// after several found it well clear (NUNITS-S2-3). Mutations caught: the hold ended by the
// first check above the line, or by checks above it that are not twice the floor; a restart that
// freed next to nothing and lifted the disk just over the line taken for one that helped; a
// hold that never ends; and one set by a restart that freed much and left the disk near it.
func TestARestartThatFreedNothingIsNotRepeatedAtTheLine(t *testing.T) {
	const below, above, clear = uint64(gib - 1<<20), uint64(gib + 1<<20), uint64(3 * gib)
	r := newHeldRig(t)
	r.onRestart = func() { r.disk.Free = above } // it freed 2 MiB, which happens to cross the line
	r.disk.Free = below
	r.check()
	r.wantRestarts(1, "a short disk")
	r.onRestart = func() {}
	for range 2 * heldRearmChecks {
		r.disk.Free = above
		r.check()
		r.disk.Free = below
		r.checkLater()
	}
	r.wantRestarts(1, "the disk hovers at the line")

	r.disk.Free = clear
	for range heldRearmChecks - 1 {
		r.check()
	}
	r.disk.Free = below
	r.checkLater()
	r.wantRestarts(1, "not clear for long enough")
	r.disk.Free = clear
	for range heldRearmChecks {
		r.check()
	}
	// This restart frees much, and the disk stays under twice the floor: the next one is allowed.
	r.onRestart = func() { r.disk.Free = gib + gib/2 }
	r.disk.Free = below / 4
	r.checkLater()
	r.wantRestarts(2, "short again after a long time clear")
	r.disk.Free = below / 4
	r.checkLater()
	r.wantRestarts(3, "the last restart freed much")
}

// dns can write its socket directory on /run, whose size is below its memory ceiling, so a full
// /run restarts it too, under the same limits and without the state disk taking part
// (NUNITS-S2-4). Mutations caught: /run not asked, its inodes not asked, its alert missing or
// left standing, a restart at every check, and a hold on /run that also holds the state disk.
func TestAShortRunDirectoryRestartsDNS(t *testing.T) {
	r := newHeldRig(t)
	roomy := r.run
	r.onRestart = func() { r.run = roomy }
	r.check()
	r.wantRestarts(0, "room on /run")

	r.run.Free = r.run.Total / 5
	r.check()
	r.wantRestarts(1, "/run short of bytes")
	if r.al.Count(alert.RunShort) != 1 || r.al.Count(alert.StateDiskShort) != 0 {
		t.Fatalf("alerts %v", r.al.Codes())
	}
	r.check()
	if r.al.Cleared(alert.RunShort) != 1 {
		t.Error("the alert stands on a /run with room")
	}
	r.run.FreeFiles = 0
	r.checkLater()
	r.wantRestarts(2, "/run short of inodes")
	r.check() // the check that judges that restart

	// Something else fills /run: once, and a state disk that goes short still gets its restart.
	r.onRestart = func() {}
	r.run.Free = 0
	r.checkLater()
	r.checkLater()
	r.wantRestarts(3, "/run that a restart does not free")
	r.disk.Free = 0
	r.checkLater()
	r.wantRestarts(4, "a short state disk beside it")
}

// It is the new dns that empties /run, after systemctl has returned (Type=simple), so a
// restart is judged for /run at the next check. Mutations caught: /run judged in the call that
// restarted, which holds off the next restart after one that worked, and never judged at all,
// which restarts every hour for a /run that something else fills.
func TestARestartIsJudgedForRunOnceTheNewProcessRuns(t *testing.T) {
	r := newHeldRig(t)
	roomy := r.run
	r.run.Free = 0
	r.check()
	r.wantRestarts(1, "/run full")
	r.run = roomy // the new process has started
	r.check()
	r.run.Free = 0 // filled again within minutes
	r.checkLater()
	r.wantRestarts(2, "the restart before had freed /run")
	r.check() // it stays full
	r.checkLater()
	r.checkLater()
	r.wantRestarts(2, "a restart that freed nothing")
}

// A disk may stay between the floor and twice the floor for good, so a hold also ends after a
// day, and at once when under half of what the restart left is free (NUNITS-C3-1). Mutations
// caught: either end missing, inodes left out of the second, and a hold that ends for any new
// dip under the floor.
func TestAHoldEndsAfterADayOrAGreatLoss(t *testing.T) {
	const left, usual = uint64(gib - 1<<20), uint64(gib + gib/2)
	r := newHeldRig(t)
	r.disk.FreeFiles, r.disk.Files = 500_000, 1_000_000
	r.disk.Free = left
	r.check()
	r.wantRestarts(1, "a short disk")
	for range 2 * heldRearmChecks {
		r.disk.Free = usual
		r.check()
	}
	r.disk.Free = left - 1<<20
	r.checkLater()
	r.wantRestarts(1, "a small dip under the floor")

	r.disk.Free = left / 4
	r.checkLater()
	r.wantRestarts(2, "most of what was left is gone")
	r.checkLater()
	r.wantRestarts(2, "held again at the new level")

	r.a.diskWatch.heldAt = r.a.diskWatch.heldAt.Add(-heldFor)
	r.checkLater()
	r.wantRestarts(3, "the hold is a day old")

	r.disk.FreeFiles = 500_000 / 4
	r.checkLater()
	r.wantRestarts(4, "most of the free inodes are gone")
}

// A dns that makes spool files as fast as the agent removes them keeps every listing cut, and
// only its end stops that (NUNITS-S2-1). Mutations caught: the overrun not asked, a restart at
// every check, one that the hold of an earlier restart stops, and the alert left standing.
func TestAnOverrunSpoolRestartsDNS(t *testing.T) {
	r := newHeldRig(t)
	next := 0
	flood := func() {
		for range 20 { // one scan each, 12 new files into a listing of 10: cut every time
			for range 12 {
				next++
				name := fmt.Sprintf("%013d-%016x-1.lb", time.Now().UnixMilli(), next)
				if err := os.WriteFile(filepath.Join(r.dir, "log", name), []byte("x"), 0o640); err != nil {
					t.Fatal(err)
				}
			}
			r.a.spool.Scan()
		}
	}
	r.check()
	r.wantRestarts(0, "a quiet spool")
	flood()
	// left by a restart for the disk: it says nothing about a flood
	r.a.diskWatch.held, r.a.diskWatch.heldAt = true, time.Now()
	r.check()
	r.wantRestarts(1, "an overrun")
	if r.al.Count(alert.SpoolOverrun) != 1 {
		t.Fatal("no alert")
	}
	r.check()
	r.wantRestarts(1, "within the hour")
	r.checkLater()
	r.wantRestarts(2, "still overrun an hour later")

	ents, err := os.ReadDir(filepath.Join(r.dir, "log"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if err := os.Remove(filepath.Join(r.dir, "log", e.Name())); err != nil {
			t.Fatal(err)
		}
	}
	r.a.spool.Scan()
	r.checkLater()
	r.wantRestarts(2, "the flood is over")
	if r.al.Cleared(alert.SpoolOverrun) != 1 {
		t.Error("the alert stands with no overrun")
	}
}
