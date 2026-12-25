package agent

import (
	"context"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/spooler"
)

// runDir is the tmpfs that holds the socket directory of dns, which dns can write.
const runDir = "/run"

const (
	// heldRestartEvery is the least time between two restarts of dns by freeHeldSpace.
	heldRestartEvery = time.Hour
	// heldRearmChecks is how many checks in a row (minutes) must find a filesystem well
	// clear of short before a restart that did not help is tried on it again.
	heldRearmChecks = 5
	// heldFor is the longest a restart that did not help holds off the next one. A disk may
	// stay between the floor and twice the floor for good, and never count as well clear.
	heldFor = 24 * time.Hour
)

// roomWatch is what freeHeldSpace remembers of one filesystem.
type roomWatch struct {
	short bool // the alert stands
	held  bool // a restart freed little or left it short: another would free nothing
	clear int  // checks in a row that found it well clear, while held
	// When the hold was set, and the room that restart left.
	heldAt   time.Time
	heldRoom spooler.Room
}

// fellWellBelow says that under half of the bytes or inodes that before had free are left:
// far more was taken than a filesystem that hovers at its line moves by.
func fellWellBelow(now, before spooler.Room) bool {
	return now.Total > 0 && (now.Free < before.Free/2 || now.Files > 0 && now.FreeFiles < before.FreeFiles/2)
}

// look takes in one check: it raises or clears the alert of code, and ends held once the
// filesystem has been well clear for long enough. A single check above the line must not do
// that: a disk that is nearly full for an ordinary reason hovers there. The hold also ends
// after heldFor, and at once when something new has taken much of the room that was left.
func (w *roomWatch) look(al alert.Alerter, code, detail string, room spooler.Room, short, roomy bool) {
	if w.held && (time.Since(w.heldAt) >= heldFor || fellWellBelow(room, w.heldRoom)) {
		w.held, w.clear = false, 0
	}
	switch {
	case short:
		w.short = true
		al.Alert(alert.Alert{Code: code, Detail: detail})
	case w.short:
		w.short = false
		alert.Clear(al, code)
	}
	if !w.held || !roomy {
		w.clear = 0
		return
	}
	if w.clear++; w.clear >= heldRearmChecks {
		w.held, w.clear = false, 0
	}
}

// restarted takes in what a restart did for a filesystem that was short before it.
func (w *roomWatch) restarted(stillShort bool, before, after spooler.Room) {
	if w.short {
		w.held, w.clear = stillShort || !before.Gave(after), 0
		w.heldAt, w.heldRoom = time.Now(), after
	}
}

// runShort and runClear judge /run by shares alone. It is small, nothing but a fault fills much
// of it, and systemd wants room there to work, so the line lies well before it is full.
func runShort(r spooler.Room) bool {
	return r.Free < r.Total/4 || r.Files > 0 && r.FreeFiles < r.Files/4
}

func runClear(r spooler.Room) bool {
	return r.Free >= r.Total/2 && (r.Files == 0 || r.FreeFiles >= r.Files/2)
}

// runRoom is the room of /run; false when it is not watched or cannot be asked.
func (a *Agent) runRoom() (spooler.Room, bool) {
	if a.cfg.RunRoom == nil {
		return spooler.Room{}, false
	}
	r, err := a.cfg.RunRoom()
	return r, err == nil && r.Total > 0
}

// freeHeldSpace restarts dns when something only its end can put right: the state disk is short
// of room and the listed spool does not account for it, /run is short of room, or dns makes
// spool files as fast as the agent removes them. A dns that was taken over can hold deleted
// files open, which nothing lists and whose number the unit's limits cannot bound, and its
// start empties its socket directory. A restart costs a few seconds and dns's caches, so it is
// made at most once an hour, and not again on a filesystem where the last one did not help
// until that has been well clear for a while (or one of the other ends of look).
func (a *Agent) freeHeldSpace(ctx context.Context) {
	if a.spool == nil {
		return
	}
	disk, err := a.spool.Room()
	diskShort := err == nil && a.spool.Short()
	run, watched := a.runRoom()
	// What the last restart did for /run is judged now and not as it returned: the new dns
	// empties its directory, and ctrlz-dns is Type=simple, so systemctl is back before that.
	if a.runRestarted != nil && watched {
		a.runWatch.restarted(runShort(run), *a.runRestarted, run)
		a.runRestarted = nil
	}
	overrun := a.spool.Overrun()

	a.diskWatch.look(a.al, alert.StateDiskShort, "the state disk is short of room and the analytics spool does not account for it",
		disk, diskShort, a.spool.Roomy())
	a.runWatch.look(a.al, alert.RunShort, "the run directory of the host is short of room",
		run, watched && runShort(run), watched && runClear(run))
	switch {
	case overrun:
		a.al.Alert(alert.Alert{Code: alert.SpoolOverrun, Detail: "ctrlz-dns makes spool files as fast as the agent removes them"})
	case a.spoolOverrun:
		alert.Clear(a.al, alert.SpoolOverrun)
	}
	a.spoolOverrun = overrun

	wanted := overrun || a.diskWatch.short && !a.diskWatch.held || a.runWatch.short && !a.runWatch.held
	// An owed restart is made by restartDNSIfDue, with its own bookkeeping.
	if !wanted || a.dnsRestart.Load() || (!a.heldRestartAt.IsZero() && time.Since(a.heldRestartAt) < heldRestartEvery) {
		return
	}
	a.heldRestartAt = time.Now()
	if _, err := a.cfg.Runner.Run(ctx, nil, "systemctl", "restart", DNSUnit); err != nil {
		a.al.Alert(alert.Alert{Code: alert.DNSRestartFailed, Detail: "ctrlz-dns could not be restarted to free what it holds"})
		return
	}
	// The old process is gone, and with it what it held open on the state disk: what did not
	// come free now was not its to give.
	diskAfter, _ := a.spool.Room()
	a.diskWatch.restarted(a.spool.Short(), disk, diskAfter)
	if watched {
		a.runRestarted = &run
	}
}
