package unbound

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
)

// Files whose change after a process started means the process runs old code: the
// binary, and dpkg's status file, which dpkg rewrites on every package change and so
// also covers a library of the closure (libssl3t64 for DNSSEC, libevent, ...) that a
// security update replaced while /usr/sbin/unbound stayed as it was.
const (
	BinaryPath = "/usr/sbin/unbound"
	DpkgStatus = "/var/lib/dpkg/status"
)

// staleSlack covers the one-second resolution of the boot time in /proc/stat: a file
// changed within this much of the start is not taken as newer than the process.
const staleSlack = 2 * time.Second

// staleEvery is the least time between two restarts the agent makes for one kind
// because of a changed file. It is what stops a restart loop on a host whose clock
// puts a file's change time after every start (a clock that stepped back).
const staleEvery = 10 * time.Minute

// restartIfStale restarts the unit of k when the files it runs from changed after
// its main process started (p4-nodes 7.1: a package update does not restart a unit
// that is masked or not enabled, and the agent only reloads a running Unbound, so
// without this a security fix would leave the old process answering until the next
// reboot). It cannot read /proc/<pid>/exe or maps the way apply.sh can: the agent
// has no CAP_SYS_PTRACE and the process belongs to another user. What it can read
// is /proc/<pid>/stat and /proc/stat, which everyone may, and the change time of
// the files. The restart goes through the same checks as the restart of a dead unit.
func (s *Supervisor) restartIfStale(ctx context.Context, k Kind) {
	now := s.now()
	pid, start, ok := s.mainProcess(ctx, k)
	if !ok {
		return
	}
	var newest time.Time
	for _, p := range s.cfg.Watch {
		if t, err := s.cfg.ChangeTime(p); err == nil && t.After(newest) && !t.After(now) {
			newest = t
		}
	}
	if !newest.After(start.Add(staleSlack)) {
		// Only now is the binary on disk the one the process runs.
		s.noteProcess(ctx, k, pid)
		return
	}
	s.mu.Lock()
	last := s.lastStale[k]
	s.mu.Unlock()
	if !last.IsZero() && now.Sub(last) < staleEvery {
		return
	}
	// The files on disk are new, so what the floor was judged on at the start (and
	// cached) says nothing about them: ask the binary again before it is run. A
	// package rolled back below the floor must leave the old, patched process alone
	// and be told to the owner, not be started (spec 7.3, T-559).
	v, err := s.recheckBinary(ctx)
	if err == nil {
		err = s.guard(k)
	}
	if err != nil {
		s.cfg.Alert.Alert(alert.Alert{Code: alert.UnboundRefused, Subject: k.String(), Detail: k.String() + ": not restarted onto replaced files, a start check fails"})
		// No lastStale here: a check that failed (unbound -V that cannot load while a
		// library is half replaced) must be made again on the next pass, not wait ten
		// minutes with the old process answering (p4n-MC-r3-3).
		return
	}
	s.mu.Lock()
	s.lastStale[k] = now
	s.mu.Unlock()
	s.cfg.Alert.Alert(alert.Alert{Code: alert.UnboundStale, Subject: k.String(), Detail: k.String()})
	if _, err := s.cfg.Runner.Run(ctx, nil, "systemctl", "restart", s.unit(k)); err == nil {
		s.setRan(k, v)
	}
}

// noteProcess reads the version again when the main process of k is not the one it was
// last read for. A unit can be restarted past the agent (needrestart, an operator, its
// own Restart=), and without this the Heartbeat kept the old version and the floor was
// not held against the new one until the agent's next restart (p4n-MC-r3-3). The
// process is already answering, so a version below the floor is told to the owner and
// reported as it is, not stopped. The caller has seen that no watched file changed
// after the process started.
func (s *Supervisor) noteProcess(ctx context.Context, k Kind, pid int) {
	s.mu.Lock()
	seen := s.seenPID[k]
	s.mu.Unlock()
	if pid == seen {
		return
	}
	v, err := s.recheckBinary(ctx)
	s.mu.Lock()
	if v != "" {
		s.ran[k] = v
	}
	// A check that failed is made again, and alerted again, on the next pass.
	var unfit []string
	if err == nil {
		s.seenPID[k] = pid
		delete(s.unfit, k)
	} else {
		s.unfit[k] = true
		// The journal keeps one line a minute for a code, so each line names every
		// process that fails: the one checked first would otherwise hide the other.
		for _, u := range []Kind{Identified, Free} {
			if s.unfit[u] {
				unfit = append(unfit, u.String())
			}
		}
	}
	s.mu.Unlock()
	if err != nil {
		s.cfg.Alert.Alert(alert.Alert{Code: alert.UnboundRefused, Detail: strings.Join(unfit, " ") + ": a running process does not pass the version check"})
	}
}

// recheckBinary forgets the version and the patched state that were cached for the
// binary of the start, reads them again from the binary now on disk and holds them to
// the floor. It returns the version.
func (s *Supervisor) recheckBinary(ctx context.Context) (string, error) {
	s.forgetBinary()
	v, err := s.Version(ctx)
	if err != nil {
		return "", err
	}
	return v, s.checkFloor(ctx, v)
}

func (s *Supervisor) now() time.Time {
	if s.cfg.Now != nil {
		return s.cfg.Now()
	}
	return time.Now()
}

// mainProcess is the main process of k and the wall-clock time it started, from the
// start time (clock ticks since boot, 100 a second on Linux for every user-space reader)
// in /proc/<pid>/stat and the boot time of /proc/stat.
func (s *Supervisor) mainProcess(ctx context.Context, k Kind) (int, time.Time, bool) {
	out, err := s.cfg.Runner.Run(ctx, nil, "systemctl", "show", "-p", "MainPID", "--value", s.unit(k))
	if err != nil {
		return 0, time.Time{}, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(out)))
	if err != nil || pid <= 0 {
		return 0, time.Time{}, false
	}
	st, err := s.cfg.Files.ReadFile("/proc/" + strconv.Itoa(pid) + "/stat")
	if err != nil {
		return 0, time.Time{}, false
	}
	// The command name is in parentheses and may hold spaces: count from the last ')'.
	str := string(st)
	i := strings.LastIndexByte(str, ')')
	if i < 0 {
		return 0, time.Time{}, false
	}
	f := strings.Fields(str[i+1:])
	// Field 22 of the line is the start time; f begins at field 3.
	if len(f) < 20 {
		return 0, time.Time{}, false
	}
	ticks, err := strconv.ParseInt(f[19], 10, 64)
	if err != nil || ticks < 0 {
		return 0, time.Time{}, false
	}
	gen, err := s.cfg.Files.ReadFile("/proc/stat")
	if err != nil {
		return 0, time.Time{}, false
	}
	for _, line := range strings.Split(string(gen), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			boot, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
			if err != nil || boot <= 0 {
				return 0, time.Time{}, false
			}
			return pid, time.Unix(boot, 0).Add(time.Duration(ticks) * 10 * time.Millisecond), true
		}
	}
	return 0, time.Time{}, false
}

// forgetBinary drops the cached version and patched state, so the next Version asks the
// binary on disk.
func (s *Supervisor) forgetBinary() {
	s.mu.Lock()
	s.version, s.patched = "", false
	s.mu.Unlock()
}
