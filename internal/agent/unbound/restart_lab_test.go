//go:build unboundlab

package unbound

// p4n-MC-r3-3: the supervisor sees a restart made past it. The unit tests script the
// answers of systemctl and /proc; this one asks the real ones, so a wrong assumption about
// `systemctl show -p MainPID --value`, the stat line or reading the process of another user
// is found here. scripts/unbound-lab.sh installs a throwaway unit under the identified
// Unbound's name, running as nobody, and runs this test. The unit's program is not an
// Unbound: what is judged is how a new main process is noticed, and the version still comes
// from the real `unbound -V` and dpkg.

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx"
)

// Mutations caught: not calling noteProcess, keying it on something a restart does not
// change, and a start time read from the wrong field of /proc/<pid>/stat.
func TestRestartSeenLab(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	al := &alert.Memory{}
	s := New(Config{Runner: sysx.ExecRunner{}, Files: sysx.OSFiles{}, Alert: al, ConfDir: t.TempDir(),
		Identified: DefaultParams(Identified), Free: DefaultParams(Free),
		// No watched file is newer than the process, so no stale restart is made.
		ChangeTime: func(string) (time.Time, error) { return time.Unix(0, 0), nil }})
	// Start would write a configuration and start the real program; the unit is up already.
	s.started[Identified] = true

	pid, start, ok := s.mainProcess(ctx, Identified)
	if !ok {
		t.Fatal("the main process of the lab unit cannot be read")
	}
	if age := time.Since(start); age < -5*time.Second || age > 10*time.Minute {
		t.Fatalf("the lab unit was just started, but its start time reads as %v ago", age)
	}
	s.Check(ctx)
	version := s.RunningVersion()
	if version == "" || s.seenPID[Identified] != pid {
		t.Fatalf("first pass: version %q, pid seen %d, want pid %d; alerts %v", version, s.seenPID[Identified], pid, al.Codes())
	}
	// A marker shows whether a pass read the version again.
	s.ran[Identified] = "1.0.0"
	s.Check(ctx)
	if got := s.RunningVersion(); got != "1.0.0" {
		t.Fatalf("the version was read again for the same process: %q", got)
	}

	args := []string{"-n", "systemctl", "restart", UnitIdentified}
	name := "sudo"
	if os.Geteuid() == 0 {
		name, args = "systemctl", args[2:]
	}
	if _, err := (sysx.ExecRunner{}).Run(ctx, nil, name, args...); err != nil {
		t.Fatalf("restart the lab unit: %v", err)
	}
	s.Check(ctx)
	if got := s.RunningVersion(); got != version || s.seenPID[Identified] == pid {
		t.Errorf("after an outside restart: version %q (want %q), pid seen %d (was %d)", got, version, s.seenPID[Identified], pid)
	}
}
