//go:build ctrlz_xraylab

package xray_test

// T-072 under the real systemd. Every other test of the recovery plays the units with a stand-in that makes up
// Result, ExecMainStatus, NRestarts and the wait before a restart; here the packaged ctrlz-xray@.service runs
// under the runner's own systemd, the manager reads it through SystemdUnits with the production timing, and
// the process is killed for real.
//
// The host is prepared and cleaned by scripts/xray-systemd-lab.sh, which installs the unit unchanged, the
// account, the directories and the node binary as the unit names them, and runs these tests as root (the job
// "xray lab" calls it). Without CTRLZ_SYSTEMD_LAB they skip, and the script fails on a skip.
//
// Not covered here: the agent's own account and its polkit rule (the test is root), and the guard of 5.5.

import (
	"context"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx"
	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

const (
	envSystemdLab = "CTRLZ_SYSTEMD_LAB"
	unitA         = "ctrlz-xray@a.service"
)

// watched is the real units as the manager sees them: it keeps what the manager read of slot a, and can make
// the manager's next read wait, as a long step of its loop would.
type watched struct {
	xray.SystemdUnits

	hold sync.RWMutex // write-held by the test while the manager must not look

	mu   sync.Mutex
	seen []xray.UnitStatus
}

func (w *watched) Status(ctx context.Context, slot string) (xray.UnitStatus, error) {
	w.hold.RLock()
	defer w.hold.RUnlock()
	st, err := w.SystemdUnits.Status(ctx, slot)
	if err == nil && slot == "a" {
		w.mu.Lock()
		w.seen = append(w.seen, st)
		w.mu.Unlock()
	}
	return st, err
}

func (w *watched) mark() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return len(w.seen)
}

func (w *watched) since(mark int) []xray.UnitStatus {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]xray.UnitStatus(nil), w.seen[mark:]...)
}

type systemdLab struct {
	*xraylab.Lab
	t     *testing.T
	units *watched
	real  xray.SystemdUnits // the test's own reads, which the manager's record does not hold
}

func newSystemdLab(t *testing.T) *systemdLab {
	t.Helper()
	if os.Getenv(envSystemdLab) == "" {
		t.Skipf("%s is not set: scripts/xray-systemd-lab.sh prepares the host and sets it", envSystemdLab)
	}
	real := xray.SystemdUnits{Runner: sysx.ExecRunner{}}
	w := &watched{SystemdUnits: real}
	// The quiet period is the one change to the production timing: it is what writes the good file.
	lab := xraylab.NewHost(t, w, func(tm *xray.Timing) { tm.QuietHour = 40 * time.Second })
	l := &systemdLab{Lab: lab, t: t, units: w, real: real}
	t.Cleanup(func() {
		if t.Failed() {
			l.logShow("at the failure")
		}
		for _, s := range []string{"a", "b"} {
			_ = real.Stop(context.Background(), s)
		}
	})
	return l
}

// logShow keeps what `systemctl show` prints in this state, for SystemdUnits' unit test.
func (l *systemdLab) logShow(state string) string {
	out, err := sysx.ExecRunner{}.Run(context.Background(), nil, "systemctl", "show",
		"-p", "ActiveState,SubState,MainPID,NRestarts,Result,ExecMainStatus", unitA)
	if err != nil {
		l.t.Fatalf("systemctl show: %v", err)
	}
	if state != "" {
		l.t.Logf("systemctl show, %s: %q", state, out)
	}
	return string(out)
}

func (l *systemdLab) status() xray.UnitStatus {
	l.t.Helper()
	st, err := l.real.Status(context.Background(), "a")
	if err != nil {
		l.t.Fatalf("status of %s: %v", unitA, err)
	}
	return st
}

// running waits until systemd runs a process other than old in slot a.
func (l *systemdLab) running(old int) xray.UnitStatus {
	l.t.Helper()
	var st xray.UnitStatus
	l.Eventually("a process of "+unitA+" that is new", func() bool {
		st = l.status()
		return st.Active && !st.AutoRestart && st.PID != 0 && st.PID != old
	})
	return st
}

// kill sends SIGKILL to the slot's process, waits until systemd has started it again and returns the new pid.
func (l *systemdLab) kill() int {
	l.t.Helper()
	st := l.running(0)
	p, err := os.FindProcess(st.PID)
	if err != nil {
		l.t.Fatal(err)
	}
	if err := p.Kill(); err != nil {
		l.t.Fatalf("SIGKILL of pid %d: %v", st.PID, err)
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if out := l.logShow(""); strings.Contains(out, "SubState=auto-restart\n") {
			l.t.Logf("systemctl show, in the wait after SIGKILL: %q", out)
			break
		}
	}
	return l.running(st.PID).PID
}

// memoryKill lowers the unit's memory limit until the kernel kills the process, then puts it back. It reports
// false when this runner does not allow it, with the reason in the log.
func (l *systemdLab) memoryKill() bool {
	l.t.Helper()
	before := l.running(0)
	set := func(property string) error {
		_, err := sysx.ExecRunner{}.Run(context.Background(), nil, "systemctl", "set-property", "--runtime", unitA, property)
		return err
	}
	defer func() {
		for _, property := range []string{"MemoryMax=5G", "MemorySwapMax=infinity"} {
			if err := set(property); err != nil {
				l.t.Errorf("%s could not be put back: %v", property, err)
			}
		}
	}()
	// 4 MB is what killed it at once in B0 E11; without swap the kernel has nothing else to do. Swap goes first and by a call
	// of its own: systemd writes memory.max before memory.swap.max, so in one call the kernel swaps the heap out to meet the
	// limit, and the process runs on in 4 MB (run 51486886041).
	for _, property := range []string{"MemorySwapMax=0", "MemoryMax=4M"} {
		if err := set(property); err != nil {
			l.t.Logf("memory kill not made: the runner refused %s: %v", property, err)
			return false
		}
	}
	for end := time.Now().Add(15 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
		if st := l.status(); st.AutoRestart || st.Restarts > before.Restarts {
			l.logShow("after the memory limit")
			return true
		}
	}
	l.t.Logf("memory kill not made: the process ran on under a 4 MB limit on this runner")
	return false
}

// judged waits until the manager has read the process pid twice: by then it has counted what came before it.
func (l *systemdLab) judged(mark, pid int) {
	l.t.Helper()
	l.Eventually("the manager reads the new process", func() bool {
		n := 0
		for _, st := range l.units.since(mark) {
			if st.PID == pid && !st.AutoRestart {
				n++
			}
		}
		return n >= 2
	})
}

// inWait is the first reading since mark that the manager took in the wait before a restart.
func (l *systemdLab) inWait(mark int) (xray.UnitStatus, bool) {
	for _, st := range l.units.since(mark) {
		if st.AutoRestart {
			return st, true
		}
	}
	return xray.UnitStatus{}, false
}

// twoFragments leaves config 1 running a fragment F2 that no quiet period has seen, over a good file of F1.
func (l *systemdLab) twoFragments() (e1, e2 *xraylab.Exit, f1, f2 string) {
	l.t.Helper()
	e1, e2 = xraylab.NewExit(l.t, "exit1"), xraylab.NewExit(l.t, "exit2")
	l.Start()
	f1, f2 = e1.Fragment(), e2.Fragment()
	l.Config(xraylab.XC(1, 1, 1, f1))
	l.WaitApplied(1, f1)
	l.logShow("running")
	l.Eventually("F1 in the good file after a quiet period", func() bool {
		b, err := os.ReadFile(l.GoodFile(1))
		return err == nil && len(b) > 0
	})
	l.Config(xraylab.XC(1, 1, 1, f2))
	l.WaitApplied(1, f2)
	l.WaitHealthy(1)
	if !xraylab.Reach(l.Socks(1), "f2-before") || !e2.SawHost("f2-before.lab") {
		l.t.Fatal("F2 does not reach its exit before the kills")
	}
	return e1, e2, f1, f2
}

func (l *systemdLab) stillRuns(frag, after string) {
	l.t.Helper()
	if st, _ := l.State(1); st.Kind != applied || st.Sha != xraylab.SHA(frag) || st.Err != "" {
		l.t.Fatalf("%s: the config changed: %+v", after, st)
	}
}

func (l *systemdLab) putBack(e1, e2 *xraylab.Exit, f1 string) {
	l.t.Helper()
	l.Eventually("the third end puts the last good fragment back", func() bool {
		st, ok := l.State(1)
		return ok && st.Kind == lastGood
	})
	if st, _ := l.State(1); st.Err != "crashed" || st.Sha != xraylab.SHA(f1) {
		l.t.Fatalf("state after the third end: %+v", st)
	}
	l.Eventually("the good fragment serves", func() bool { return xraylab.Reach(l.Socks(1), "f1-after") })
	if !e1.SawHost("f1-after.lab") || e2.SawHost("f1-after.lab") {
		l.t.Fatal("the connection after the put-back did not go to the good fragment's exit")
	}
}

// The manager, ticking once a second, reads each end in the unit's 2 s wait with the Result and status that
// systemd gives it, counts it, and at the third puts the last good fragment back. The third end is a kill by
// the memory limit where the runner allows one.
func TestSystemdLabEndsAreReadInTheWaitAndCounted(t *testing.T) {
	l := newSystemdLab(t)
	e1, e2, f1, f2 := l.twoFragments()

	for _, which := range []string{"the first SIGKILL", "the second SIGKILL"} {
		mark := l.units.mark()
		l.judged(mark, l.kill())
		st, ok := l.inWait(mark)
		if !ok || st.Result != "signal" || st.ExitStatus != 9 {
			t.Fatalf("%s: the manager did not read it in the wait: %+v", which, l.units.since(mark))
		}
		l.stillRuns(f2, which)
	}

	mark := l.units.mark()
	byMemory := l.memoryKill()
	if !byMemory {
		l.kill()
	}
	l.putBack(e1, e2, f1)
	st, ok := l.inWait(mark)
	if !ok || st.ExitStatus != 9 || !xray.IsEnd(st.Result, st.ExitStatus) {
		t.Fatalf("the third end was not read in the wait: %+v", l.units.since(mark))
	}
	// The kernel's notice of an out-of-memory kill and the child's exit can reach systemd in either order.
	t.Logf("third end: by memory %v, Result=%s", byMemory, st.Result)

	l.Stop()
	if err := l.real.Stop(context.Background(), "a"); err != nil {
		t.Fatal(err)
	}
	l.logShow("stopped")
}

// The loop is held away from the unit for the whole wait, three times. systemd has by then cleared Result and
// ExecMainStatus and only NRestarts tells that the process ended; the manager counts that and still puts the
// fragment back.
// Mutation: judging such a restart by the Result it left calls it a failed start, and F2 runs on.
func TestSystemdLabUnreadEndsAreCountedByNRestarts(t *testing.T) {
	l := newSystemdLab(t)
	e1, e2, f1, f2 := l.twoFragments()

	// held runs f while the manager cannot read the unit. The unlock is deferred: a helper in f
	// that ends the test would else leave the manager blocked, and the cleanup that stops it
	// would hang until the job's timeout, with no diagnosis.
	held := func(f func()) {
		l.units.hold.Lock() // returns when a read under way has ended
		defer l.units.hold.Unlock()
		f()
	}
	for i := 1; i <= 3; i++ {
		var mark, pid int
		var before, after xray.UnitStatus
		held(func() {
			mark = l.units.mark()
			before = l.running(0)
			pid = l.kill()
			after = l.status()
			l.logShow("after the restart")
		})
		// The premise: what was left to read after the wait.
		if after.Result != "success" || after.ExitStatus != 0 || after.Restarts <= before.Restarts {
			t.Fatalf("systemd left %+v after a restart (before the kill: %+v)", after, before)
		}
		if i == 3 {
			break
		}
		l.judged(mark, pid)
		if st, ok := l.inWait(mark); ok {
			t.Fatalf("the manager read the wait, so this end was not unread: %+v", st)
		}
		l.stillRuns(f2, "an unread end")
	}
	l.putBack(e1, e2, f1)
}
