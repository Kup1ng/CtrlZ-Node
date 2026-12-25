//go:build ctrlz_xraylab

package xraylab

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// Supervisor plays systemd for the two slot units of the lab: Restart=always, RestartSec, and the fields
// of `systemctl show` that the manager reads (xray.UnitStatus). It starts the binary through the real
// launcher, xrayrun.Run, so the removal of the stale api.sock and api.sock.lock, the version file and the
// allow file are the product's own code.
//
// It is not systemd. It does not drop the uid, apply a sandbox or enforce MemoryMax, and a "kill" is
// os.Process.Kill, which is SIGKILL on the hosts this runs on. The lab names those gaps; it does not hide
// them.
type Supervisor struct {
	t          testing.TB
	layout     xrayrun.Layout
	work       string
	RestartSec time.Duration

	mu    sync.Mutex
	units map[string]*unit
}

type unit struct {
	active   bool // started and not stopped: includes the wait before a restart, as systemd's activating
	window   bool // the process ended and the unit waits RestartSec (SubState auto-restart)
	cmd      *exec.Cmd
	pid      int
	restarts int
	starts   int
	result   string
	exit     int
	stop     chan struct{}
	done     chan struct{}
	out      tail
}

// tail keeps the last bytes a process wrote, for a failed test to show. The log level of the lab's config
// is none, so what lands here is the binary's own start-up complaint.
type tail struct {
	mu sync.Mutex
	b  []byte
}

func (w *tail) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.b = append(w.b, p...)
	if len(w.b) > 4096 {
		w.b = w.b[len(w.b)-4096:]
	}
	return len(p), nil
}

func (w *tail) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return string(w.b)
}

// NewSupervisor makes the supervisor and stops every process it started when the test ends.
func NewSupervisor(t testing.TB, layout xrayrun.Layout, work string) *Supervisor {
	s := &Supervisor{t: t, layout: layout, work: work, RestartSec: 200 * time.Millisecond,
		units: map[string]*unit{"a": {result: "success"}, "b": {result: "success"}}}
	t.Cleanup(s.StopAll)
	return s
}

var _ xray.Units = (*Supervisor)(nil)

// Start implements xray.Units: starting an active unit does nothing, as `systemctl start` does.
func (s *Supervisor) Start(_ context.Context, slot string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.units[slot]
	if u == nil {
		return errors.New("xraylab: no such slot")
	}
	if u.active {
		return nil
	}
	u.active, u.window, u.result, u.exit = true, false, "success", 0
	u.stop, u.done = make(chan struct{}), make(chan struct{})
	go s.loop(slot, u, u.stop, u.done)
	return nil
}

// Stop implements xray.Units: SIGTERM, which Xray ends with status 0 (B0 E12), and a kill after 5 s.
func (s *Supervisor) Stop(_ context.Context, slot string) error {
	s.mu.Lock()
	u := s.units[slot]
	if u == nil {
		s.mu.Unlock()
		return errors.New("xraylab: no such slot")
	}
	if !u.active {
		s.mu.Unlock()
		return nil
	}
	u.active = false
	stop, done, cmd := u.stop, u.done, u.cmd
	close(stop)
	s.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
			_ = cmd.Process.Kill()
		}
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		s.mu.Lock()
		late := u.cmd
		s.mu.Unlock()
		if late != nil && late.Process != nil {
			_ = late.Process.Kill()
		}
		<-done
	}
	s.mu.Lock()
	u.window, u.pid, u.cmd, u.result, u.exit = false, 0, nil, "success", 0
	s.mu.Unlock()
	return nil
}

// Status implements xray.Units.
func (s *Supervisor) Status(_ context.Context, slot string) (xray.UnitStatus, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.units[slot]
	if u == nil {
		return xray.UnitStatus{}, errors.New("xraylab: no such slot")
	}
	return xray.UnitStatus{Active: u.active, PID: u.pid, Restarts: u.restarts, Result: u.result,
		ExitStatus: u.exit, AutoRestart: u.window}, nil
}

// loop is the life of one unit: run the launcher, wait for the process, wait RestartSec, run it again.
func (s *Supervisor) loop(slot string, u *unit, stop, done chan struct{}) {
	defer close(done)
	for {
		cmd := s.launch(slot, u)
		result, exit := "exit-code", 1 // the launcher itself refused or failed to exec: status 1
		if cmd != nil {
			s.mu.Lock()
			u.cmd, u.pid = cmd, cmd.Process.Pid
			u.starts++
			s.mu.Unlock()
			select {
			case <-stop:
				// Stop came while the launcher ran, before it could see a process to end.
				_ = cmd.Process.Kill()
			default:
			}
			result, exit = classify(cmd.Wait())
		}
		select {
		case <-stop:
			return
		default:
		}
		s.mu.Lock()
		u.cmd, u.pid, u.window = nil, 0, true
		u.result, u.exit = result, exit
		s.mu.Unlock()
		select {
		case <-stop:
			return
		case <-time.After(s.RestartSec):
		}
		// What systemd leaves after the wait: a new process, Result success, ExecMainStatus 0,
		// NRestarts one more (xray.UnitStatus.AutoRestart explains why the manager reads the window).
		s.mu.Lock()
		u.window, u.result, u.exit = false, "success", 0
		u.restarts++
		s.mu.Unlock()
	}
}

// launch runs the product's launcher. Its Exec hook starts the binary as a child instead of replacing the
// process, which is the one difference from the unit; xrayrun.Run then returns its status 1 and says "exec
// failed" on stderr, which is why a run of this lab prints that line for every start and means nothing by it.
func (s *Supervisor) launch(slot string, u *unit) *exec.Cmd {
	var started *exec.Cmd
	env := xrayrun.Env{
		Layout: s.layout, ReadFile: os.ReadFile, Remove: os.Remove,
		// The refusal to run as root is a guard of the unit and has its own test (xrayrun); a lab run by hand
		// as root must still reach the binary.
		Geteuid: func() int { return 1 },
		Exec: func(path string, argv []string) error {
			c := exec.Command(path, argv[1:]...)
			c.Dir = s.work
			// What the unit sets: Environment=GODEBUG=multipathtcp=0 and nothing else.
			c.Env = []string{"GODEBUG=multipathtcp=0"}
			c.Stdout, c.Stderr = &u.out, &u.out
			if err := c.Start(); err != nil {
				return err
			}
			started = c
			return nil
		},
	}
	_ = xrayrun.Run([]string{slot}, env)
	return started
}

// classify turns the end of a process into systemd's Result and ExecMainStatus.
func classify(err error) (string, int) {
	if err == nil {
		return "success", 0
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return "signal", int(ws.Signal())
		}
		return "exit-code", ee.ExitCode()
	}
	return "exit-code", 1
}

// StopAll ends every process, for the end of a test.
func (s *Supervisor) StopAll() {
	for _, slot := range []string{"a", "b"} {
		_ = s.Stop(context.Background(), slot)
	}
}

// PID is the process of a slot, 0 while there is none.
func (s *Supervisor) PID(slot string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.units[slot].pid
}

// Restarts is NRestarts of the slot.
func (s *Supervisor) Restarts(slot string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.units[slot].restarts
}

// Starts is how many processes the slot has run in all, the first one included. A live change must leave it
// where it was.
func (s *Supervisor) Starts(slot string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.units[slot].starts
}

// Active tells whether the unit is started (a process, or the wait before the next one).
func (s *Supervisor) Active(slot string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.units[slot].active
}

// Kill sends SIGKILL to the slot's process and returns its pid, or 0 when there is none.
func (s *Supervisor) Kill(slot string) int {
	s.mu.Lock()
	u := s.units[slot]
	cmd, pid := u.cmd, u.pid
	s.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return 0
	}
	if err := cmd.Process.Kill(); err != nil {
		return 0
	}
	return pid
}

// Output is the last output of the slot's processes.
func (s *Supervisor) Output(slot string) string {
	s.mu.Lock()
	u := s.units[slot]
	s.mu.Unlock()
	return u.out.String()
}
