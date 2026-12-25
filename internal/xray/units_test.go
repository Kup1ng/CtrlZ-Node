package xray

import (
	"context"
	"strings"
	"testing"
)

// showRunner answers `systemctl show` with a fixed text and keeps the command line.
type showRunner struct {
	out  string
	args string
}

func (r *showRunner) Run(_ context.Context, _ []byte, name string, args ...string) ([]byte, error) {
	r.args = name + " " + strings.Join(args, " ")
	return []byte(r.out), nil
}

// The text `systemctl show` prints for the six properties, in systemd's own order and not the order asked.
// Running, the wait after SIGKILL, running again and stopped are as systemd 255 of a GitHub runner printed them
// (the lab of systemd_xraylab_test.go logs them, run 51486886041); the other three states are written after them.
// Mutation: a property dropped from the command or from the parser changes one field.
func TestSystemdStatusReadsSystemctlShow(t *testing.T) {
	const show = "show -p ActiveState,SubState,MainPID,NRestarts,Result,ExecMainStatus ctrlz-xray@a.service"
	for _, c := range []struct {
		name, out string
		want      UnitStatus
		end       bool
	}{
		{"running", "MainPID=1842\nResult=success\nNRestarts=0\nExecMainStatus=0\nActiveState=active\nSubState=running\n",
			UnitStatus{Active: true, PID: 1842, Result: "success"}, false},
		{"auto-restart after SIGKILL", "MainPID=0\nResult=signal\nNRestarts=0\nExecMainStatus=9\nActiveState=activating\nSubState=auto-restart\n",
			UnitStatus{Active: true, Result: "signal", ExitStatus: 9, AutoRestart: true}, true},
		{"the restart is queued", "MainPID=0\nResult=signal\nNRestarts=1\nExecMainStatus=9\nActiveState=activating\nSubState=auto-restart-queued\n",
			UnitStatus{Active: true, Restarts: 1, Result: "signal", ExitStatus: 9}, true},
		{"running again", "MainPID=1901\nResult=success\nNRestarts=1\nExecMainStatus=0\nActiveState=active\nSubState=running\n",
			UnitStatus{Active: true, PID: 1901, Restarts: 1, Result: "success"}, false},
		{"oom-kill", "MainPID=0\nResult=oom-kill\nNRestarts=2\nExecMainStatus=9\nActiveState=activating\nSubState=auto-restart\n",
			UnitStatus{Active: true, Restarts: 2, Result: "oom-kill", ExitStatus: 9, AutoRestart: true}, true},
		{"exit status 2", "MainPID=0\nResult=exit-code\nNRestarts=3\nExecMainStatus=2\nActiveState=activating\nSubState=auto-restart\n",
			UnitStatus{Active: true, Restarts: 3, Result: "exit-code", ExitStatus: 2, AutoRestart: true}, true},
		// The stop timed out in the runner and systemd has not sent SIGKILL yet: the process is there.
		{"being stopped", "MainPID=1901\nResult=success\nNRestarts=1\nExecMainStatus=0\nActiveState=deactivating\nSubState=stop-sigterm\n",
			UnitStatus{Active: true, Stopping: true, PID: 1901, Restarts: 1, Result: "success"}, false},
		{"stopped", "MainPID=0\nResult=success\nNRestarts=0\nExecMainStatus=0\nActiveState=inactive\nSubState=dead\n",
			UnitStatus{Result: "success"}, false},
	} {
		r := &showRunner{out: c.out}
		got, err := SystemdUnits{Runner: r}.Status(context.Background(), "a")
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if r.args != "systemctl "+show {
			t.Errorf("%s: ran %q", c.name, r.args)
		}
		if got != c.want {
			t.Errorf("%s: %+v, want %+v", c.name, got, c.want)
		}
		if IsEnd(got.Result, got.ExitStatus) != c.end {
			t.Errorf("%s: end %v, want %v", c.name, !c.end, c.end)
		}
	}
}
