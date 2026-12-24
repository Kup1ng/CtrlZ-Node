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

// The text `systemctl show` prints for the six properties, in systemd's own order and not
// the order asked. The real-systemd lab (systemd_xraylab_test.go) logs what the runner's
// systemd prints in the same states.
// Mutation: a property dropped from the command or from the parser changes one field.
func TestSystemdStatusReadsSystemctlShow(t *testing.T) {
	const show = "show -p ActiveState,SubState,MainPID,NRestarts,Result,ExecMainStatus ctrlz-xray@a.service"
	for _, c := range []struct {
		name, out string
		want      UnitStatus
		end       bool
	}{
		{"running", "NRestarts=0\nResult=success\nMainPID=1842\nExecMainStatus=0\nActiveState=active\nSubState=running\n",
			UnitStatus{Active: true, PID: 1842, Result: "success"}, false},
		{"auto-restart after SIGKILL", "NRestarts=0\nResult=signal\nMainPID=0\nExecMainStatus=9\nActiveState=activating\nSubState=auto-restart\n",
			UnitStatus{Active: true, Result: "signal", ExitStatus: 9, AutoRestart: true}, true},
		{"the restart is queued", "NRestarts=1\nResult=signal\nMainPID=0\nExecMainStatus=9\nActiveState=activating\nSubState=auto-restart-queued\n",
			UnitStatus{Active: true, Restarts: 1, Result: "signal", ExitStatus: 9}, true},
		{"running again", "NRestarts=1\nResult=success\nMainPID=1901\nExecMainStatus=0\nActiveState=active\nSubState=running\n",
			UnitStatus{Active: true, PID: 1901, Restarts: 1, Result: "success"}, false},
		{"oom-kill", "NRestarts=2\nResult=oom-kill\nMainPID=0\nExecMainStatus=9\nActiveState=activating\nSubState=auto-restart\n",
			UnitStatus{Active: true, Restarts: 2, Result: "oom-kill", ExitStatus: 9, AutoRestart: true}, true},
		{"exit status 2", "NRestarts=3\nResult=exit-code\nMainPID=0\nExecMainStatus=2\nActiveState=activating\nSubState=auto-restart\n",
			UnitStatus{Active: true, Restarts: 3, Result: "exit-code", ExitStatus: 2, AutoRestart: true}, true},
		{"stopped", "NRestarts=0\nResult=success\nMainPID=0\nExecMainStatus=0\nActiveState=inactive\nSubState=dead\n",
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
