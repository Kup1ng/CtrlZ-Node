//go:build ctrlz_xraylab

package xray_test

import (
	"sync"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

// The agent alone is started again while the packaged unit runs Xray on: no list of the new agent calls the
// healthy location down (6.4, T404-HARD-2). The unit tests play the unit; here the process id that decides it
// is what `systemctl show` says of the real one.
//
// Mutation: the health thrown away at each start. The first list of the new agent then calls the location down.
func TestSystemdLabARestartOfTheAgentKeepsTheHealth(t *testing.T) {
	l := newSystemdLab(t)
	e := xraylab.NewExit(t, "exit1")
	l.Start()
	frag := e.Fragment()
	l.Config(xraylab.XC(1, 1, 1, frag))
	l.WaitApplied(1, frag)
	l.WaitHealthy(1)
	pid := l.running(0).PID
	l.Stop()

	var mu sync.Mutex
	var lists, down int
	l.Pub.OnPublish(func(m *sock.Msg) {
		mu.Lock()
		defer mu.Unlock()
		lists++
		if m.Locations == nil || len(m.Locations.Configs) != 1 || !m.Locations.Configs[0].Healthy {
			down++
		}
	})
	l.Restart()
	l.Config(xraylab.XC(1, 1, 1, frag))
	l.Eventually("a list of the new agent", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return lists > 0
	})
	l.Eventually("the exit still carries a connection", func() bool { return xraylab.Reach(l.Socks(1), "after-the-agent") })
	if st := l.running(0); st.PID != pid {
		t.Fatalf("Xray did not go on over the restart of the agent: pid %d, then %d", pid, st.PID)
	}
	mu.Lock()
	defer mu.Unlock()
	if down != 0 {
		t.Fatalf("%d of %d lists of the new agent called the healthy location down", down, lists)
	}
}
