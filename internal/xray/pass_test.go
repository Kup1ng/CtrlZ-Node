package xray

// Health during a pass (p4b-proxy 7.5 and 15.15, lane PROXYPLACES). A pass holds the manager's loop for
// as long as it has configs to apply, so what the exits do meanwhile has to be seen between two of them.
// The ctl's hook runs in the loop, in the middle of an apply, and reads what dns and the hub were told so
// far.

import (
	"slices"
	"sync"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// passConfigs is the config 1 and n-1 more, each with an exit of its own.
func passConfigs(n byte) []*hubv1.XrayConfig {
	var cs []*hubv1.XrayConfig
	for i := byte(1); i <= n; i++ {
		cs = append(cs, xc(i, uint32(i), 1, vless("192.0.2."+string('0'+i))))
	}
	return cs
}

// onAdd runs f in the manager's loop at each live add, with the number of the add from 1.
func (r *rig) onAdd(f func(n int)) {
	var mu sync.Mutex
	n := 0
	r.ctl.mu.Lock()
	defer r.ctl.mu.Unlock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op != sock.OpAddOut {
			return nil
		}
		mu.Lock()
		n++
		k := n
		mu.Unlock()
		f(k)
		return nil
	}
}

// healthOf is what the newest list for dns says of config n.
func (r *rig) healthOf(n byte) (healthy, listed bool) {
	l := r.locs()
	if l == nil {
		return false, false
	}
	for _, c := range l.Configs {
		if c.ID[0] == n {
			return c.Healthy, true
		}
	}
	return false, false
}

// Mutation: the Heartbeat's view not rebuilt in the look between two configs.
func TestTheHeartbeatShowsAConfigWhileThePassGoesOn(t *testing.T) {
	r := newRig(t, nil)
	third := make(chan bool, 1)
	r.onAdd(func(n int) {
		if n != 3 {
			return
		}
		seen := false
		for _, c := range r.hb().XrayConfigs {
			if c.Id[0] == 1 {
				seen = c.State == kApplied && c.Healthy
			}
		}
		third <- seen
	})
	r.start()
	r.config(passConfigs(3)...)
	select {
	case seen := <-third:
		if !seen {
			t.Fatal("the third config went in and the Heartbeat did not show the first as applied and healthy")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no third add")
	}
}

// An exit that dies during a pass is unhealthy for dns before the pass ends: it takes three probes that
// fail, so probes are started and judged between the configs.
// Mutations: no result taken in the look; no probe started there.
func TestAnExitThatDiesDuringAPassIsSeenInIt(t *testing.T) {
	const added = 7
	r := newRig(t, nil)
	r.start()
	all := passConfigs(1 + added)
	r.config(all[0])
	r.eventually("the first config healthy", func() bool { h, _ := r.healthOf(1); return h })
	first := socksOf(t, r, 1)
	adds := r.ctl.ops(sock.OpAddOut)
	var died []int
	var mu sync.Mutex
	r.onAdd(func(n int) {
		if n == 1 {
			r.pr.setFail(r.pr.failProbe, first, true)
		}
		if h, listed := r.healthOf(1); listed && !h {
			mu.Lock()
			died = append(died, n)
			mu.Unlock()
		}
		time.Sleep(150 * time.Millisecond) // longer than the probe period, so that every look starts one
	})
	r.config(all...)
	r.eventually("every config added", func() bool { return len(r.ctl.ops(sock.OpAddOut)) == len(adds)+added })
	mu.Lock()
	defer mu.Unlock()
	if !slices.Contains(died, added) {
		t.Fatalf("the exit was not unhealthy for dns at the last add of the pass (seen at adds %v)", died)
	}
}

func socksOf(t *testing.T, r *rig, n byte) string {
	t.Helper()
	for _, c := range r.locs().Configs {
		if c.ID[0] == n {
			return c.Socks
		}
	}
	t.Fatalf("config %d is not listed", n)
	return ""
}

// A removal that arrives during a pass still ends it before the next config goes in.
func TestARemovalStillEndsAPassThatProbes(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	all := passConfigs(3)
	r.config(all[0])
	r.eventually("the first config healthy", func() bool { h, _ := r.healthOf(1); return h })
	gone := make(chan bool, 4)
	r.onAdd(func(n int) {
		switch n {
		case 1:
			r.config(all[1], all[2])
		case 2:
			_, listed := r.healthOf(1)
			gone <- !listed
		}
	})
	r.config(all...)
	select {
	case ok := <-gone:
		if !ok {
			t.Fatal("the next config went in with the removed one still listed")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no second add")
	}
}
