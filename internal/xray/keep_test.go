package xray

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"sync"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// lists records every list that dns is sent from the moment it is set.
type lists struct {
	mu  sync.Mutex
	all []sock.Locations
}

func (l *lists) seen() []sock.Locations {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]sock.Locations(nil), l.all...)
}

// restartRecorded is a restart of the agent alone, over the slots that run on, with every list of
// the new agent recorded.
func (r *rig) restartRecorded(between func()) *lists {
	r.t.Helper()
	r.stop()
	if between != nil {
		between()
	}
	got := &lists{}
	r.opts.Publish = func(m *sock.Msg) error {
		if err := r.pub.publish(m); err != nil {
			return err
		}
		got.mu.Lock()
		got.all = append(got.all, *r.pub.get())
		got.mu.Unlock()
		return nil
	}
	r.m = r.newManager()
	r.start()
	r.eventually("the new agent sends a list", func() bool { return len(got.seen()) > 0 })
	return got
}

// listedAs is config n in a list.
func listedAs(l sock.Locations, n byte) (sock.LocationConfig, bool) {
	for _, c := range l.Configs {
		if string(c.ID) == string(cid(n)) {
			return c, true
		}
	}
	return sock.LocationConfig{}, false
}

func (r *rig) healthy(n byte) bool {
	l := r.locs()
	if l == nil {
		return false
	}
	c, ok := listedAs(*l, n)
	return ok && c.Healthy
}

// Xray and dns do not stop when the agent is started again, so no list of the new agent may call a
// location down whose exit was healthy and still answers: dns would show the page and cut every
// answer of it (T404-HARD-2). An exit that was not healthy is not taken for one that is.
//
// Mutations: the health thrown away at each start; the unhealthy ones kept too.
func TestARestartOfTheAgentPublishesNoHealthyLocationAsDown(t *testing.T) {
	r := newRig(t, nil)
	r.failExit("198.51.100.9")
	r.start()
	cfg := []string{vless("198.51.100.7"), vless("198.51.100.8"), vless("198.51.100.9")}
	r.config(xc(1, 7, 1, cfg[0]), xc(2, 8, 1, cfg[1]), xc(3, 9, 1, cfg[2]))
	r.eventually("two exits healthy and the third listed", func() bool {
		l := r.locs()
		return r.healthy(1) && r.healthy(2) && l != nil && len(l.Configs) == 3
	})
	before := *r.locs()

	got := r.restartRecorded(nil)
	probes := r.pr.probes.Load()
	r.config(xc(1, 7, 1, cfg[0]), xc(2, 8, 1, cfg[1]), xc(3, 9, 1, cfg[2]))
	r.eventually("every config probed several times by the new agent", func() bool { return r.pr.probes.Load() >= probes+9 })
	for i, l := range got.seen() {
		for n := byte(1); n <= 3; n++ {
			c, ok := listedAs(l, n)
			was, _ := listedAs(before, n)
			if !ok || c.Healthy != (n != 3) {
				t.Fatalf("list %d of the new agent: config %d listed %v, healthy %v", i, n, ok, c.Healthy)
			}
			if n != 3 && c.LatencyMS != was.LatencyMS {
				t.Fatalf("list %d: config %d has latency %d, the old agent published %d", i, n, c.LatencyMS, was.LatencyMS)
			}
		}
	}

	// An exit that was removed meanwhile still leaves with the first config.
	r.config(xc(1, 7, 1, cfg[0]), xc(3, 9, 1, cfg[2]))
	r.eventually("the removed exit leaves the list", func() bool {
		_, ok := listedAs(*r.locs(), 2)
		return !ok
	})
}

// A kept exit is probed at once like every other, and one that died while the agent was away is
// unhealthy after three failed probes.
func TestAKeptExitThatDiedIsUnhealthyAfterThreeProbes(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.eventually("healthy", func() bool { return r.healthy(1) })
	c, _ := listedAs(*r.locs(), 1)
	var probes int64
	got := r.restartRecorded(func() {
		r.pr.setFail(r.pr.failProbe, c.Socks, true)
		probes = r.pr.probes.Load()
	})
	if first, _ := listedAs(got.seen()[0], 1); !first.Healthy {
		t.Fatal("the first list of the new agent calls the exit down before it was probed")
	}
	r.eventually("the dead exit is seen", func() bool { return !r.healthy(1) })
	if n := r.pr.probes.Load() - probes; n < 3 {
		t.Fatalf("unhealthy after %d probes, want 3", n)
	}
}

// noUnit is a service manager that does not answer.
type noUnit struct{ *fakeUnits }

func (noUnit) Status(context.Context, string) (UnitStatus, error) {
	return UnitStatus{}, errors.New("no answer")
}

// The health is of one process and one generation. With any doubt about either the new agent
// starts with every exit unknown, which is unhealthy.
//
// Mutations: the process id not compared; the boot id or the generation not compared.
func TestHealthIsKeptForTheVeryProcessAlone(t *testing.T) {
	edit := func(r *rig, f func(*persisted)) {
		p := r.persisted()
		f(&p)
		b, err := json.Marshal(&p)
		if err == nil {
			err = os.WriteFile(r.m.statePath("state.json"), b, 0o600)
		}
		if err != nil {
			r.t.Fatal(err)
		}
	}
	for name, doubt := range map[string]func(r *rig){
		"another process in the slot": func(r *rig) { r.units.crash("a", "signal", 9) },
		"another boot":                func(r *rig) { r.opts.BootID = func() string { return "boot-2" } },
		"a unit that cannot be read":  func(r *rig) { r.opts.Units = noUnit{r.units} },
		"the guard off":               func(r *rig) { r.guard.on.Store(false) },
		"another generation": func(r *rig) {
			edit(r, func(p *persisted) {
				k := p.Healthy.Exits[hexID(1)]
				k.Gen++
				p.Healthy.Exits[hexID(1)] = k
			})
		},
		"no record": func(r *rig) { edit(r, func(p *persisted) { p.Healthy = nil }) },
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, nil)
			r.start()
			r.config(xc(1, 7, 1, vless("198.51.100.7")))
			r.eventually("healthy and on record", func() bool {
				k := r.persisted().Healthy
				return r.healthy(1) && k != nil && k.PID == r.units.get("a").pid && k.Boot == "boot-1" && len(k.Exits) == 1
			})
			got := r.restartRecorded(func() { doubt(r) })
			c, ok := listedAs(got.seen()[0], 1)
			if !ok || c.Healthy {
				t.Fatalf("the first list of the new agent: listed %v, healthy %v", ok, c.Healthy)
			}
		})
	}
}
