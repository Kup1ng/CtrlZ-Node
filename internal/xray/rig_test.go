package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// The rig runs the manager against fakes of everything outside the process: the
// control socket and the Xray binary behind it, the units, the prober, the guard.
// No real Xray runs anywhere in these tests; what a real binary does is for the lab.

// fakeCtl records every call and plays the binary: a `test` of a text that holds
// BADFRAG exits 23 and echoes the text (as a real `run -test` echoes what it chokes
// on), an `ado` of one that holds APIFAIL fails.
type fakeCtl struct {
	mu    sync.Mutex
	calls []sock.CtlRun
	// onCall may change a call's outcome.
	onCall func(r sock.CtlRun) error
}

func (f *fakeCtl) Do(_ context.Context, r sock.CtlRun) error {
	f.mu.Lock()
	f.calls = append(f.calls, r)
	hook := f.onCall
	f.mu.Unlock()
	if hook != nil {
		if err := hook(r); err != nil {
			return err
		}
	}
	if r.Op == sock.OpTest && bytes.Contains(r.Stdin, []byte("BADFRAG")) {
		i := bytes.Index(r.Stdin, []byte("BADFRAG"))
		return &CtlError{Exit: 23, Text: "failed to load config near " + string(r.Stdin[max(0, i-8):min(len(r.Stdin), i+30)])}
	}
	if r.Op == sock.OpAddOut && bytes.Contains(r.Stdin, []byte("APIFAIL")) {
		return &CtlError{Exit: 1, Text: "api error"}
	}
	return nil
}

func (f *fakeCtl) ops(op string) []sock.CtlRun {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []sock.CtlRun
	for _, c := range f.calls {
		if c.Op == op {
			out = append(out, c)
		}
	}
	return out
}

func (f *fakeCtl) opNames() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for _, c := range f.calls {
		out = append(out, c.Op)
	}
	return out
}

type fakeSlot struct {
	active   bool
	pid      int
	restarts int
	result   string
	exit     int
	starts   int
	stops    int
	window   bool // systemd's wait before the restart (SubState auto-restart)
}

type fakeUnits struct {
	mu    sync.Mutex
	slots map[string]*fakeSlot
	pids  int
	polls int // calls of Status, so crash can wait until the manager has looked
}

func newUnits() *fakeUnits {
	return &fakeUnits{slots: map[string]*fakeSlot{"a": {}, "b": {}}, pids: 100}
}

func (u *fakeUnits) Start(_ context.Context, slot string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := u.slots[slot]
	if !s.active {
		u.pids++
		s.pid, s.active = u.pids, true
	}
	s.starts++
	return nil
}

func (u *fakeUnits) Stop(_ context.Context, slot string) error {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := u.slots[slot]
	s.active, s.pid, s.result, s.exit, s.window = false, 0, "success", 0, false
	s.stops++
	return nil
}

func (u *fakeUnits) Status(_ context.Context, slot string) (UnitStatus, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.polls++
	s := u.slots[slot]
	return UnitStatus{Active: s.active, PID: s.pid, Restarts: s.restarts, Result: s.result, ExitStatus: s.exit, AutoRestart: s.window}, nil
}

// crash plays systemd: the process ended with this result and was started again. It
// never waits, so a hook that runs inside the manager (ctl onCall, prober) may call it.
func (u *fakeUnits) crash(slot, result string, exit int) {
	u.mu.Lock()
	u.crashLocked(slot, result, exit)
	u.mu.Unlock()
}

func (u *fakeUnits) crashLocked(slot, result string, exit int) {
	u.pids++
	s := u.slots[slot]
	s.pid, s.restarts, s.result, s.exit, s.active = u.pids, s.restarts+1, result, exit, true
}

// crashSeen is crash for a test that crashes the slot on a timer: it returns only after
// the manager has read the unit twice since. The manager sees a restart as one end per
// tick, so two crashes inside one tick are one end, and a test loses an end whenever the
// machine is slow. The second read starts after the tick of the first has been handled.
// It must not be called from inside the manager. A manager that is not running reads
// nothing, so the wait is bounded and then lets the test go on.
func (u *fakeUnits) crashSeen(slot, result string, exit int) {
	u.mu.Lock()
	u.crashLocked(slot, result, exit)
	want := u.polls + 2
	u.mu.Unlock()
	for deadline := time.Now().Add(2 * time.Second); time.Now().Before(deadline); time.Sleep(2 * time.Millisecond) {
		u.mu.Lock()
		seen := u.polls >= want
		u.mu.Unlock()
		if seen {
			return
		}
	}
}

// crashWindow plays what systemd really shows: the process ended and the unit waits to
// start it again, the result still visible, NRestarts not yet moved.
func (u *fakeUnits) crashWindow(slot, result string, exit int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	s := u.slots[slot]
	s.pid, s.result, s.exit, s.active, s.window = 0, result, exit, true, true
}

// finishRestart is the end of that wait: a new process, Result back to success and
// ExecMainStatus cleared, as service_start and exec_status_start leave them.
func (u *fakeUnits) finishRestart(slot string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.pids++
	s := u.slots[slot]
	s.pid, s.restarts, s.result, s.exit, s.active, s.window = u.pids, s.restarts+1, "success", 0, true, false
}

func (u *fakeUnits) get(slot string) fakeSlot {
	u.mu.Lock()
	defer u.mu.Unlock()
	return *u.slots[slot]
}

type fakeProber struct {
	units *fakeUnits
	mu    sync.Mutex
	// failing sockets (ip:port prefix match) and slots whose probes fail.
	failProbe map[string]bool
	failGreet map[string]bool
	probes    atomic.Int64
	// onProbe may act on a probe, before it answers.
	onProbe func(socks string)
}

func (p *fakeProber) Probe(_ context.Context, socks string, _ []string) (time.Duration, bool) {
	p.probes.Add(1)
	p.mu.Lock()
	hook := p.onProbe
	p.mu.Unlock()
	if hook != nil {
		hook(socks)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	host, _, _ := strings.Cut(socks, ":")
	return 20 * time.Millisecond, !p.failProbe[socks] && !p.failProbe[host]
}

func (p *fakeProber) Greet(_ context.Context, addr string) bool {
	p.mu.Lock()
	fail := p.failGreet[addr]
	p.mu.Unlock()
	host, _, _ := strings.Cut(addr, ":")
	slot := "a"
	if host == slotBAddr {
		slot = "b"
	}
	return !fail && p.units.get(slot).active
}

func (p *fakeProber) setFail(m map[string]bool, k string, v bool) {
	p.mu.Lock()
	m[k] = v
	p.mu.Unlock()
}

type fakeGuard struct {
	on atomic.Bool
	ch chan bool
}

func (g *fakeGuard) Check() bool          { return g.on.Load() }
func (g *fakeGuard) Changed() <-chan bool { return g.ch }
func (g *fakeGuard) set(v bool)           { g.on.Store(v); g.ch <- v }

type fakeSockets struct {
	mu  sync.Mutex
	c   SockCounts
	err error // when set, Count fails with it
}

func (f *fakeSockets) Count(context.Context) (SockCounts, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return SockCounts{}, f.err
	}
	return f.c, nil
}

func (f *fakeSockets) set(c SockCounts) { f.mu.Lock(); f.c = c; f.mu.Unlock() }

func (f *fakeSockets) fail(err error) { f.mu.Lock(); f.err = err; f.mu.Unlock() }

type pubBox struct {
	mu   sync.Mutex
	last *sock.Locations
	n    int
}

func (p *pubBox) publish(m *sock.Msg) error {
	if err := sock.Check(m); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	b, _ := json.Marshal(m.Locations)
	var cp sock.Locations
	_ = json.Unmarshal(b, &cp)
	p.last, p.n = &cp, p.n+1
	return nil
}

func (p *pubBox) get() *sock.Locations {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

type rig struct {
	t       *testing.T
	m       *Manager
	ctl     *fakeCtl
	units   *fakeUnits
	pr      *fakeProber
	guard   *fakeGuard
	faults  *agent.Faults
	pub     *pubBox
	alerts  *alert.Memory
	sockets *fakeSockets
	layout  xrayrun.Layout
	dir     string
	cancel  context.CancelFunc
	done    chan struct{}
	ver     uint64
	opts    Options
}

func fastTiming() Timing {
	return Timing{
		Tick: 20 * time.Millisecond, TrialWait: 60 * time.Millisecond, Drain: 400 * time.Millisecond,
		ProbeEvery: 100 * time.Millisecond, HangEvery: 40 * time.Millisecond, QuietHour: time.Hour,
		SwitchWait: 600 * time.Millisecond, StartWait: 400 * time.Millisecond, CandidateEvery: 20 * time.Millisecond,
		SocketEvery: 20 * time.Millisecond, ResolveEvery: time.Hour, NoSearch: time.Hour, LocationDown: time.Hour,
	}
}

func newRig(t *testing.T, mod func(*Timing)) *rig {
	t.Helper()
	dir := t.TempDir()
	r := &rig{t: t, dir: dir, ctl: &fakeCtl{}, units: newUnits(), faults: agent.NewFaults(), pub: &pubBox{},
		alerts: &alert.Memory{}, sockets: &fakeSockets{}}
	r.layout = xrayrun.Layout{Etc: filepath.Join(dir, "etc"), Lib: filepath.Join(dir, "lib"), Run: filepath.Join(dir, "run")}
	if err := os.MkdirAll(filepath.Join(r.layout.Etc, "versions"), 0o755); err != nil {
		t.Fatal(err)
	}
	r.writeAllow("v26.11.9")
	r.pr = &fakeProber{units: r.units, failProbe: map[string]bool{}, failGreet: map[string]bool{}}
	r.guard = &fakeGuard{ch: make(chan bool, 4)}
	r.guard.on.Store(true)
	tm := fastTiming()
	if mod != nil {
		mod(&tm)
	}
	r.opts = Options{
		Layout: r.layout, StateDir: filepath.Join(dir, "state"), Ctl: r.ctl, Units: r.units, Prober: r.pr,
		Guard: r.guard, Faults: r.faults, Publish: r.pub.publish, Alert: r.alerts, Sockets: r.sockets,
		Unbound: "127.0.0.10:5300", BootID: func() string { return "boot-1" }, Timing: tm,
		Tables: func(v string) (xrayschema.Table, error) {
			if v == "v26.11.10" { // a second release, with the allow list of the one this build knows
				v = "v26.11.9"
			}
			return xrayschema.For(v)
		},
	}
	r.m = r.newManager()
	return r
}

func (r *rig) writeAllow(vs ...string) {
	r.t.Helper()
	if err := os.WriteFile(r.layout.Allow(), []byte(strings.Join(vs, "\n")+"\n"), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

// newManager is an agent on the rig's node.
func (r *rig) newManager() *Manager {
	m := New(r.opts)
	m.files = patientFiles{}
	return m
}

// patientFiles is the disk of the rig. Windows refuses a rename over a file that a test is
// reading at that moment, which a node cannot do; a write that the agent takes for refused would
// change what the test sees, so it is made again. A write that a test blocks on purpose keeps
// failing.
type patientFiles struct{ osFiles }

func (f patientFiles) write(path string, data []byte, mode fs.FileMode) error {
	err := f.osFiles.write(path, data, mode)
	for i := 0; i < 5 && err != nil && runtime.GOOS == "windows"; i++ {
		time.Sleep(time.Millisecond)
		err = f.osFiles.write(path, data, mode)
	}
	return err
}

func (r *rig) start() {
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	r.done = make(chan struct{})
	go func() { defer close(r.done); r.m.Run(ctx) }()
	r.t.Cleanup(r.stop)
}

func (r *rig) stop() {
	if r.cancel != nil {
		r.cancel()
		<-r.done
		r.cancel = nil
	}
}

// config sends a NodeConfig that holds exactly these configs.
func (r *rig) config(cs ...*hubv1.XrayConfig) { r.configWith(nil, cs...) }

func (r *rig) configWith(mod func(*hubv1.NodeConfig), cs ...*hubv1.XrayConfig) {
	r.ver++
	nc := &hubv1.NodeConfig{Version: r.ver, XrayConfigs: cs}
	if mod != nil {
		mod(nc)
	}
	r.m.Config(nc)
}

func cid(n byte) []byte { return bytes.Repeat([]byte{n}, 16) }

func xc(n byte, loc uint32, prio uint32, frag string, accepted ...string) *hubv1.XrayConfig {
	return &hubv1.XrayConfig{Id: cid(n), Location: loc, Tag: fmt.Sprintf("c%d", n), Priority: prio, Enabled: true,
		FragmentJson: []byte(frag), AcceptedUnknown: accepted}
}

// vless is a fragment that the allow list of v26.11.9 passes as it stands.
func vless(host string) string {
	return fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":%q,"port":443,"id":"5783a3e7-e373-51cd-8642-c83782b807c5","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}}]}`, host)
}

// eventually polls until f holds.
func (r *rig) eventually(what string, f func() bool) {
	r.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	r.t.Fatalf("timed out waiting for: %s", what)
}

func (r *rig) locs() *sock.Locations { return r.pub.get() }

func (r *rig) healthyConfigs() int {
	l := r.locs()
	if l == nil {
		return 0
	}
	n := 0
	for _, c := range l.Configs {
		if c.Healthy {
			n++
		}
	}
	return n
}

func (r *rig) hb() *hubv1.Heartbeat {
	h := &hubv1.Heartbeat{}
	r.m.Heartbeat(h)
	return h
}

func (r *rig) stateOf(n byte) (hubv1.XrayConfigStateKind, string) {
	for _, c := range r.hb().XrayConfigs {
		if bytes.Equal(c.Id, cid(n)) {
			return c.State, c.Error
		}
	}
	return 0, "<none>"
}

func (r *rig) waitState(n byte, kind hubv1.XrayConfigStateKind) {
	r.t.Helper()
	r.eventually(fmt.Sprintf("config %d in state %v", n, kind), func() bool { k, _ := r.stateOf(n); return k == kind })
}

// waitOwed waits until config n says, about exactly this wanted fragment, that it waits for its
// good settings: the loop has seen the edit, and the panel shows the reason (refused, with the
// hash of the fragment it speaks of).
func (r *rig) waitOwed(n byte, frag string) {
	r.t.Helper()
	sum := sha256.Sum256([]byte(frag))
	r.eventually(fmt.Sprintf("config %d waits for its good fragment and says so", n), func() bool {
		return slices.ContainsFunc(r.hb().XrayConfigs, func(c *hubv1.XrayConfigState) bool {
			return bytes.Equal(c.Id, cid(n)) && c.State == kRefused && c.Error == owedText && bytes.Equal(c.FragmentSha256, sum[:])
		})
	})
}

func (r *rig) slotJSON(slot string) string {
	b, _ := os.ReadFile(r.layout.SlotJSON(slot))
	return string(b)
}

func hexID(n byte) string { return hex.EncodeToString(cid(n)) }

// restart plays a restart of the agent: a new manager over the same files, units and
// fakes, while the slots keep running.
func (r *rig) restart() {
	r.stop()
	r.m = r.newManager()
	r.start()
}

// The helpers below read the files the manager writes (atomically), never its
// memory, so the test goroutine and the loop share nothing.

func (r *rig) persisted() persisted {
	var p persisted
	b, err := os.ReadFile(r.m.statePath("state.json"))
	// Windows refuses to open a file in the moment the agent renames over it; an empty answer
	// would read as a set with nothing in it.
	for i := 0; i < 5 && err != nil && !errors.Is(err, fs.ErrNotExist); i++ {
		time.Sleep(time.Millisecond)
		b, err = os.ReadFile(r.m.statePath("state.json"))
	}
	_ = json.Unmarshal(b, &p)
	return p
}

func (r *rig) activeSlot() string {
	if s := r.persisted().Slot; s != "" {
		return s
	}
	return "a"
}

func (r *rig) runningRec(id string) *runRec {
	for _, x := range r.persisted().Running {
		if x.ID == id {
			c := x
			return &c
		}
	}
	return nil
}

func (r *rig) good(id string) (goodRec, bool) {
	var g goodRec
	b, err := os.ReadFile(r.m.goodPath(id))
	if err != nil || json.Unmarshal(b, &g) != nil {
		return goodRec{}, false
	}
	return g, true
}
