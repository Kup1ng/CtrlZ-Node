package xray

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// Timing holds every period of 7.5 to 7.7, 6.4 and 5.5. The defaults are the values
// of D31; a test shortens them.
type Timing struct {
	Tick           time.Duration // supervision and scheduling
	TrialWait      time.Duration // the process must run this long after a trial (5 s)
	Drain          time.Duration // 10 min
	ProbeEvery     time.Duration // 30 s, spread over the period
	HangEvery      time.Duration // 10 s
	QuietHour      time.Duration // 1 h
	SwitchWait     time.Duration // 60 s: the new slot's configs must be as healthy as the old one's
	StartWait      time.Duration // how long a started slot may take to answer
	CandidateEvery time.Duration // 5 s
	SocketEvery    time.Duration // 5 s
	ResolveEvery   time.Duration // 60 s
	NoSearch       time.Duration // 24 h
	LocationDown   time.Duration // 10 min
	// RetryEvery is the first wait before a change whose exit did not answer is tried again
	// (5 min, doubling to 1 h). RemoveBy is the longest a removed exit may stay in the active
	// process before the slot is started again (5 min). Zero is 300 Ticks for either.
	RetryEvery time.Duration
	RemoveBy   time.Duration
	// GuardSettle bounds the wait for the guard's first apply at the start of Run
	// (30 s). Zero does not wait: the guard is read at once.
	GuardSettle time.Duration
}

// DefaultTiming is the production timing.
func DefaultTiming() Timing {
	return Timing{
		Tick: time.Second, TrialWait: 5 * time.Second, Drain: 10 * time.Minute,
		ProbeEvery: 30 * time.Second, HangEvery: 10 * time.Second, QuietHour: time.Hour,
		SwitchWait: 60 * time.Second, StartWait: 20 * time.Second, CandidateEvery: 5 * time.Second,
		SocketEvery: 5 * time.Second, ResolveEvery: time.Minute, NoSearch: 24 * time.Hour,
		LocationDown: 10 * time.Minute, GuardSettle: 30 * time.Second,
		RetryEvery: 5 * time.Minute, RemoveBy: 5 * time.Minute,
	}
}

// Options are what the manager is built from. Everything outside the process is an
// interface, so a test runs it against fakes (a ctl that answers, units that start
// and die, a prober, a guard).
type Options struct {
	Layout   xrayrun.Layout
	StateDir string
	Ctl      Ctl
	Units    Units
	Prober   Prober
	// Guard is the nftables guard (5.5); the manager starts no slot while it is
	// false and stops both when it turns false.
	Guard  agent.Guard
	Faults *agent.Faults
	// Publish is DNS.Publish of the agent: the locations list goes to dns through it.
	Publish func(*sock.Msg) error
	Alert   alert.Alerter
	// Logf writes a journal line for what happens to the slots: a rebuild, a switch and the end
	// of a drain, each with its reason and the slot's letter. It is never given an address, a
	// port, an exit's name or id, or a text of Xray. Nil writes nothing.
	Logf func(format string, args ...any)
	// Sockets is the count of 5.5 rule 2, the only bound on the sockets of a silent TLS
	// or REALITY handshake. Nil is refused: no slot starts without it, unless
	// AllowNoSockets says this is a test or a lab build.
	Sockets SocketCounter
	// AllowNoSockets lets a manager with no Sockets start slots. Only a test and a
	// lab build set it (cmd/ctrlz-node wires labroot.Lab); a production build never
	// does, so a wiring that forgets the count fails closed instead of running with
	// the bound off.
	AllowNoSockets bool
	// Resolve asks the identified Unbound for the addresses of a name, for the remote
	// sets of 5.5. Nil: only IP literals are known.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
	// Unbound is the identified Unbound as ip:port.
	Unbound string
	// NodeAddrs are the addresses of the nodes of the table and of the panel, which
	// `direct` refuses beside the non-public ranges (7.4).
	NodeAddrs func() []netip.Addr
	BootID    func() string
	// Tables finds the allow list of a release; the default is xrayschema.For. A test
	// gives it a second release that this build has no table of.
	Tables func(version string) (xrayschema.Table, error)
	Timing Timing
	Now    func() time.Time
}

// cfgRec is a config the hub wants.
type cfgRec struct {
	ID       []byte
	hex      string
	Location uint32
	Tag      string
	Priority uint32
	Fragment []byte
	Accepted []string
	hash     string // sha256 of Fragment, hex
	acc      string // accKey of Accepted: the list is part of what makes the fragment valid (B5 r3-3)
}

type snapshot struct {
	version  uint64
	probe    []string
	addrs    []netip.Addr
	configs  []*cfgRec
	received time.Time
}

type cfgStatus struct {
	kind hubv1.XrayConfigStateKind
	err  string
	hash string // hash of the wanted fragment this status is about
	acc  string // accKey of the accepted list it was judged with
	// retryAt, when set, ends the wait for the admin: the refusal was a failure of the
	// node (rbFail), not a verdict on the fragment.
	retryAt time.Time
}

// hbView is what Heartbeat copies into the message, made by the loop.
type hbView struct {
	version   string
	configs   []*hubv1.XrayConfigState
	locations []*hubv1.LocationHealth
	upgrade   *hubv1.XrayUpgradeState
}

// probeResult is one finished probe, back in the loop.
type probeResult struct {
	id  string
	gen int
	ok  bool
	lat time.Duration
}

// Manager is the Xray part of the agent. It implements agent.Part and
// agent.FragmentPart.
type Manager struct {
	opt Options
	t   Timing

	// The seams of the walk test (seam.go). nap is nil outside it.
	files fileStore
	nap   func(time.Duration)
	spawn func(func())

	// Written by Config on the config worker's goroutine, read by the loop.
	mu    sync.Mutex
	snap  *snapshot
	fresh bool
	wake  chan struct{}
	view  hbViewBox
	// called is what CalledPorts returns; the loop writes it.
	called atomic.Pointer[dialled]

	probeCh chan probeResult

	// Everything below belongs to the loop goroutine.
	// dials is what notePorts read out of each fragment; dialPass counts its passes.
	dials    map[string]*dialEntry
	dialPass uint64

	st      persisted
	wanted  map[string]*cfgRec
	order   []string
	status  map[string]*cfgStatus
	hl      map[string]*health
	nextPr  map[string]time.Time
	probing map[string]bool
	probeSm chan struct{}

	guardOn bool
	slotUp  bool
	// countGrace is true from a first count at Run that failed until the count has
	// worked or failed countFailLimit times in a row. Slots that outlived the earlier
	// agent are neither adopted nor stopped meanwhile (NX2-r1-2): that agent was
	// bounding them, and a running agent gets the same limit before it stops anything.
	countGrace bool
	// stoppedAtStart is true when Run itself stopped the slots for a missing count, so
	// recover does not take the resulting end of the process for a crash of a trial
	// (NX2-r1-1).
	stoppedAtStart bool
	watch          watchState
	lastPub        []byte
	pubErr         bool
	version        string // release the active slot runs
	cur            *snapshot
	baseTried      string // the base signature a rebuild was last asked for
	stopping       bool
	stopFailed     bool // a stop of a slot with the guard off failed, and was alerted
	// lastIdle paces superviseIdle; idleStopFailed is its own "alerted once", since
	// stopFailed is cleared by every tick with the guard on.
	lastIdle       time.Time
	idleStopFailed bool

	// The guard (5.5) is watched by its own goroutine, because the loop can be busy
	// for minutes (a first import of 64 configs, a rebuild) and the open-proxy window
	// of a flushed table must not wait for it. guardNow is the guard's last word; cut
	// says the watcher stopped both slots and the loop has not yet taken that into its
	// own state; guardEv wakes the loop.
	guardNow atomic.Bool
	cut      atomic.Bool
	// cutFailed says, for slot a and slot b, that the last stop stopSlots asked for failed.
	cutFailed [2]atomic.Bool
	guardEv   chan struct{}

	// death is how the active slot's process ended, read in the window of auto-restart
	// (UnitStatus.AutoRestart) before systemd resets it.
	death *deathRec
	// retryAt is when the loop looks again at what a transient failure left undone.
	retryAt time.Time
	// holds are the changes that wait because an exit did not answer, by config id.
	holds map[string]*holdRec
	// leaveNext paces the calls for what has not left a process yet.
	leaveNext time.Time
	// restartStopFailed: a stop of the active slot was refused and alerted (stopActive).
	restartStopFailed bool
	// The faults of the node that stop what goes in (hostFault): the last save of state.json
	// failed (stateBad; st.Stale is the slot's file), or the last look at the active unit got no
	// answer (unread). gated: the gate has shut since the loop last took up what waits. A fault
	// can end again before the next tick, by any later write or look that works.
	stateBad bool
	unread   bool
	gated    bool
	// unreadLooks is the unread looks in a row that no stop of the agent explains (noteRead).
	unreadLooks int
	// staged: replaceSet is deciding, so nothing is saved until it commits.
	staged bool
	// silentAdds is the live adds in a row that the active slot's API did not answer.
	silentAdds int
	// noWord is the calls through ctrlz-xrayctl in a row that came back with no verdict. It shuts
	// no gate (the next call is how the node learns better); from stallsToVerdict on it is why a
	// change waits (waiting). One lost call or one stall on a busy node says nothing.
	noWord int
	// unknownRelease: the last call was answered by ctrlz-xrayctl, which does not know the
	// release. It names the cause in the text of what waits.
	unknownRelease bool
	// wantedBad: the last write of wanted.json failed, so it may still hold a removed exit.
	wantedBad bool

	// 7.5 step 4
	ends        int
	lastEnd     time.Time
	lastQuiet   time.Time
	searchOut   []searchRec
	searchBlind bool // an end came that no step of the search followed
	noSearchTil time.Time
	startFails  []time.Time
	stalls      map[[32]byte]int // input hash to its run of timeouts or signals (stallVerdict)
	rbBroken    bool             // a rebuild found that the new release's binary cannot run
	rewrites    int
	hangFails   int
	hangPID     int // the process that missed the last greeting: a hang is three misses of one process
	// hungPID is a hung process whose stop the runner gave up on while the unit was still
	// deactivating; its end is counted once it is gone (supervise). 0 is none.
	hungPID int
	// gaveUp: a change of the set gave way to a removal, so replaceSet takes back what was
	// decided. endDue: it was a third end, which reconcile asks again after the removals.
	gaveUp, endDue bool
	lastHang       time.Time
	downFault      bool
	downEndsB      bool
	downStartB     bool

	// rebuilds, 7.5 step 5 and 7.7
	rb          *rebuildReq
	hadWG       bool
	upgrade     upgradeState
	lastCand    time.Time
	lastProbeAt time.Time

	// 5.5 rule 2
	stuck stuckState

	// 6.4
	noHealthy map[uint32]time.Time
	alerted   map[uint32]bool
}

// New builds the manager. Nothing runs until Run.
func New(o Options) *Manager {
	// The state holds the running fragments with the exits' credentials; with no directory it
	// would be written into whatever the working directory is.
	if o.StateDir == "" {
		panic("xray: Options.StateDir is empty")
	}
	t := o.Timing
	if t.Tick == 0 {
		t = DefaultTiming()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Alert == nil {
		o.Alert = alert.Discard{}
	}
	if o.Logf == nil {
		o.Logf = func(string, ...any) {}
	}
	if o.Unbound == "" {
		o.Unbound = "127.0.0.10:5300"
	}
	if o.BootID == nil {
		o.BootID = readBootID
	}
	return &Manager{
		opt: o, t: t, wake: make(chan struct{}, 1), probeCh: make(chan probeResult, 256),
		wanted: map[string]*cfgRec{}, status: map[string]*cfgStatus{}, hl: map[string]*health{},
		nextPr: map[string]time.Time{}, probing: map[string]bool{}, stalls: map[[32]byte]int{}, probeSm: make(chan struct{}, 8),
		noHealthy: map[uint32]time.Time{}, alerted: map[uint32]bool{},
		stuck:   newStuckState(),
		guardEv: make(chan struct{}, 1),
		holds:   map[string]*holdRec{},
		files:   osFiles{},
		spawn:   func(f func()) { go f() },
	}
}

func readBootID() string {
	b, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// Fragments says that this part gets the Xray fragments: it is the one part that
// holds the credentials of the exits.
func (m *Manager) Fragments() bool { return true }

// Config takes each applied NodeConfig. It copies what it needs, returns at once and
// is idempotent: the loop compares the snapshot with what it applied.
func (m *Manager) Config(nc *hubv1.NodeConfig) {
	s := &snapshot{version: nc.GetVersion(), received: m.opt.Now()}
	s.probe = append(s.probe, nc.GetProbeUrls()...)
	// The free addresses (D82) are here too, so a free address that the hub moves by NodeConfig
	// reaches finalRules as it reaches nftables (nodeAddrList), not only the one in agent.conf.
	for _, b := range [][]byte{nc.GetDnsBindIp(), nc.GetDnsAdvertisedIp(), nc.GetProxyBindIp(), nc.GetProxyAdvertisedIp(),
		nc.GetFreeBindIp(), nc.GetFreeAdvertisedIp()} {
		if a, ok := netip.AddrFromSlice(b); ok {
			s.addrs = append(s.addrs, a.Unmap())
		}
	}
	for _, x := range nc.GetXrayConfigs() {
		if !x.GetEnabled() || len(x.GetId()) != 16 {
			continue // disabled rows are not sent; a bad id cannot have passed the door
		}
		frag := append([]byte(nil), x.GetFragmentJson()...)
		sum := sha256.Sum256(frag)
		s.configs = append(s.configs, &cfgRec{
			ID: append([]byte(nil), x.GetId()...), hex: idHex(x.GetId()), Location: x.GetLocation(),
			Tag: x.GetTag(), Priority: x.GetPriority(), Fragment: frag,
			Accepted: append([]string(nil), x.GetAcceptedUnknown()...), hash: hex.EncodeToString(sum[:]),
			acc: accKey(x.GetAcceptedUnknown()),
		})
	}
	m.mu.Lock()
	m.snap, m.fresh = s, true
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// hbViewBox lets Heartbeat read the loop's last view with no lock the loop holds.
type hbViewBox struct {
	mu sync.Mutex
	v  *hbView
}

func (b *hbViewBox) set(v *hbView) { b.mu.Lock(); b.v = v; b.mu.Unlock() }
func (b *hbViewBox) get() *hbView  { b.mu.Lock(); defer b.mu.Unlock(); return b.v }

// Heartbeat fills the Xray fields (3.4). It reads the last view only (L11).
func (m *Manager) Heartbeat(hb *hubv1.Heartbeat) {
	v := m.view.get()
	if v == nil {
		return
	}
	hb.XrayVersion = v.version
	for _, c := range v.configs {
		hb.XrayConfigs = append(hb.XrayConfigs, &hubv1.XrayConfigState{
			Id: c.Id, FragmentSha256: c.FragmentSha256, State: c.State, Error: c.Error,
			Healthy: c.Healthy, LatencyMs: c.LatencyMs,
		})
	}
	for _, l := range v.locations {
		hb.Locations = append(hb.Locations, &hubv1.LocationHealth{Location: l.Location, Healthy: l.Healthy, LatencyMs: l.LatencyMs})
	}
	if v.upgrade != nil {
		hb.XrayUpgrade = &hubv1.XrayUpgradeState{Fetched: v.upgrade.Fetched, Version: v.upgrade.Version,
			Ok: v.upgrade.Ok, FailedIds: v.upgrade.FailedIds, Blocked: v.upgrade.Blocked}
	}
}

// watchState follows the active slot's process between two looks: its pid, and the
// count of systemd's own restarts up to which every end has been judged.
type watchState struct {
	pid      int
	restarts int
	known    bool
}

// Run is the loop of the manager. It ends with ctx and leaves the slots running: a
// restart of the agent must not cut a connection (the units are not tied to it).
func (m *Manager) Run(ctx context.Context) {
	m.loadState()
	// The first host filter check does not wait for the first pass, which can take minutes.
	m.notePorts()
	m.lastQuiet = m.opt.Now()
	if !m.awaitGuard(ctx) {
		return
	}
	m.guardOn = m.guard()
	m.guardNow.Store(m.guardOn)
	if m.opt.Sockets == nil {
		// 5.5 rule 2 is the only bound on the sockets of a silent TLS or REALITY
		// handshake; a node without the count says so, and (outside a test or lab
		// build) runs no slot at all.
		m.opt.Alert.Alert(alert.Alert{Code: "xray_sockets_unbounded", Detail: noSocketsText})
	} else {
		// One count before any slot starts: a count that cannot work is found here, not
		// 15 s after the first slot began to serve with the bound off (NX-r2-1). A slot
		// that outlived an earlier agent is judged by the same count.
		m.checkSockets(ctx, m.opt.Now())
		// One failed count is not yet a missing one: the slots stay as the earlier agent
		// left them, unadopted, and the tick counts again (NX2-r1-2). A slot that is
		// not running still starts only after a count has worked (socketsMissing).
		m.countGrace = m.socketsMissing() && m.stuck.countFails > 0 && m.stuck.countFails < countFailLimit
	}
	if m.socketsMissing() && !m.countGrace {
		// Slots that outlived an earlier agent would run with the bound off. A stop that
		// fails here is retried by the tick (enforceNoCount), and recover does not take
		// such a slot as up.
		m.stopForMissingCount(ctx)
		m.stoppedAtStart = true
	}
	if m.opt.Guard != nil {
		go m.watchGuard(ctx)
	}
	m.recover(ctx)
	tick := time.NewTicker(m.t.Tick)
	defer tick.Stop()
	m.step(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
			m.step(ctx)
		case <-m.guardEv:
			m.syncGuard(ctx)
			m.step(ctx)
		case r := <-m.probeCh:
			m.onProbe(r)
		case <-tick.C:
			m.tick(ctx)
		}
	}
}

// noSocketsText is what the admin and the log see when the count is missing.
const noSocketsText = "the socket count of the Xray slots is not running"

// socketsMissing is true when no slot may run: the count of 5.5 rule 2 is not wired, or
// it has not worked since the agent started, or it stopped working. A test or lab build
// (AllowNoSockets) runs without it, also when a wired count fails there.
func (m *Manager) socketsMissing() bool {
	if m.opt.AllowNoSockets {
		return false
	}
	return m.opt.Sockets == nil || !m.stuck.countOK.Load()
}

// stopForMissingCount ends the slots when the count stopped working under them. A
// running slot with the bound off is what the rule exists to prevent, and a removed or
// re-keyed config could not be taken out of it while the loop refuses to reconcile.
// What the slots held stays in the state, and the loop starts them again from it once
// the count works.
func (m *Manager) stopForMissingCount(ctx context.Context) {
	m.enforceNoCount(ctx)
}

// enforceNoCount is enforceOff for a missing count: on every tick while the count is
// missing (and the guard on) it stops any slot that is still up, so that one stop job
// that failed (a D-Bus timeout, a refused job, a polkit rule) does not leave a slot
// serving with the bound off and the credential of a removed config live in it
// (NX-r3-3). The loop's own picture is "down" whatever the units say, so nothing
// publishes such a slot as up or healthy.
func (m *Manager) enforceNoCount(ctx context.Context) {
	m.stopUnits(ctx, "an Xray slot could not be stopped while the socket count is missing")
	m.slotUp = false
	m.watch = watchState{} // the stop is no end of the process
	m.death = nil
	m.hungPID = 0
}

// clearNoSocketsRefusals ends the refusals that a broken count caused, so the next step
// looks at those configs again (a refusal otherwise waits for a new fragment).
func (m *Manager) clearNoSocketsRefusals() {
	for id, s := range m.status {
		if s.kind == kRefused && s.err == noSocketsText {
			delete(m.status, id)
		}
	}
}

// refuseNoSockets gives every wanted config the refusal that the admin sees (the same
// state and field as a failed rebuild, 7.5 step 5), so a node that cannot start Xray
// says why instead of staying pending. It covers the configs that still have a running
// record too: the saved running set outlives the slots, and those slots are down (or
// being stopped) while the count is missing, so such a config serves nothing
// (NX-r3-1). clearNoSocketsRefusals ends it, and the next step shows them applied again.
func (m *Manager) refuseNoSockets() {
	for _, id := range m.order {
		c := m.wanted[id]
		if s := m.status[id]; s != nil && s.hash == c.hash {
			// A refusal that waits for the admin (a failed test, a crash, the timer of a
			// failed rebuild) already says the config serves nothing. Keeping it means a
			// count outage does not make the next reconcile test every one of them again
			// (NX2-r1-3).
			if s.kind == kRefused || s.kind == kLastGood {
				continue
			}
		}
		m.showStatus(id, kRefused, noSocketsText, c.hash)
	}
}

// awaitGuard waits, bounded, until the agent has applied its table once. The guard
// of a restarted agent knows no table before that, and recover would read "off" and
// stop slots that outlived the agent, though the kernel holds the table they were
// promised (INT2-r2-2). When the bound ends the wait, the guard is read as it is and
// the slots stop: no table was shown, so none is trusted. It reports false when ctx
// ended during the wait.
func (m *Manager) awaitGuard(ctx context.Context) bool {
	s, ok := m.opt.Guard.(interface{ Settled() <-chan struct{} })
	if !ok || m.t.GuardSettle <= 0 {
		return true
	}
	tm := time.NewTimer(m.t.GuardSettle)
	defer tm.Stop()
	select {
	case <-s.Settled():
	case <-tm.C:
	case <-ctx.Done():
		return false
	}
	return true
}

// guard reads the nftables guard now. A nil Guard is a guard that is off: the
// manager fails closed.
func (m *Manager) guard() bool { return m.opt.Guard != nil && m.opt.Guard.Check() }

// watchGuard stops both slots the moment the guard turns false, whatever the loop is
// doing (5.5: the finalRules of `direct` are no more than a few seconds of cover).
// The loop then takes the rest into its own state in syncGuard.
func (m *Manager) watchGuard(ctx context.Context) {
	ch := m.opt.Guard.Changed()
	for {
		select {
		case <-ctx.Done():
			return
		case on := <-ch:
			m.guardNow.Store(on)
			if !on {
				m.stopSlots(ctx)
				m.cut.Store(true)
			}
			select { // a pending wake is as good as a second one: syncGuard reads the state
			case m.guardEv <- struct{}{}:
			default:
			}
		}
	}
}

// guardLost reports that the guard is off, or went off since the loop last looked and
// the watcher stopped the slots, for the long steps of the loop to give up: a guard
// that is back by the time a step ends does not bring a stopped slot back with it.
func (m *Manager) guardLost() bool { return !m.guardNow.Load() || m.cut.Load() }

// stopSlots stops both units. It is safe from any goroutine and idempotent.
func (m *Manager) stopSlots(ctx context.Context) {
	for i, slot := range []string{"a", "b"} {
		m.cutFailed[i].Store(m.opt.Units.Stop(ctx, slot) != nil)
	}
}

// syncGuard brings the loop's state to the guard's: the guard turning off ends the
// slots and the drain, and the guard coming back starts the active slot.
func (m *Manager) syncGuard(ctx context.Context) {
	if m.cut.Swap(false) {
		m.guardOff()
	}
	on := m.guardNow.Load()
	if on == m.guardOn {
		return
	}
	m.guardOn = on
	if !on {
		m.stopSlots(ctx)
		m.guardOff()
		return
	}
	m.slotUp = false
	m.ensureActive(ctx)
}

// guardOff is the loop's side of a guard that turned off (both slots are already
// stopped): nothing runs, the draining slot's file, which holds credentials, is
// deleted with its drain, and a queued rebuild is dropped.
func (m *Manager) guardOff() {
	m.guardOn = false
	m.slotUp = false
	m.watch = watchState{}
	m.death = nil
	m.hungPID, m.endDue = 0, false // the stop is the guard's, and the slot that starts again is new
	if d := m.st.Drain; d != nil {
		m.dropSlotFile(d.Slot)
		m.st.Drain = nil
		line := drainEndedLine
		if m.cutFailed[0].Load() && d.Slot == "a" || m.cutFailed[1].Load() && d.Slot == "b" {
			line = drainStuckLine // enforceOff stops it again, and alerts
		}
		m.opt.Logf(line, d.Slot, "the guard is off")
	}
	m.dropRebuild()
	_ = m.saveState()
}

// removalWaits reports that a newer NodeConfig, not yet taken, leaves out an exit of the one the
// loop works on. Long work gives way to it: a pass over many configs takes minutes, in which a
// removed exit would go on serving, or be put in for the first time, with no limit counting and no
// alert. Only a removal does, so that a panel that sends often cannot keep a pass from ending.
func (m *Manager) removalWaits() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.fresh {
		return false
	}
	have := make(map[string]bool, len(m.snap.configs))
	for _, c := range m.snap.configs {
		have[c.hex] = true
	}
	for id := range m.wanted {
		if !have[id] {
			return true
		}
	}
	// Before the panel is first heard nothing is wanted yet, and what runs is what a removal
	// takes away: the set of a failed start or of a third end is tested in that time too.
	if m.cur == nil {
		for _, r := range m.st.Running {
			if !have[r.ID] {
				return true
			}
		}
	}
	return false
}

// step takes the newest snapshot, if any, and reconciles.
func (m *Manager) step(ctx context.Context) {
	defer m.notePorts()
	m.mu.Lock()
	s, fresh := m.snap, m.fresh
	m.fresh = false
	m.mu.Unlock()
	if fresh {
		m.cur = s
		m.wanted = map[string]*cfgRec{}
		m.order = m.order[:0]
		for _, c := range s.configs {
			m.wanted[c.hex] = c
			m.order = append(m.order, c.hex)
		}
		sort.Slice(m.order, func(i, j int) bool { return m.order[i] < m.order[j] })
		// The new exits are told before the pass that dials them; the deferred call then
		// drops what the pass took out.
		m.notePorts()
		m.saveWanted(s.configs)
		if !slices.Equal(m.st.NodeAddrs, s.addrs) {
			m.st.NodeAddrs = s.addrs
			_ = m.saveState()
		}
	}
	if m.cur == nil {
		// Nothing is wanted or removed before the panel is heard, but a slot that is down is
		// started: an agent that was started again while the panel was away serves what it has.
		if m.guardOn && !m.socketsMissing() && !m.slotUp {
			m.ensureActive(ctx)
			m.refreshView()
			m.publish()
		}
		return
	}
	m.reconcile(ctx)
	m.refreshView()
	m.publish()
}

// table is the allow list of the release the node runs, or the newest while it has
// none (7.2).
func (m *Manager) table() (xrayschema.Table, bool) { return m.tableFor(m.version) }

// tableFor is false for a release that this build has no table for: nothing is checked
// against another release's spellings (7.2: an unknown tag is refused).
func (m *Manager) tableFor(version string) (xrayschema.Table, bool) {
	if version == "" {
		return xrayschema.Newest(), true
	}
	lookup := m.opt.Tables
	if lookup == nil {
		lookup = xrayschema.For
	}
	t, err := lookup(version)
	return t, err == nil
}

func (m *Manager) probeURLs() []string {
	if m.cur != nil && len(m.cur.probe) > 0 {
		return m.cur.probe
	}
	return DefaultProbeURLs
}

// base is the input of the base configuration of a slot.
func (m *Manager) base(slot string) baseInput {
	extra := slices.Clone(m.st.NodeAddrs)
	if m.cur != nil {
		extra = slices.Clone(m.cur.addrs)
	}
	if m.opt.NodeAddrs != nil {
		extra = append(extra, m.opt.NodeAddrs()...)
	}
	return baseInput{Slot: slot, APISock: m.opt.Layout.APISock(slot), Unbound: m.opt.Unbound, Blocked: blockedRanges(extra)}
}

// baseSignature changes when the base does (node addresses, the receive buffers of the SOCKS
// legs and of `direct`, the policy): 7.5 step 5 rebuilds. So a slot that an older agent started
// gets the bounded buffers and the policy of today without waiting for a change of its own.
func (m *Manager) baseSignature() string {
	var b strings.Builder
	fmt.Fprintf(&b, "legrcv=%d,", socksRcvBuf)
	fmt.Fprintf(&b, "directrcv=%d,", directRcvBuf)
	p, _ := json.Marshal(policyLevel()) // numbers only, the keys in order: it cannot fail
	b.Write(p)
	for _, p := range m.base("a").Blocked {
		b.WriteString(p.String())
		b.WriteByte(',')
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:8])
}

// ctlDo runs one ctl operation against a slot of a release.
func (m *Manager) ctlDo(ctx context.Context, version, slot, op string, tags []string, stdin []byte) error {
	err := m.opt.Ctl.Do(ctx, sock.CtlRun{Version: version, Op: op, Slot: slot, Tags: tags, Stdin: stdin})
	if len(stdin) != 0 { // a removal by tag carries no fragment
		err = m.stallVerdict(version, op, stdin, err)
	}
	if err != nil && (!binaryRefused(err) || apiUnanswered(err)) {
		m.noWord++
	} else {
		m.noWord = 0
	}
	m.unknownRelease = releaseRefused(err)
	return err
}

func (m *Manager) testConfig(ctx context.Context, version string, cfg []byte) error {
	return m.ctlDo(ctx, version, "", sock.OpTest, nil, cfg)
}

// maxStallsKept bounds the memory of stallVerdict: a fragment is at most 32 KiB and 64
// configs are wanted, so this is far more than one reconcile can touch.
const maxStallsKept = 512

// stallsToVerdict is how many times in a row the same input may time out or be killed
// before that counts as the binary's answer.
const stallsToVerdict = 3

// stallVerdict turns a repeated timeout or signal on the same input into a refusal by the
// binary. One of them says nothing about the fragment (a busy node, a passing OOM kill),
// but a fragment that makes the binary stall three times in a row is the cause, and would
// otherwise stay pending for ever, hold the one-at-a-time ctl for 10 s at every retry and
// fail every rebuild of every other config (B5 r1-2). The text is the agent's own: the
// child said nothing, and nothing of the fragment is in it.
func (m *Manager) stallVerdict(version, op string, stdin []byte, err error) error {
	h := sha256.New()
	h.Write([]byte(version + "\x00" + op + "\x00"))
	h.Write(stdin)
	var key [32]byte
	copy(key[:], h.Sum(nil))
	if err == nil || !stalled(err) {
		delete(m.stalls, key) // an answer of any other kind ends the run of stalls
		return err
	}
	if version != m.version {
		// A candidate release that stalls on every input is a broken release, not a set of bad
		// fragments: the rebuild counts it (noteBroken) and blocks the upgrade, and no config
		// is refused for it (B5 r2-3).
		return err
	}
	if len(m.stalls) >= maxStallsKept {
		m.stalls = map[[32]byte]int{}
	}
	m.stalls[key]++
	if m.stalls[key] < stallsToVerdict {
		return err
	}
	delete(m.stalls, key)
	return &CtlError{Exit: 1, Stalled: true, Text: "the Xray binary timed out or was killed three times in a row on this fragment"}
}

// errText is a short text for an error of the ctl, with the pasted values taken
// out, for the admin to read (7.5 step 1).
func errText(err error, fragment []byte) string {
	var ce *CtlError
	if asCtl(err, &ce) {
		return redact(ce.Text, fragment)
	}
	return "the Xray binary could not be run"
}

func asCtl(err error, target **CtlError) bool {
	for err != nil {
		if ce, ok := err.(*CtlError); ok {
			*target = ce
			return true
		}
		u, ok := err.(interface{ Unwrap() error })
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}

// issueText is the text of the first thing xrayschema refused, with no value of the
// fragment: an Issue holds a path and a fixed message.
func issueText(r xrayschema.Result) string {
	var is []xrayschema.Issue
	is = append(is, r.Rejected...)
	is = append(is, r.Warnings...)
	if len(is) == 0 {
		return "refused"
	}
	t := is[0].Path + ": " + is[0].Msg
	return redact(t, nil)
}

// setStatus records a word on a config that may end its hold. A newer verdict on the held
// fragment itself does (hold() sets one after this). A pending status judges nothing, and one
// about the fragment that runs says nothing of the change that waits; an edit ends the hold in
// reconcile.
func (m *Manager) setStatus(id string, kind hubv1.XrayConfigStateKind, err, hash string) {
	m.showStatus(id, kind, err, hash)
	if h := m.holds[id]; h != nil && h.hash == hash && kind != kPending {
		delete(m.holds, id)
	}
}

// showStatus changes what a config shows and leaves its hold alone: for a failure of the
// node itself, which judges no fragment.
func (m *Manager) showStatus(id string, kind hubv1.XrayConfigStateKind, err, hash string) {
	s := &cfgStatus{kind: kind, err: err, hash: hash}
	// The verdict is about the wanted fragment together with its accepted list.
	if c := m.wanted[id]; c != nil && c.hash == hash {
		s.acc = c.acc
	}
	m.status[id] = s
}

// accKey is the accepted_unknown list as one comparable string, in a fixed order.
func accKey(acc []string) string {
	if len(acc) == 0 {
		return ""
	}
	s := append([]string(nil), acc...)
	sort.Strings(s)
	return strings.Join(s, "\x00")
}

// running finds a config in the active slot's running set.
func (m *Manager) running(id string) *runRec {
	for i := range m.st.Running {
		if m.st.Running[i].ID == id {
			return &m.st.Running[i]
		}
	}
	return nil
}

func (m *Manager) dropRunning(id string) {
	out := m.st.Running[:0]
	for _, r := range m.st.Running {
		if r.ID != id {
			out = append(out, r)
		}
	}
	m.st.Running = out
}

func (m *Manager) setFault(f hubv1.NodeFault, on bool) {
	if m.opt.Faults != nil {
		m.opt.Faults.Set(f, on)
	}
}

// settleStates is the one rule for a state that names a running exit, whatever took the exit
// away: applied stands only while a generation of that very fragment runs, and last_good only
// while a generation of the config runs. It sits where the view is built, so that no path has to
// remember it: a failed start, a put back, a switch and an add that could not be tried again each
// could leave an earlier word standing over a dark exit.
func (m *Manager) settleStates() {
	for id, s := range m.status {
		r := m.running(id)
		switch {
		case s.kind == kApplied && (r == nil || r.Hash != s.hash):
			s.kind, s.err = kPending, ""
		case s.kind == kLastGood && r == nil:
			// A held change says so in its own words, which name no previous settings then. It
			// keeps its hold: a stamp would be taken for a verdict.
			if c := m.wanted[id]; c != nil && m.held(c) != nil {
				m.showHeld(c)
			} else {
				s.kind = kRefused
			}
		}
	}
}

// refreshView rebuilds what Heartbeat reports.
func (m *Manager) refreshView() {
	m.settleStates()
	v := &hbView{version: m.version}
	ids := make([]string, 0, len(m.status))
	for id := range m.status {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		s := m.status[id]
		raw, _ := hex.DecodeString(id)
		sum, _ := hex.DecodeString(s.hash)
		x := &hubv1.XrayConfigState{Id: raw, State: s.kind, Error: s.err}
		// A change that waits for the node says so, over what the status says (waiting). The
		// hash goes with it: the panel hides the text of a state about another fragment.
		if c := m.wanted[id]; c != nil {
			if text := m.waiting(c); text != "" {
				x.State, x.Error = kRefused, text
				if m.running(id) != nil {
					x.State = kLastGood
				}
				sum, _ = hex.DecodeString(c.hash)
			}
		}
		if len(sum) == 32 {
			x.FragmentSha256 = sum
		}
		if r := m.running(id); r != nil && (x.State == kApplied || x.State == kLastGood) {
			x.Healthy = m.effectiveHealthy(id)
			if h := m.hl[id]; h != nil {
				x.LatencyMs = h.published
			}
			if h, err := hex.DecodeString(r.Hash); err == nil && len(h) == 32 {
				x.FragmentSha256 = h
			}
		}
		if m.stuck.marked(id) && x.Error == "" {
			x.Error = "stuck"
		}
		v.configs = append(v.configs, x)
	}
	if len(v.configs) > 64 {
		v.configs = v.configs[:64]
	}
	v.locations = m.locationHealth()
	v.upgrade = m.upgradeView()
	m.view.set(v)
}

// effectiveHealthy is what dns and the hub are told: the probes' verdict, unless the
// guard is off, Xray is down or the remote is marked stuck (6.4, 5.5).
func (m *Manager) effectiveHealthy(id string) bool {
	h := m.hl[id]
	// downStartB is a slot that does not start. The other half of xray_down (three ends) is a
	// fault for the hub and withdraws nothing: the slot was started again and serves.
	return h != nil && h.healthy && m.guardOn && m.slotUp && !m.downStartB && !m.stuck.marked(id) &&
		!m.socketsMissing() // defense in depth: no slot is published healthy with the bound off (NX-r3-3)
}

type locAgg struct {
	healthy bool
	prio    uint32
	lat     uint32
	set     bool
}

// locationHealth is the per-location report of 6.4: healthy when one of the configs
// is; its latency the best of the healthy configs of the lowest priority number.
func (m *Manager) locationHealth() []*hubv1.LocationHealth {
	agg := map[uint32]*locAgg{}
	for _, r := range m.st.Running {
		a := agg[r.Location]
		if a == nil {
			a = &locAgg{}
			agg[r.Location] = a
		}
		if !m.effectiveHealthy(r.ID) {
			continue
		}
		lat := uint32(0)
		if h := m.hl[r.ID]; h != nil {
			lat = h.published
		}
		switch {
		case !a.set || r.Priority < a.prio:
			a.healthy, a.set, a.prio, a.lat = true, true, r.Priority, lat
		case r.Priority == a.prio && lat < a.lat:
			a.lat = lat
		}
	}
	// A location whose configs the node has but is not running (a first config it refused, one the
	// crash search took out) is down too: dns treats it as Bypass, and the hub raises location_down
	// only for a location that a Heartbeat reports unhealthy (6.4, 3.2 item 4).
	for _, c := range m.wanted {
		if agg[c.Location] == nil {
			agg[c.Location] = &locAgg{}
		}
	}
	locs := make([]uint32, 0, len(agg))
	for l := range agg {
		locs = append(locs, l)
	}
	sort.Slice(locs, func(i, j int) bool { return locs[i] < locs[j] })
	var out []*hubv1.LocationHealth
	for _, l := range locs {
		if l > 0xFFFF {
			continue
		}
		out = append(out, &hubv1.LocationHealth{Location: l, Healthy: agg[l].healthy, LatencyMs: agg[l].lat})
	}
	return out
}

// publish sends the whole list to dns when it differs from the last one (6.4).
func (m *Manager) publish() {
	if m.opt.Publish == nil {
		return
	}
	m.noteHealthy()
	l := &sock.Locations{Guard: m.guardOn && m.slotUp}
	if m.slotUp && m.guardOn {
		l.Direct = socksAddr(m.st.Slot, DirectPort)
	}
	running := append([]runRec(nil), m.st.Running...)
	sort.Slice(running, func(i, j int) bool { return running[i].ID < running[j].ID })
	for _, r := range running {
		id, _ := hex.DecodeString(r.ID)
		if len(id) != 16 {
			continue
		}
		var lat uint32
		if h := m.hl[r.ID]; h != nil {
			lat = h.published
		}
		l.Configs = append(l.Configs, sock.LocationConfig{
			ID: id, Location: r.Location, Socks: socksAddr(m.st.Slot, r.Port), Exit: exitOf(r.ID, r.Frag),
			Priority: r.Priority, Healthy: m.effectiveHealthy(r.ID), LatencyMS: lat,
		})
	}
	for _, r := range m.st.Retired {
		l.Draining = append(l.Draining, socksAddr(m.st.Slot, r.Rec.Port))
	}
	if d := m.st.Drain; d != nil {
		l.Draining = append(l.Draining, socksAddr(d.Slot, DirectPort))
		for _, r := range d.Running {
			l.Draining = append(l.Draining, socksAddr(d.Slot, r.Port))
		}
	}
	if len(l.Draining) > sock.MaxDraining {
		l.Draining = l.Draining[:sock.MaxDraining]
	}
	b, _ := json.Marshal(l)
	if bytes.Equal(b, m.lastPub) {
		return
	}
	if err := m.opt.Publish(&sock.Msg{Type: sock.TypeLocations, Locations: l}); err != nil {
		return // the message is refused whole; the next change tries again
	}
	m.lastPub = b
}

// location_down alert and the xray_down fault are decided on each tick.
func (m *Manager) tickAlerts() {
	now := m.opt.Now()
	have := map[uint32]bool{}
	for _, lh := range m.locationHealth() {
		have[lh.Location] = true
		if lh.Healthy {
			delete(m.noHealthy, lh.Location)
			m.alerted[lh.Location] = false
			continue
		}
		since, ok := m.noHealthy[lh.Location]
		if !ok {
			m.noHealthy[lh.Location] = now
		} else if now.Sub(since) >= m.t.LocationDown && !m.alerted[lh.Location] {
			m.alerted[lh.Location] = true
			m.opt.Alert.Alert(alert.Alert{Code: "location_down"})
		}
	}
	for l := range m.noHealthy {
		if !have[l] {
			delete(m.noHealthy, l)
			delete(m.alerted, l)
		}
	}
}

// enforceOff looks at both units on every tick while the guard is off and stops any
// that is up. The stop at the moment the guard turned off may have failed (a refused
// stop job, a D-Bus timeout, a missing polkit rule), and a slot that stays up serves
// every local uid with no nft rule in front of it (5.5; B5 r2-8). A failed stop is
// alerted once per stretch.
func (m *Manager) enforceOff(ctx context.Context) {
	m.stopUnits(ctx, "an Xray slot could not be stopped while the guard is off")
}

// stopUnits stops every unit that is up (or restarting) and alerts once per stretch of
// failed stops.
func (m *Manager) stopUnits(ctx context.Context, detail string) {
	failed := false
	for _, slot := range []string{"a", "b"} {
		st, err := m.opt.Units.Status(ctx, slot)
		// A slot whose state cannot be read is stopped anyway (stop is idempotent): skipping
		// it would leave it serving without the nft rule and with no alert (B5 r3-8).
		if err == nil && !st.Active && !st.AutoRestart {
			continue
		}
		if m.opt.Units.Stop(ctx, slot) != nil {
			failed = true
		}
	}
	// A process that could not be stopped runs on unwatched and can end unseen, so the quiet that
	// follows proves nothing against what the search took out last.
	m.searchBlind = m.searchBlind || failed && m.searching()
	if failed && !m.stopFailed && m.opt.Alert != nil {
		m.opt.Alert.Alert(alert.Alert{Code: "xray_slot_stop_failed", Detail: detail})
	}
	m.stopFailed = failed
}
