package xray

// The walk (p4b-proxy 15.6): a manager run by hand, on one goroutine with a set clock, against the
// fake node of walk_fake_test.go. Sequences of events (changes, ends, faults of the host) are played,
// and after every tick the four promises of walk_check_test.go are compared with what the fake
// process really runs, not with what the manager believes.
//
// Three runs: the sequences that a review or a longer walk found; every sequence up to
// walkLength events; and random walks, CTRLZ_WALK_N of them from CTRLZ_WALK_SEED (none unless
// asked for). A failure prints the check, the sequence and the kind of the world; add it to
// walkKnown.

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"math/rand/v2"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// ---- the world ----------------------------------------------------------------------------

type endRec struct {
	at    time.Time
	held  map[string]bool // hosts with a whole route
	trial bool            // it ended in a trial, which answers for it alone
}

// world is everything outside the manager, and what the walk remembers to judge it.
type world struct {
	m      *Manager
	now    time.Time
	layout xrayrun.Layout
	files  *memFiles
	units  map[string]*wunit
	pids   int

	refuse, silent bool // systemd refuses stops; systemctl does not answer

	addrs    []netip.Addr
	alerts   *alert.Memory
	pub      *sock.Locations
	wanted   map[byte]string // config -> wanted host
	sent     map[byte]string // config -> hash of the fragment of the last NodeConfig
	hosts    map[string]string
	stateful bool
	nth      int
	ver      uint64
	midEnd   bool
	// ctlDown: ctrlz-xrayctl does not answer. refuseTest: the binary refuses every test.
	// guardOff: the nftables guard is off. startRefused: the next start job is refused.
	ctlDown, refuseTest, guardOff, startRefused bool
	unseenEnd                                   bool      // an end that the loop has not looked at yet
	writableSince                               time.Time // since when the files and systemd work
	unsaved                                     bool      // a removal that a full disk kept out of state.json
	die                                         int       // the manager dies after this many more effects (effect), 0 for never
	dead                                        bool
	// broken: no start of either slot works until it is cleared. offSent: an exit was taken away
	// inside a wait of the loop. idleEnd counts down to the end of the new slot of a rebuild.
	broken, midOff, offSent bool
	idleEnd                 int
	fill                    int       // the disk fills after this many more effects, 0 for never
	born                    time.Time // when the agent was last started: it knows no exit's health yet
	// failStarts is how many starts have failed, and silentEnds the ends there were when systemctl
	// fell silent: the agent reads a later one only when it answers again.
	failStarts, silentEnds int
	jobs                   []func()

	// what the checks remember. A blamed exit stays blamed over a restart of the agent: the
	// mark is on disk.
	prevHost, offHost map[byte]string // the fragment before the last edit, and at the last disable
	// blamed is the fragment of a config that ended a trial or the new slot of a rebuild: nothing
	// may run it again until the config has another one.
	blamed map[byte]string
	// endsDrain is the draining process that held a stateful exit when it was taken away.
	endsDrain         map[byte]*wproc
	acts              int // the agent's starts and live adds
	blamedAct         map[byte]int
	stopAlerts        map[byte]int   // how often a refused stop had been said when the config was taken away
	brokenAt          time.Time      // the last time that no start worked
	drainAt           map[string]int // address under draining in the last list -> its process
	hungAt, refusedAt time.Time
	clearedAt         time.Time // the last time that one fault of the host ended

	removed   map[byte]time.Time
	askedAt   map[byte]time.Time
	suspectOf map[byte]bool
	outNow    map[byte]bool
	outAt     map[byte]time.Time // when the search took a config out of the process
	judged    map[string]bool    // hosts that a mark or a search named
	goodSeen  map[byte]string
	badSince  time.Time
	shutAt    time.Time // the last look that found the gate shut
	wellSince time.Time
	working   map[byte]string // the exit of a config that works and that nothing has judged
	marks     map[string]string
	everMark  map[string]bool // every mark that was judged once
	ends      []endRec
	cutsBase  int
	prev      *prevLook
	darkSince map[byte]time.Time
	alertAt   time.Time
	alertN    int
	suspects  int
	endsSeen  int
	tickAt    time.Time
	downSince time.Time
	pace      time.Duration // the last wait between two ticks
	fail      string
	// marked: the count of ends at the last look at the marks. One tick can hold several ends.
	marked int
	// blind: good exits that the agent saw down, so an edit could take their place unanswered.
	blind map[string]bool
	// owed: the configs whose good fragment was owed since cutsBase (check Cuts).
	owed map[string]bool
	// stateRefused: the last write of state.json was refused. staleState: an agent was started
	// from such a file, and has not heard the panel yet.
	stateRefused, staleState bool
	// cut: the node's own path is down, so no probe passes; deaf: exits that stopped answering,
	// with since when. backAt is when the path came back.
	cut           bool
	cutAt, backAt time.Time
	deaf          map[string]time.Time
	testOff       bool // config 1 is disabled at the next test that a change of the set makes
	// silentAt and silentActs mark a test inside a change of the set that got no answer.
	silentAt   time.Time
	silentActs int
	// takes counts the configs that a search took out; lastOut is the one it took out last, and
	// cleanSearch says that nothing has happened since that may keep it from being named.
	takes       int
	lastOut     searchRec
	cleanSearch bool
	oldSince    map[string]time.Time // inbound of an older generation in the process -> since when
	proven      map[string]bool      // hosts that a quiet hour has called good
	lastRan     map[byte]string      // the last exit that ran for a config
}

// up reports an exit that a probe passes now.
func (w *world) up(host string) bool {
	_, deaf := w.deaf[host]
	return answers(host) && !w.cut && !deaf
}

// seenDown reports an exit that has failed its probes long enough for the agent to know it is
// down (three of them, 10 s apart): an edit may then take its place with no answer.
func (w *world) seenDown(host string) bool {
	const long = 25 * time.Second
	at, deaf := w.deaf[host]
	return deaf && w.now.Sub(at) >= long || w.cut && w.now.Sub(w.cutAt) >= long
}

type prevLook struct {
	slot    string
	pid     int
	guard   bool
	healthy map[byte]bool
	host    map[byte]string
}

var wt0 = time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

// walkTiming keeps the proportions of the real timing with a short quiet hour.
func walkTiming() Timing {
	return Timing{Tick: time.Second, TrialWait: 5 * time.Second, Drain: 60 * time.Second, ProbeEvery: 10 * time.Second,
		HangEvery: 10 * time.Second, QuietHour: 300 * time.Second, SwitchWait: 10 * time.Second, StartWait: 5 * time.Second,
		CandidateEvery: time.Hour, SocketEvery: 5 * time.Second, ResolveEvery: time.Hour, NoSearch: time.Hour,
		LocationDown: time.Hour, RetryEvery: 60 * time.Second, RemoveBy: 60 * time.Second}
}

// frag is the fragment of a host. In a stateful world configs 1 and 3 are stateful; config 2
// stays stateless, so both ways a set can change run side by side.
func (w *world) frag(n byte, host string) string {
	if w.stateful && n != 2 {
		return statefulFrag(host)
	}
	return vless(host)
}

func (w *world) opts() Options {
	return Options{Layout: w.layout, StateDir: filepath.FromSlash("/walk/state"), Ctl: w, Units: w, Prober: w, Guard: w,
		Faults: agent.NewFaults(), Publish: w.publish, Alert: w.alerts, Sockets: w, Unbound: "127.0.0.10:5300",
		NodeAddrs: func() []netip.Addr { return w.addrs }, BootID: func() string { return "boot" }, Timing: walkTiming(),
		Now: func() time.Time { return w.now }}
}

// manager is a new agent on the same node, as far as Run gets before recover.
func (w *world) manager() {
	w.m = New(w.opts())
	w.m.files = w.files
	w.m.nap = func(d time.Duration) {
		switch {
		case w.midEnd:
			w.midEnd = false
			w.advance(d / 2)
			w.end(w.m.st.Slot, "signal", 9)
			w.advance(d - d/2)
		case w.midOff && w.wanted[1] != "":
			w.midOff = false
			w.advance(d / 2)
			w.disable(1)
			w.offSent = true
			w.advance(d - d/2)
		default:
			w.advance(d)
		}
		w.crossWired()
	}
	w.m.spawn = func(f func()) { w.jobs = append(w.jobs, f) }
	w.jobs = nil
	m := w.m
	m.loadState()
	m.lastQuiet = w.now
	m.guardOn = !w.guardOff
	m.guardNow.Store(!w.guardOff)
	m.stuck.countOK.Store(true)
}

// newWorld is two working exits, each with its good file, in a slot started from its file.
func newWorld(stateful, full bool) *world {
	w := &world{now: wt0, units: map[string]*wunit{"a": {}, "b": {}}, alerts: &alert.Memory{}, stateful: stateful,
		wanted: map[byte]string{}, sent: map[byte]string{}, hosts: map[string]string{}, marks: map[string]string{}, everMark: map[string]bool{},
		removed: map[byte]time.Time{}, askedAt: map[byte]time.Time{}, suspectOf: map[byte]bool{}, outNow: map[byte]bool{}, outAt: map[byte]time.Time{},
		judged: map[string]bool{}, goodSeen: map[byte]string{}, working: map[byte]string{}, darkSince: map[byte]time.Time{}, wellSince: wt0,
		writableSince: wt0, prevHost: map[byte]string{}, offHost: map[byte]string{}, blamed: map[byte]string{},
		endsDrain: map[byte]*wproc{}, stopAlerts: map[byte]int{}, blamedAct: map[byte]int{}, drainAt: map[string]int{}, owed: map[string]bool{}, blind: map[string]bool{},
		deaf: map[string]time.Time{}, oldSince: map[string]time.Time{}, proven: map[string]bool{}, lastRan: map[byte]string{}}
	w.layout = xrayrun.Layout{Etc: filepath.FromSlash("/walk/etc"), Lib: filepath.FromSlash("/walk/lib"), Run: filepath.FromSlash("/walk/run")}
	w.files = &memFiles{w: w, files: map[string][]byte{}, mod: map[string]time.Time{}, full: full}
	w.files.files[w.layout.Allow()] = []byte("v26.11.9\n")
	w.manager()
	ctx := context.Background()
	w.want(1, "198.51.100.1")
	w.want(2, "198.51.100.2")
	m := w.m
	m.version, m.st.Version = "v26.11.9", "v26.11.9"
	w.config()
	m.mu.Lock()
	cs := m.snap.configs
	m.mu.Unlock()
	for i, c := range cs {
		tbl, _ := m.table()
		res := tbl.Check(c.Fragment, c.Accepted)
		r := runRec{ID: c.hex, Gen: 1, Port: FirstPort + i, Outs: 1, Hash: c.hash, Frag: res.Normalized, Location: c.Location,
			Priority: 1, Stateful: tbl.Stateful(c.Fragment), Accepted: c.Accepted}
		m.st.Running = append(m.st.Running, r)
		m.st.Gens[c.hex] = 1
		m.writeGood(r)
	}
	m.cur = m.snap
	_ = m.writeActive()
	_ = w.Start(ctx, "a")
	m.slotUp = true
	m.rewatch(ctx)
	m.st.BaseSig = m.baseSignature()
	m.step(ctx)
	w.settle(3)
	return w
}

func (w *world) want(n byte, host string) {
	if old := w.wanted[n]; old != "" && old != host {
		w.prevHost[n] = old
	}
	if w.blamed[n] != host {
		delete(w.blamed, n) // another fragment ends the mark
	}
	w.wanted[n] = host
	delete(w.removed, n)
	w.askedAt[n] = w.now
}

// config sends what is wanted as a NodeConfig.
func (w *world) config() {
	nc := &hubv1.NodeConfig{}
	w.ver++
	nc.Version = w.ver
	ids := make([]int, 0, 4)
	for n := range w.wanted {
		ids = append(ids, int(n))
	}
	sort.Ints(ids)
	for _, n := range ids {
		f := w.frag(byte(n), w.wanted[byte(n)])
		var acc []string
		if strings.Contains(f, "bogusKey") {
			acc = []string{bogusPath}
		}
		nc.XrayConfigs = append(nc.XrayConfigs, xc(byte(n), uint32(n), 1, f, acc...))
	}
	w.m.Config(nc)
	w.m.mu.Lock()
	for _, c := range w.m.snap.configs {
		w.hosts[c.hash] = w.wanted[c.ID[0]]
		w.sent[c.ID[0]] = c.hash
	}
	w.m.mu.Unlock()
}

// running is the host that the active process really serves config n with, "" when none.
func (w *world) running(n byte) string {
	p := w.units[w.m.st.Slot].proc
	r := w.m.running(hexID(n))
	if p == nil || r == nil {
		return ""
	}
	in, host, _ := p.atPort(r.Port)
	if in != inTag(r.ID, r.Gen) {
		return ""
	}
	return host
}

// goodHost is the exit of the good settings of a config, "" when it has none. A file that only
// keeps an exit for later (no quiet hour called it good) is none.
func (w *world) goodHost(n byte) string {
	g, ok := w.m.readGood(hexID(n))
	if !ok || g.Unproven {
		return ""
	}
	return w.hosts[g.Hash]
}

func (w *world) failf(f string, a ...any) {
	if w.fail == "" {
		w.fail = fmt.Sprintf(f, a...)
	}
}

// ---- events -----------------------------------------------------------------------------------

type walkEvent byte

const (
	evGood  walkEvent = iota // a new exit for config 1 that answers
	evBad                    // one that does not
	evNew                    // config 3 is added
	evOff                    // config 1 is disabled
	evEnd                    // the process ends
	evThree                  // three ends, 4 s apart
	evFail                   // the next start fails
	evBlock                  // the slot files cannot be written (in a full world, nothing can)
	evFree
	evRefuse // systemd refuses stops
	evAccept
	evSilent // systemctl does not answer
	evBack
	evQuiet   // six minutes pass
	evRebuild // a node address changes, so the idle slot is rebuilt
	evHang    // the process answers nothing for 40 s
	evStopped // the unit is stopped by a late job or by hand
	evCtlDown // ctrlz-xrayctl does not answer
	evCtlUp
	evTestRefuse // the binary refuses every -test
	evTestAccept
	evGuardOff // the nftables guard is off
	evGuardOn
	evCrasher     // a new exit for config 1 that answers, and whose own config ends Xray
	evThreeUnseen // two ends the loop sees, and a third that the next change meets first

	// The rest are for the random walks and walkKnown.
	evAgent  // the agent is started again, and the panel sends its config
	evAlone  // the agent is started again, and the panel is not heard yet
	evMidEnd // the process ends in the next wait of the loop
	evMute   // the API of the process stops answering
	evHear
	evDie          // the agent is stopped in the middle of what it does next, and started again
	evFill         // the disk fills in the middle of what the agent does next
	evBlip         // one write is refused, and the one after it works
	evImport       // config 4 is added
	evStartRefused // the next start job of the agent is refused
	evBroken       // no start works, for some two minutes and more
	evWorks
	evEdit2     // a new exit for config 2 that does not answer
	evEdit3     // a new exit for config 3 that answers
	evBad3      // one that does not
	evRevert    // config 1 goes back to the fragment it had before
	evOn        // config 1 is enabled again with the fragment it had
	evOff3      // config 3 is disabled
	evIdleEnd   // the new slot of the next rebuild ends before the switch
	evTrialEnd  // a new exit for config 1 whose own config ends Xray inside the trial
	evMidOff    // config 1 is disabled inside the next wait of the loop
	evEndUnseen // the process ends and the next event meets it before a tick
	evHeal      // the process that answered nothing answers again
	evLateNew   // a drain's time is up, and config 3 is added before a tick says so
	evEdit2Good // a new exit for config 2 that answers
	evNewEnds   // config 3 is added with an exit that answers, and whose own config ends Xray
	evCut       // the node's own path is cut: no probe passes
	evUncut
	evDrop        // the exit of config 1 stops answering
	evHangDeaf    // the process hangs and does not leave at SIGTERM: the stop outlasts the runner
	evThreeHangs  // three such hangs, one after another
	evTestOff     // config 1 is disabled at the next test that a change of the set makes
	evThreeUnread // three ends that the loop sees only after systemd has the process back
	evCount
)

// evBounded is the alphabet of the bounded walk.
const evBounded = evAgent

var evNames = [...]string{"edit answers", "edit silent", "new exit", "disable", "end", "three ends", "failed start", "file blocked",
	"file free", "stop refused", "stop accepted", "systemctl silent", "systemctl back", "quiet hour", "rebuild", "hang", "unit stopped",
	"ctl down", "ctl up", "test refuses", "test accepts", "guard off", "guard on", "edit ends Xray", "third end unseen",
	"agent restart", "agent restart alone", "end in a wait", "api silent", "api back", "agent dies", "disk fills soon", "one write refused",
	"exit 4 added", "start refused", "start keeps failing", "start works again", "edit 2 silent", "edit 3 answers",
	"edit 3 silent", "revert", "enable", "disable 3", "new slot ends", "edit ends Xray in trial", "disable in a wait",
	"end unseen", "hung answers again", "drain over, new exit", "edit 2 answers", "new exit ends Xray", "node path cut",
	"node path back", "exit stops answering", "hang, stop times out", "three hangs", "disable at a restore test",
	"three ends unread"}

func (e walkEvent) String() string { return evNames[e] }

func (w *world) can(e walkEvent) bool {
	p := w.units[w.m.st.Slot].proc
	switch e {
	case evNew:
		return w.wanted[3] == ""
	case evOff:
		return w.wanted[1] != ""
	case evBlock:
		return !w.files.block
	case evFree:
		return w.files.block
	case evRefuse:
		return !w.refuse
	case evAccept:
		return w.refuse
	case evSilent:
		return !w.silent
	case evBack:
		return w.silent
	case evAgent, evAlone, evDie:
		return !w.knownLimit() && w.die == 0
	case evBlip:
		return !w.files.block && w.files.blip == 0 && w.fill == 0
	case evFill:
		// Only where state.json can still be written: with all of the disk full in the middle
		// of a change, a restart of the agent finds a record that is behind its own file.
		return !w.files.full && !w.files.block && w.fill == 0
	case evCtlDown:
		return !w.ctlDown
	case evCtlUp:
		return w.ctlDown
	case evTestRefuse:
		return !w.refuseTest
	case evTestAccept:
		return w.refuseTest
	case evGuardOff:
		return !w.guardOff
	case evGuardOn:
		return w.guardOff
	case evImport:
		return w.wanted[4] == ""
	case evStartRefused:
		return !w.startRefused
	case evBroken:
		return p != nil && !w.broken
	case evWorks:
		return w.broken
	case evEdit3, evBad3, evOff3:
		return w.wanted[3] != ""
	case evRevert:
		return w.wanted[1] != "" && w.prevHost[1] != ""
	case evOn:
		return w.wanted[1] == "" && w.offHost[1] != ""
	case evIdleEnd:
		return w.idleEnd == 0
	case evMidOff:
		return w.wanted[1] != "" && !w.midOff
	case evHeal:
		return p != nil && p.hung && !p.deafStop
	case evNewEnds:
		return w.wanted[3] == ""
	case evCut:
		return !w.cut
	case evUncut:
		return w.cut
	case evDrop:
		return w.running(1) != "" && w.up(w.running(1))
	case evHangDeaf, evThreeHangs:
		return p != nil && !p.hung
	case evThreeUnread:
		return p != nil
	case evTestOff:
		return w.wanted[1] != "" && !w.testOff
	case evLateNew:
		return w.wanted[3] == "" && len(w.m.st.Retired) > 0
	case evEnd, evThree, evThreeUnseen, evEndUnseen, evFail, evHang, evStopped:
		return p != nil
	case evMute:
		return p != nil && !p.mute
	case evHear:
		return p != nil && p.mute
	}
	return true
}

// knownLimit is left out of the walk: an agent that starts again cannot know of a removal that a
// full disk kept out of state.json, and may show the removed exit, enabled again, as last_good
// while it is dark.
func (w *world) knownLimit() bool { return w.unsaved }

// hostWell is a host that can write its files and reach systemd.
func (w *world) hostWell() bool { return !w.files.block && !w.refuse && !w.silent }

// well is a host without a fault that stops what goes in or out.
func (w *world) well() bool { return w.hostWell() && !w.ctlDown && !w.guardOff && !w.broken }

// edit gives a config a new exit, whose last byte is base plus the walk's count.
func (w *world) edit(n byte, base int) {
	w.nth++
	w.change(n, "198.51.100."+strconv.Itoa(base+w.nth))
}

// change sends another fragment for a config.
func (w *world) change(n byte, host string) {
	// An exit that is known to be down may be replaced by an edit that does not answer.
	if h := w.working[n]; h != "" && w.seenDown(h) {
		delete(w.working, n)
	}
	if g := w.goodHost(n); g != "" && w.seenDown(g) {
		w.blind[g] = true
	}
	// A failed start puts the good set back and judges nothing. An edit that arrives before the
	// one it replaced was tried again ends the wish for that one: nothing is owed to it.
	if r := w.m.running(hexID(n)); r != nil && w.hosts[r.Hash] == w.goodHost(n) && w.hosts[r.Hash] != w.working[n] {
		delete(w.working, n)
	}
	// A failed start drops a config with no good file, and nothing of it runs: an edit that
	// arrives before it is back is a first add.
	if _, ok := w.m.readGood(hexID(n)); !ok && w.failStarts > 0 && w.m.running(hexID(n)) == nil {
		delete(w.working, n)
	}
	w.want(n, host)
	w.config()
	w.step()
}

// disable takes a config away, as far as the NodeConfig: the loop has not looked at it yet.
func (w *world) disable(n byte) {
	w.unsaved = w.unsaved || w.files.block && w.files.full
	w.removed[n], w.offHost[n] = w.now, w.wanted[n]
	delete(w.wanted, n)
	delete(w.sent, n)
	delete(w.working, n)
	delete(w.goodSeen, n)
	delete(w.outNow, n)
	delete(w.darkSince, n)
	delete(w.blamed, n)
	delete(w.endsDrain, n)
	w.stopAlerts[n] = w.alerts.Count("xray_slot_stop_failed")
	// Only a drain that was made with it: one that an earlier removal left behind holds no more
	// than the idle session, which may wait for the drain's end (7.5, removed or disabled).
	if d := w.m.st.Drain; d != nil && w.stateful && n != 2 && slices.ContainsFunc(d.Running, func(r runRec) bool { return r.ID == hexID(n) }) {
		if q := w.units[d.Slot].proc; q != nil {
			for tag := range q.outs {
				if tagID(tag) == n {
					w.endsDrain[n] = q
				}
			}
		}
	}
	w.config()
}

// guard turns the nftables guard as the watcher and the loop do it.
func (w *world) guard(on bool) {
	ctx := context.Background()
	w.guardOff = !on
	w.m.guardNow.Store(on)
	w.alive(func() {
		if !on {
			w.m.stopSlots(ctx)
			w.m.cut.Store(true)
		}
		w.m.syncGuard(ctx)
	})
	w.step()
}

func (w *world) do(e walkEvent) {
	wasWell, wasWritable := w.well(), w.hostWell()
	// Only ends, starts that fail and the quiet hour leave a search able to name its cause.
	if e != evQuiet && e != evFail && e != evEnd && e != evThree {
		w.cleanSearch = false
	}
	switch e {
	case evEdit2Good:
		w.edit(2, 10)
	case evNewEnds:
		w.nth++
		w.want(3, "198.51.100."+strconv.Itoa(60+w.nth%40))
		w.config()
		w.step()
	case evCut:
		w.cut, w.cutAt = true, w.now
	case evUncut:
		w.cut, w.backAt = false, w.now
		w.settle(12) // each exit has had its probe again
	case evDrop:
		w.deaf[w.running(1)] = w.now
	case evHangDeaf:
		w.hangDeaf()
		w.coarse(18, 10*time.Second)
	case evThreeHangs:
		w.three(func() {
			if p := w.units[w.m.st.Slot].proc; p != nil && !p.hung {
				w.hangDeaf()
			}
			w.coarse(18, 10*time.Second) // three greetings, the stop, TimeoutStopSec and the start
		})
	case evTestOff:
		w.testOff = true
	case evThreeUnread:
		w.three(func() {
			w.end(w.m.st.Slot, "signal", 9)
			w.advance(3 * time.Second)
			w.settle(4)
		})
	case evGood:
		w.edit(1, 10)
	case evBad:
		w.edit(1, 130)
	case evCrasher:
		w.edit(1, 60)
	case evEdit2:
		w.edit(2, 130)
	case evEdit3:
		w.edit(3, 10)
	case evBad3:
		w.edit(3, 130)
	case evTrialEnd:
		w.nth++
		w.change(1, "198.51.100."+strconv.Itoa(100+w.nth%28))
	case evRevert:
		w.change(1, w.prevHost[1])
	case evOn:
		w.change(1, w.offHost[1])
	case evOff3:
		w.disable(3)
		w.step()
	case evMidOff:
		w.midOff = true
	case evIdleEnd:
		w.idleEnd = 2
	case evHeal:
		w.units[w.m.st.Slot].proc.hung = false
		w.shutAt = w.now // the probes need their turn again
	case evBroken:
		w.failStarts++
		w.broken, w.badSince = true, w.now
		w.end(w.m.st.Slot, "exit-code", 255)
		w.settle(105)
	case evWorks:
		w.broken, w.brokenAt = false, w.now
	case evEndUnseen:
		// Some way into the hour: the walk sees a cause named too early only by the age of this end.
		w.settle(40)
		w.end(w.m.st.Slot, "signal", 9)
		w.advance(time.Second)
		w.unseenEnd = true
	case evLateNew:
		until := w.m.st.Retired[0].Until
		w.now = maxTime(w.now, time.Unix(0, until).UTC().Add(time.Second))
		w.want(3, "198.51.100.3")
		w.config()
		w.step()
	case evImport:
		w.want(4, "198.51.100.4")
		w.config()
		w.step()
	case evCtlDown, evCtlUp:
		w.ctlDown = e == evCtlDown
	case evTestRefuse, evTestAccept:
		w.refuseTest = e == evTestRefuse
	case evStartRefused:
		w.startRefused = true
	case evGuardOff, evGuardOn:
		w.guard(e == evGuardOn)
	case evThreeUnseen:
		for range 2 {
			w.end(w.m.st.Slot, "signal", 9)
			w.settle(4)
		}
		w.end(w.m.st.Slot, "signal", 9)
		w.advance(3 * time.Second) // systemd has it back, and the loop has not looked
		w.unseenEnd = true
	case evNew:
		w.want(3, "198.51.100.3")
		w.config()
		w.step()
	case evOff:
		w.disable(1)
		w.step()
	case evEnd:
		w.end(w.m.st.Slot, "signal", 9)
	case evThree:
		w.three(func() {
			w.end(w.m.st.Slot, "signal", 9)
			w.settle(4)
		})
	case evFail:
		w.failStarts++
		w.units[w.m.st.Slot].fails = 1
		w.end(w.m.st.Slot, "exit-code", 255)
	case evBlock:
		w.files.block = true
	case evFree:
		w.files.block = false
	case evRefuse:
		w.refuse, w.refusedAt = true, w.now
	case evAccept:
		w.refuse = false
	case evSilent:
		w.silent, w.silentEnds = true, len(w.ends)
	case evBack:
		w.silent = false
	case evQuiet:
		w.coarse(12, 30*time.Second)
	case evRebuild:
		w.nth++
		// Not a documentation range that nets.NonPublic holds: that one is merged away and the
		// base would not change.
		w.addrs = []netip.Addr{netip.AddrFrom4([4]byte{203, 0, 114, byte(w.nth)})}
		w.config()
		w.step()
	case evHang:
		if p := w.units[w.m.st.Slot].proc; !p.hung {
			p.hung, w.hungAt = true, w.now
		}
		w.coarse(4, 10*time.Second)
	case evStopped:
		u := w.units[w.m.st.Slot]
		u.active, u.window, u.pid, u.proc, u.result, u.exit = false, false, 0, nil, "success", 0
	case evAgent, evAlone:
		w.restart(e == evAgent)
	case evDie:
		w.nth++
		w.die = 1 + w.nth%7 // a different place each time, the same in every run
		w.rebase()
	case evFill:
		w.nth++
		w.fill = 1 + w.nth%5
	case evBlip:
		w.files.blip = 1
	case evMidEnd:
		w.midEnd = true
	case evMute:
		w.units[w.m.st.Slot].proc.mute = true
	case evHear:
		w.units[w.m.st.Slot].proc.mute = false
	}
	switch e {
	case evEnd, evThree, evThreeUnseen, evFail, evHang, evRebuild, evMidEnd, evAgent, evAlone, evMute, evDie, evGuardOff, evGuardOn, evCrasher,
		evBroken, evWorks, evTrialEnd, evEndUnseen, evHeal, evIdleEnd, evNewEnds, evHangDeaf, evThreeHangs, evThreeUnread:
		w.rebase() // these may take a restart of their own
	}
	if wasWell && !w.well() && w.now.Sub(w.wellSince) > 15*time.Second { // the agent looks every 10 s
		w.badSince = w.now
	}
	if !wasWell && w.well() {
		w.wellSince = w.now
		w.rebase()
	}
	if !wasWritable && w.hostWell() {
		w.writableSince = w.now
	}
	switch e {
	case evFree, evAccept, evBack, evCtlUp, evTestAccept, evGuardOn, evWorks:
		w.clearedAt = w.now
	}
	if e != evThreeUnseen && e != evEndUnseen { // the next event is to meet the end before the loop does
		w.settle(5)
	}
}

// restart is a new agent on the same node. Where the panel is heard, it sends its config again.
func (w *world) restart(heard bool) {
	w.manager()
	// A new agent has no probe results, so no health to lose. The process runs on, though, and
	// every location withdrawn under it is a disturbance all the same.
	w.born = w.now
	// The old agent may have been stopped between the temporary file of a write and its rename.
	if b, err := w.files.read(w.layout.SlotJSON(w.m.st.Slot)); err == nil {
		w.files.files[filepath.Join(filepath.Dir(w.layout.SlotJSON(w.m.st.Slot)), ".tmp-cut")] = slices.Clone(b)
	}
	if w.prev != nil {
		clear(w.prev.healthy)
	}
	clear(w.darkSince) // and its turn for what waits starts again
	// A mark that a full disk kept in state.json after it was cleared comes back: it is old
	// news, not one that is made now.
	for id, h := range w.m.st.Crashed {
		if w.everMark[id+h] {
			w.marks[id] = h
		}
	}
	ctx := context.Background()
	w.alive(func() { w.m.recover(ctx) })
	w.step()
	w.staleState = w.stateRefused && !heard
	if heard {
		w.config()
		w.step()
	}
}

// alive runs a part of the manager's work, and starts the agent again when it died in it.
func (w *world) alive(work func()) {
	defer func() {
		r := recover()
		if r == nil {
			return
		}
		if _, died := r.(agentDied); !died {
			panic(r)
		}
		w.dead = false
		w.cleanSearch = false
		w.rebase()
		w.restart(true)
	}()
	work()
}

// step is the loop woken: the wake-up that brought it here is used up, as in Run, or a second
// pass would follow every change and hide one that nothing else takes up.
func (w *world) step() {
	select {
	case <-w.m.wake:
	default:
	}
	w.alive(func() { w.m.step(context.Background()) })
}

// hangDeaf makes the active process hang so that it does not leave at SIGTERM either.
func (w *world) hangDeaf() {
	p := w.units[w.m.st.Slot].proc
	p.hung, p.deafStop, w.hungAt = true, true, w.now
}

// three is the crash loop of promise 4: on a well host, an edit that ran in three ends and is not
// the good one must not run afterwards, and three ends with nothing of that kind take a config out.
func (w *world) three(end func()) {
	s := w.m.searching()
	may := !s && !w.now.Before(w.m.noSearchTil) && len(w.m.st.Running) > 0
	takes := w.takes
	// Every exit that runs and is not the good one, also one that has none yet.
	ran, good := map[byte]string{}, map[byte]string{}
	for n := range w.wanted {
		if h := w.running(n); h != "" && h != w.goodHost(n) {
			ran[n], good[n] = h, w.goodHost(n)
		}
	}
	well, born := w.well() && w.fill == 0 && w.files.blip == 0, w.born
	marks, ends, wanted := maps.Clone(w.m.st.Crashed), w.outside(), maps.Clone(w.wanted)
	for range 3 {
		end()
	}
	// An agent that starts again in between forgets the count, so nothing is owed for these.
	// Nor for a hung process that a rebuild left behind before it could be an end.
	if !well || !w.well() || s || w.born != born || w.outside()-ends < 3 || w.fail != "" {
		return
	}
	if len(ran) == 0 {
		w.settle(12)
		// A config that was added in between has no good settings, and is put back: a new mark.
		// One that was disabled in between takes its mark with it.
		if may && w.takes == takes && maps.Equal(marks, w.m.st.Crashed) && maps.Equal(wanted, w.wanted) && w.well() && w.born == born && w.fail == "" {
			w.failf("NoSearch: three ends with nothing to put back took no config out")
		}
		return
	}
	w.settle(12)
	for _, n := range slices.Sorted(maps.Keys(ran)) {
		h, r := ran[n], w.m.running(hexID(n))
		if w.goodHost(n) == h {
			continue // a quiet hour in between has called it good
		}
		// What differs from its good settings is put back, and is no matter for a search.
		if w.wanted[n] != "" && w.m.inSearch(hexID(n)) {
			w.failf("PutBack: three ends held %s for config %d, the good one is %q, and a search took it out", h, n, good[n])
		}
		// A binary that refuses the good one leaves the exit out.
		gone := r == nil && good[n] != "" && !w.refuseTest
		if w.wanted[n] != "" && (gone || r != nil && w.hosts[r.Hash] == h || w.running(n) == h) {
			w.failf("PutBack: three ends held %s for config %d, the good one is %q, and %q runs", h, n, good[n], w.running(n))
		}
	}
}

func (w *world) cuts() int { return w.units["a"].stops + w.units["b"].stops }

// outside counts the ends outside a trial: those that count towards a third one.
func (w *world) outside() (n int) {
	for _, e := range w.ends {
		if !e.trial {
			n++
		}
	}
	return
}

// rebase starts the count of the check Cuts again. Each good fragment that is owed from here on
// comes back with a restart of its own.
func (w *world) rebase() {
	w.cutsBase = w.cuts()
	clear(w.owed)
	w.noteOwed()
}

func (w *world) noteOwed() {
	for id := range w.m.st.Restore {
		w.owed[id] = true
	}
}

// settle is what the loop does in n seconds: a tick each, the steps it asked for and its probes.
func (w *world) settle(n int) { w.coarse(n, time.Second) }

func (w *world) coarse(n int, d time.Duration) {
	for range n {
		if w.fail != "" {
			return
		}
		w.pace, w.unseenEnd = d, false
		if w.cut || len(w.deaf) > 0 {
			w.cleanSearch = false
		}
		w.advance(d)
		w.tickAt = w.now
		w.alive(func() { w.m.tick(context.Background()) })
		w.drain()
		for range 4 {
			select {
			case <-w.m.wake:
				w.step()
				w.drain()
				continue
			default:
			}
			break
		}
		w.check()
	}
}

// drain runs the probes that were launched, and gives their results in one order.
func (w *world) drain() {
	n := len(w.jobs)
	if n == 0 {
		return
	}
	jobs := w.jobs
	w.jobs = nil
	for _, f := range jobs {
		f()
	}
	var rs []probeResult
	for range n {
		rs = append(rs, <-w.m.probeCh)
	}
	sort.Slice(rs, func(i, j int) bool { return rs[i].id < rs[j].id })
	for _, r := range rs {
		w.alive(func() { w.m.onProbe(r) })
	}
	w.alive(func() {
		w.m.refreshView()
		w.m.publish()
	})
}

// ---- the runs -------------------------------------------------------------------------------

type walkCase struct {
	stateful, full bool
	seq            []walkEvent
}

func (c walkCase) String() string {
	var s []string
	for _, e := range c.seq {
		s = append(s, e.String())
	}
	return fmt.Sprintf("stateful=%v full=%v: %s", c.stateful, c.full, strings.Join(s, " | "))
}

// run plays one sequence. An event that cannot happen in the world it meets is skipped.
func (c walkCase) run() (failure string) {
	defer func() {
		if r := recover(); r != nil {
			buf := make([]byte, 4000)
			failure = fmt.Sprintf("Panic: %v\n%s", r, buf[:runtime.Stack(buf, false)])
		}
	}()
	w := newWorld(c.stateful, c.full)
	for _, e := range c.seq {
		if !w.can(e) {
			continue
		}
		w.do(e)
		if w.fail != "" {
			return w.fail
		}
	}
	w.finish()
	return w.fail
}

// worth drops a sequence that says what another one says: two host faults in the other order, a
// fault that ends at once, and a last event that only makes the host well, as finish does.
func worth(seq []walkEvent, last bool) bool {
	host := func(e walkEvent) bool { return e >= evBlock && e <= evBack }
	n := len(seq)
	e := seq[n-1]
	if last && (e == evFree || e == evAccept || e == evBack || e == evCtlUp || e == evTestAccept || e == evGuardOn) {
		return false
	}
	return n < 2 || !host(seq[n-2]) || !host(e) || e > seq[n-2]+1 || e > seq[n-2] && (e-evBlock)%2 == 0
}

// validSeq reports whether the last event can happen, by the toggles alone.
func validSeq(seq []walkEvent) bool {
	var block, refuse, silent, added, off, ctl, test, guard bool
	for _, e := range seq {
		switch e {
		case evCtlDown, evCtlUp:
			if ctl == (e == evCtlDown) {
				return false
			}
			ctl = !ctl
		case evTestRefuse, evTestAccept:
			if test == (e == evTestRefuse) {
				return false
			}
			test = !test
		case evGuardOff, evGuardOn:
			if guard == (e == evGuardOff) {
				return false
			}
			guard = !guard
		case evBlock, evFree:
			if block == (e == evBlock) {
				return false
			}
			block = !block
		case evRefuse, evAccept:
			if refuse == (e == evRefuse) {
				return false
			}
			refuse = !refuse
		case evSilent, evBack:
			if silent == (e == evSilent) {
				return false
			}
			silent = !silent
		case evNew:
			if added {
				return false
			}
			added = true
		case evOff:
			if off {
				return false
			}
			off = true
		case evGood, evBad, evCrasher:
			off = false
		}
	}
	return true
}

// checkName is the promise check that a failure names.
func checkName(f string) string { n, _, _ := strings.Cut(f, ":"); return n }

// shrink drops events while the same check still fails.
func shrink(c walkCase, f string) (walkCase, string) {
	for again := true; again; {
		again = false
		for i := 0; i < len(c.seq); i++ {
			d := c
			d.seq = slices.Delete(slices.Clone(c.seq), i, i+1)
			if g := d.run(); g != "" && checkName(g) == checkName(f) {
				c, f, again = d, g, true
				break
			}
		}
	}
	return c, f
}

// runCases plays the cases of gen on every processor, and gathers the failures by check. It stops
// taking cases after the first failure.
func runCases(gen func(yield func(walkCase) bool)) (n int, fails map[string][]string) {
	// A world is small and short-lived, and one collection every 4 MB would cost most of the time.
	defer debug.SetGCPercent(debug.SetGCPercent(800))
	ch := make(chan walkCase, 64)
	fails = map[string][]string{}
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for c := range ch {
				f := c.run()
				mu.Lock()
				n++
				if f != "" {
					k := checkName(f)
					fails[k] = append(fails[k], c.String()+"\n      "+f)
				}
				mu.Unlock()
			}
		}()
	}
	gen(func(c walkCase) bool {
		mu.Lock()
		stop := len(fails) > 0 && os.Getenv("CTRLZ_WALK_ALL") == ""
		mu.Unlock()
		if stop {
			return false
		}
		ch <- c
		return true
	})
	close(ch)
	wg.Wait()
	return n, fails
}

// report names each failing check once, with its shortest sequences.
func report(t *testing.T, fails map[string][]string) {
	t.Helper()
	keys := make([]string, 0, len(fails))
	for k := range fails {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		slices.SortFunc(fails[k], func(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b)) })
		t.Errorf("%s: %d sequences, the shortest:\n   %s", k, len(fails[k]), strings.Join(fails[k][:min(3, len(fails[k]))], "\n   "))
	}
}

// walkKnown are the sequences that a review or a longer walk found, each in all four kinds of
// world. They are replayed because they are longer than the bounded walk, or need an event that
// it has not.
var walkKnown = [][]walkEvent{
	{evThree, evBad, evRefuse, evAgent},
	{evThree, evBlock, evAgent, evBad},
	{evThree, evRefuse, evBad, evAgent},
	{evThree, evBlock, evRefuse, evHang, evAgent, evBad},
	{evSilent, evAgent},
	{evSilent, evQuiet, evAgent},
	{evSilent, evOff, evBack, evBad, evOff, evSilent, evQuiet},
	{evThree, evSilent, evBlock, evEnd, evRebuild, evFree, evQuiet},
	{evBlock, evGood, evSilent, evEnd},
	{evOff, evBlock, evStopped},
	{evBad, evMidEnd, evQuiet, evHang, evThree, evBlock, evQuiet, evQuiet},
	{evAlone, evStopped},                                        // a slot that is down while the panel is not heard
	{evBlock, evOff, evAlone},                                   // a removal whose limit passes while the panel is not heard
	{evBad, evThree},                                            // a held edit over a config that the search took out
	{evThree, evRefuse, evThree, evQuiet},                       // ends that no further step of the search followed
	{evThree, evQuiet, evAlone, evOff},                          // a removal of a config that only its crash mark still knows
	{evFill, evBad, evThree},                                    // the disk fills in a live add
	{evThree, evFill, evFree},                                   // or in a change of the whole set
	{evDie, evStopped, evFill, evThree},                         // and in one that follows a restart of the agent
	{evThree, evHang, evNew, evRefuse, evEnd},                   // an end without the config the search took out last
	{evRefuse, evHang, evDie, evSilent, evOff, evFail, evQuiet}, // a new agent that cannot read a unit that serves
	{evThree, evAlone, evThree, evSilent, evBad, evHang},        // a hang that cannot be ended while a search is under way

	{evThreeUnseen, evNew},                                // a port that an end freed, taken before the list was out
	{evNew, evThreeUnseen, evImport},                      // the same in an import: the new exits have no good file
	{evThreeUnseen, evBad},                                // an edit that meets the search's end before the loop does
	{evGood, evThreeUnseen, evBad},                        // and one that meets the put back
	{evNew, evThree},                                      // three ends over an exit that has no good file
	{evBlip, evOff},                                       // wanted.json is not written once
	{evBlock, evOff, evFree},                              // or for as long as the disk is full
	{evGuardOff, evOff},                                   // a removal while the guard is off
	{evGuardOff, evOff, evQuiet, evGuardOn},               // and the slot that starts after it
	{evAgent, evOff},                                      // a leftover of a cut write holds a removed exit
	{evCtlDown, evNew},                                    // a new exit while ctrlz-xrayctl is down
	{evCtlDown, evNew, evQuiet},                           // a new exit that waits for the ctl says so
	{evGood, evCtlDown, evThree},                          // a put back with no verdict
	{evGood, evCtlDown, evThree, evTestRefuse, evCtlUp},   // and a refusal of the good one afterwards
	{evBad, evCtlDown, evFail},                            // a failed start with no verdict
	{evGood, evTestRefuse, evThree},                       // a put back that the binary refuses
	{evTestRefuse, evFail},                                // a failed start that the binary refuses
	{evRefuse, evSilent, evGood, evBlip, evQuiet, evBack}, // the gate opens with a change still queued
	{evCrasher, evQuiet},                                  // an exit whose own config ends Xray
	{evNew, evCrasher, evCtlDown, evQuiet},                // and with no verdict on what comes back
	{evStartRefused, evThree},                             // the start after a put back is refused
	{evSilent, evRebuild, evGuardOff},                     // a base change that the guard drops
	{evRefuse, evGuardOff, evGood, evQuiet},               // a change while the guard is off over a process that runs
	{evRefuse, evGuardOff, evNew, evQuiet},                // and a new exit
	{evThree, evSilent, evThree, evGuardOff},              // ends nobody can see while the search is under way
	{evThreeUnseen, evSilent, evBack, evRefuse, evGuardOff, evThree},
	{evGuardOff, evCrasher, evCtlDown, evQuiet, evGuardOn}, // a gate that was shut: the ctl is asked only afterwards
	{evBlock, evCtlDown, evBad, evQuiet, evFree},
	{evBad, evAlone, evCtlDown, evNew, evBad, evStartRefused, evMidEnd, evStopped}, // a retry that is late by a busy tick
	{evThree, evMidEnd, evGood, evQuiet},                                           // the good exit was named: a later crash does not bring it back
	{evThree, evBad, evRefuse, evAgent, evThreeUnseen},                             // an unread third end and a good fragment owed

	{evBroken, evWorks, evQuiet, evQuiet},                                             // a start that keeps failing is no hang
	{evThree, evBroken, evWorks, evQuiet},                                             // and no quiet hour
	{evNew, evBad3, evBroken, evWorks, evQuiet, evQuiet},                              // a held edit over an exit with no good file
	{evThree, evNew, evBad3, evEnd, evEnd, evEnd, evQuiet},                            // and the search over one
	{evThree, evNew, evBad3, evThree, evQuiet, evQuiet},                               // also when it is the one named last
	{evImport, evCtlDown, evGood, evTestRefuse, evCtlUp, evMidEnd, evMidEnd, evThree}, // an end in a wait, then a switch
	{evThree, evEndUnseen, evRebuild, evQuiet},                                        // an end that falls into a rebuild
	{evGood, evEndUnseen, evRebuild, evEnd, evQuiet},                                  // the third end lost outside a search
	{evSilent, evHang, evGuardOff, evThreeUnseen, evQuiet, evGuardOn},                 // health after a gate
	{evCtlDown, evCrasher, evRefuse, evQuiet, evStopped, evCtlUp, evThree},            // the grace after one of two faults
	{evRefuse, evHang, evHeal, evHang},                                                // the second stretch of a refused stop
	{evBad, evRefuse, evGuardOff, evRevert},                                           // a revert while the guard is off
	{evCtlDown, evNew, evImport, evMidOff, evCtlUp, evQuiet},                          // a removal inside a long pass
	{evGood, evLateNew},                                  // a port of a drain that ended inside a pass
	{evIdleEnd, evGood, evQuiet},                         // the new slot ends before the switch
	{evTrialEnd, evQuiet},                                // a trial that ends Xray
	{evTrialEnd, evAgent, evQuiet},                       // and the mark outlives the agent
	{evRebuild, evBlock, evOff, evQuiet},                 // a drain ends at once, also with no rebuild
	{evNew, evBad3, evBroken, evWorks, evThree, evQuiet}, // an exit kept for a held edit is not good settings
	{evNew, evBroken, evWorks, evQuiet},                  // failed starts are no third end of a new exit
	{evTrialEnd, evThreeUnseen},                          // naming a cause keeps the mark of an edit that ended Xray
	{evEndUnseen, evMidEnd, evEdit2, evThreeUnseen},
	{evCtlDown, evTrialEnd, evEdit2},    // a new slot that ends more than once in one rebuild
	{evMidOff, evOff, evTrialEnd},       // a drain that an earlier removal left behind
	{evNew, evCtlDown, evFail, evEdit3}, // edited while a failed start holds it out
	{evOff, evCrasher, evBroken, evBad},
	{evThreeUnseen, evRefuse, evHang},                                   // the refused stop just before the hang is its stretch
	{evCrasher, evNew, evOff3, evTrialEnd, evThreeUnseen, evDie, evNew}, // nor does a put back
	{evCrasher, evRefuse, evRevert},                                     // a good fragment that was blamed for another is not held
	{evBroken, evRefuse, evNew, evQuiet, evWorks},                       // added while no start works: the node says it is down
	{evRefuse, evCrasher, evGood, evNew, evThree, evQuiet},
	{evOff, evThree, evBad, evBlip, evCrasher, evThree, evMute, evFail}, // an exit that never answered is not kept
	{evNew, evBad3, evBroken, evAgent},                                  // the kept exit answered also for an agent that starts again
	{evNew, evBad3, evDie, evBroken},                                    // and when the start fails before any probe has passed again
	{evNew, evCtlDown, evBad3, evDie, evBroken},                         // also an edit that no test has judged yet
	{evNew, evBad3, evAlone, evFail, evAgent},                           // a start fails before the panel is heard again
	{evTrialEnd, evIdleEnd, evAlone, evRevert},
	{evThree, evQuiet, evBlock, evGood, evRevert},   // the named cause is wanted again after an edit that never went in
	{evThree, evNew, evEnd, evEnd, evBad3, evAgent}, // edited while the search holds a new exit
	{evNew, evEndUnseen, evBad3, evBroken},          // an end resets the health and not that it answered
	{evRebuild, evOff},                              // a removal from the draining slot
	{evNew, evRebuild, evOff3, evQuiet},             // and of another one
	{evEdit2, evBroken, evWorks, evQuiet},           // a held edit of the second exit
	{evBad, evRevert, evQuiet},                      // the revert of a held edit
	{evOff, evOn, evQuiet},                          // enabled again
	{evGood, evThree, evRevert, evQuiet},            // a revert after the put back

	{evThree, evFail, evQuiet},                                  // a failed start does not stop the search from naming its cause
	{evImport, evCtlDown, evQuiet, evFail},                      // three owed good fragments, each back with its own restart
	{evBroken, evGood, evCtlDown, evRevert, evCtlUp, evCtlDown}, // owed, back and owed again while no start works
	{evBroken, evCtlDown, evCtlUp, evEdit2, evCtlDown},
	{evMute, evRefuse, evEdit2, evEdit2, evCrasher, evOff, evBroken, evQuiet}, // a removal from a slot whose refused stop was said before it
	{evCtlDown, evTrialEnd, evEdit2, evRebuild, evMidOff, evEndUnseen},        // new node addresses that a later try of the rebuild takes
	{evBad, evBlock, evRevert, evAlone},                                       // a state that could not be saved, and no panel yet
	{evOff, evCrasher, evGood, evAgent, evBroken, evBad},                      // an exit that answered and no quiet hour ran, then no start
	{evNew, evEdit3, evBroken, evBad3, evWorks},                               // and an edit made while no start works

	{evThreeHangs, evQuiet},                     // hangs whose stop the runner gives up on are ends all the same
	{evGood, evThreeHangs, evQuiet},             // and put an edit back at the third
	{evHangDeaf, evThree, evQuiet},              // one of them counts towards the search
	{evHangDeaf, evOff, evQuiet},                // and a removal while the process is still being ended
	{evNewEnds, evEnd, evEnd, evEdit3},          // a third end of the draining crasher restores no unproven file
	{evNewEnds, evEnd, evEnd, evEdit3, evQuiet}, // and the edit stays
	{evGood, evQuiet},                           // an older generation leaves the process after its drain
	{evBad, evCut, evQuiet, evUncut},            // a cut path lets no held change in
	{evBad, evDrop, evQuiet},                    // nor does an exit that stops answering
	{evCut, evGood, evUncut},                    // an edit right after a cut still needs its answer
	{evDrop, evQuiet, evBad},                    // a known down exit may be replaced
	{evGood, evEdit2Good, evTestOff, evThree},   // a removal that arrives while the good fragments are tested
	{evGood, evEdit2Good, evCtlDown, evThree},   // and a ctl that gives no verdict
	{evGood, evEdit2Good, evCtlDown, evBroken},  // the same after starts that failed
	{evGood, evEdit2Good, evTestOff, evBroken},
	{evGood, evThreeUnread},                     // an end that nobody read how it came counts
	{evCut, evEnd, evBad, evUncut},              // one missed probe does not make an exit known down
	{evRefuse, evHang, evBad, evAccept},         // nor do the probes that fail while the process hangs
	{evNew, evEdit3, evAlone, evBroken, evBad3}, // a start fails before the panel is heard, over an exit that had answered
	{evAlone, evTestOff, evFail},                // a removal that arrives first of all gives the tests of a failed start up
	// A hung process is cut and is an end in one, and a quiet hour waits for it.
	{evGood, evFail, evThreeHangs},
	{evMute, evEdit2Good, evHangDeaf, evThreeHangs},
	{evCrasher, evQuiet, evGood, evThreeHangs},
	{evEndUnseen, evImport, evThreeHangs},
	{evEndUnseen, evNew, evThreeUnread},
	{evCut, evCtlDown, evEdit2, evHangDeaf},
	{evThreeUnread, evSilent, evTrialEnd, evNewEnds}, // a crash loop that begins late still ends
	{evCtlDown, evNewEnds, evTrialEnd, evThreeUnseen, evImport},
	{evCtlDown, evDie, evDrop, evTrialEnd, evStartRefused, evIdleEnd, evBad, evEdit2Good},
	{evEdit2Good, evCut, evBlock, evEdit2, evThreeHangs}, // known limit: with every probe cut an edit goes in unanswered
	{evCrasher, evRevert, evAlone},
	// Taken out by a search, and back as a first add that ends its trial: the good one returns.
	{evThreeHangs, evEdit2Good, evIdleEnd, evGood, evThree},
	{evThreeUnread, evImport, evTestOff, evAlone, evBroken},
	{evBad, evCut, evHangDeaf, evEdit2},
	{evEdit2, evCut, evHangDeaf, evEdit2},
	{evCut, evEdit2Good, evNew, evThreeHangs, evTestOff, evHangDeaf, evBroken}, // held over a cut path, tried later
	{evThreeHangs, evCrasher, evCut, evThreeUnseen, evSilent, evGood, evRevert},
	{evStartRefused, evRebuild, evMute, evThreeHangs},
	// The end of a new slot that could not be stopped, after the rebuild gave it up.
	{evBlock, evNewEnds, evRefuse, evRebuild, evEdit2, evFree},
	{evCtlDown, evFail, evHangDeaf, evRefuse, evDie, evHangDeaf},
	{evNew, evRebuild, evEdit3, evThreeUnread, evThreeHangs},
	// What a failed start owes is the marked fragment itself: it is not put back.
	{evImport, evBroken, evRebuild, evTrialEnd, evEdit2},
	{evMidEnd, evThreeHangs, evAgent, evGuardOff},
	// The search names the good settings while the edit keeps its mark: nothing is put back.
	{evEdit2Good, evCut, evThreeHangs, evHangDeaf, evThreeUnread},
	{evTestRefuse, evTestOff, evTrialEnd, evBad, evTestAccept, evRevert, evThreeHangs}, // what is put back is disabled meanwhile
}

func TestWalkKnownSequences(t *testing.T) {
	n, fails := runCases(func(yield func(walkCase) bool) {
		for _, s := range walkKnown {
			for k := range 4 {
				if !yield(walkCase{stateful: k&1 == 1, full: k&2 == 2, seq: s}) {
					return
				}
			}
		}
	})
	t.Logf("%d sequences", n)
	report(t, fails)
}

// walkLength is how long the sequences of the bounded walk are.
const walkLength = 3

func TestWalkEverySequence(t *testing.T) {
	for l := 1; l <= walkLength; l++ {
		start := time.Now()
		n, fails := runCases(func(yield func(walkCase) bool) {
			seq := make([]walkEvent, l)
			var rec func(i int) bool
			rec = func(i int) bool {
				if i == l {
					for k := range 2 {
						if !yield(walkCase{stateful: k == 1, seq: slices.Clone(seq)}) {
							return false
						}
					}
					return true
				}
				for e := range evBounded {
					seq[i] = e
					if validSeq(seq[:i+1]) && worth(seq[:i+1], i == l-1) && !rec(i+1) {
						return false
					}
				}
				return true
			}
			rec(0)
		})
		t.Logf("length %d: %d sequences in %v", l, n, time.Since(start).Round(time.Millisecond))
		if len(fails) > 0 {
			report(t, fails)
			if os.Getenv("CTRLZ_WALK_ALL") == "" {
				return // the shortest failing length says it best
			}
		}
	}
}

// Longer walks over every event. Every run walks the same few hundred, so a red one is a change of the
// code and not of the dice; CTRLZ_WALK_N and CTRLZ_WALK_SEED look further by hand.
func TestWalkRandom(t *testing.T) {
	count, seed := 500, uint64(66021)
	if n, err := strconv.Atoi(os.Getenv("CTRLZ_WALK_N")); err == nil && n > 0 {
		count = n
		seed, _ = strconv.ParseUint(os.Getenv("CTRLZ_WALK_SEED"), 10, 64)
	}
	n, fails := runCases(func(yield func(walkCase) bool) {
		for i := range count {
			rng := rand.New(rand.NewPCG(seed, uint64(i)))
			c := walkCase{stateful: rng.IntN(2) == 1, full: rng.IntN(2) == 1}
			for range 5 + rng.IntN(35) {
				c.seq = append(c.seq, walkEvent(rng.IntN(int(evCount))))
			}
			if f := c.run(); f != "" {
				c, _ = shrink(c, f)
			}
			if !yield(c) {
				return
			}
		}
	})
	t.Logf("%d walks of seed %d", n, seed)
	report(t, fails)
}
