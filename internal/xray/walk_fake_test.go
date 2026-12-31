package xray

// The fake node of the walk (walk_test.go): files in memory, two units of a systemd that
// restarts them, an Xray process that holds what its slot file and the ctl calls put in it, the
// prober, the guard, the socket count and the publisher. Everything runs on the walk's one
// goroutine and its set clock.

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// ---- the agent that dies ----------------------------------------------------------

// agentDied is what a manager that is stopped in the middle of its work panics with.
type agentDied struct{}

// effect counts something the manager did to the node, and ends the manager right after the one
// that was chosen (evDie): the effect stays, nothing after it happens.
func (w *world) effect() {
	if w.fill > 0 {
		if w.fill--; w.fill == 0 {
			w.files.block = true
			if w.now.Sub(w.wellSince) > 15*time.Second {
				w.badSince = w.now
			}
		}
	}
	if w.die > 0 && !w.knownLimit() {
		if w.die--; w.die == 0 {
			w.dead = true // deferred calls of the dying manager change nothing either
			panic(agentDied{})
		}
	}
}

// ---- files in memory --------------------------------------------------------------

// memFiles refuses a write and keeps the older content, as a full disk does with a write that
// goes through a temporary file.
type memFiles struct {
	w     *world
	files map[string][]byte
	mod   map[string]time.Time
	block bool // the slot files cannot be written
	full  bool // and then neither can the state directory (state.json and the good files)
	blip  int  // writes of slot files and state.json that are refused though the disk works
	// onlyBlip keeps blip to the files with this ending, or "" for all of them.
	onlyBlip string
}

func (m *memFiles) write(path string, data []byte, _ fs.FileMode) error {
	state := strings.HasSuffix(path, "state.json")
	if m.w.dead || m.block && (m.full || strings.HasPrefix(path, m.w.layout.Etc)) {
		m.w.stateRefused = m.w.stateRefused || state
		return errors.New("no space left on device")
	}
	if m.blip > 0 && (state || strings.HasSuffix(path, "wanted.json") || strings.HasPrefix(path, m.w.layout.Etc)) && strings.HasSuffix(path, m.onlyBlip) {
		m.blip--
		m.w.unsaved = m.w.unsaved || state
		m.w.stateRefused = m.w.stateRefused || state
		return errors.New("input/output error")
	}
	m.files[path], m.mod[path] = append([]byte(nil), data...), m.w.now
	if state {
		m.w.unsaved, m.w.stateRefused = false, false
	}
	m.w.effect()
	return nil
}

func (m *memFiles) read(path string) ([]byte, error) {
	b, ok := m.files[path]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}

func (m *memFiles) list(dir string) []string {
	var out []string
	for path := range m.files {
		if filepath.Dir(path) == dir {
			out = append(out, filepath.Base(path))
		}
	}
	slices.Sort(out)
	return out
}

func (m *memFiles) remove(path string) {
	if !m.w.dead {
		delete(m.files, path)
		m.w.effect()
	}
}
func (m *memFiles) modTime(path string) time.Time { return m.mod[path] }

// ---- systemd and the process ---------------------------------------------------------

type route struct{ in, out string }

// wproc is what a running Xray holds: handlers and rules by their tags.
type wproc struct {
	outs   map[string]string    // outbound tag -> host
	outT   map[string]time.Time // outbound tag -> when it was added
	file   []byte               // the file the process started from
	rules  map[string]route     // rule tag -> inbound tag, outbound tag
	ins    map[string]int       // inbound tag -> port
	routeT map[string]time.Time // inbound tag -> when it was added
	since  time.Time
	hung   bool // neither SOCKS nor the API answer
	mute   bool // the API does not answer; SOCKS does
	// deafStop: it does not leave at SIGTERM, so only systemd's kill ends it.
	deafStop bool
}

type wunit struct {
	active, window bool // window: systemd is about to start it again
	pid, restarts  int
	result         string
	exit           int
	due            time.Time
	proc           *wproc
	fails          int // the next starts that fail
	stops          int // ends that the agent made of the active slot
	// killAt, when set, is a unit that is deactivating: systemd kills the process then.
	killAt time.Time
	// kept: a stop of this process was refused.
	kept bool
}

// kill is the end that systemd makes of a process that did not leave at SIGTERM. A unit that was
// stopped is not started again by systemd.
func (w *world) kill(slot string) {
	u := w.units[slot]
	if u.proc != nil && slot == w.m.st.Slot {
		// The agent ended it: a cut, and an end like any other. Both are counted here, or the
		// check Cuts would see the cut a while before its end.
		w.noteOwed()
		u.stops++
		w.noteEnd(u.proc)
	}
	u.active, u.window, u.pid, u.proc, u.result, u.exit, u.killAt = false, false, 0, nil, "signal", 9, time.Time{}
}

// wcfg is the part of a slot file that the process model needs.
type wcfg struct {
	Outbounds []struct {
		Tag      string `json:"tag"`
		Settings struct {
			Address string `json:"address"`
		} `json:"settings"`
	} `json:"outbounds"`
	Inbounds []struct {
		Tag  string `json:"tag"`
		Port int    `json:"port"`
	} `json:"inbounds"`
	Routing struct {
		Rules []struct {
			RuleTag     string   `json:"ruleTag"`
			InboundTag  []string `json:"inboundTag"`
			OutboundTag string   `json:"outboundTag"`
		} `json:"rules"`
	} `json:"routing"`
}

// add puts a configuration in the process, a whole slot file or one handler of an API call. A
// tag that is there is refused, as Xray refuses it.
func (p *wproc) add(b []byte, now time.Time) error {
	var c wcfg
	if err := json.Unmarshal(b, &c); err != nil {
		return err
	}
	for _, o := range c.Outbounds {
		if _, dup := p.outs[o.Tag]; dup {
			return &CtlError{Exit: 1, Text: "existing tag found: " + o.Tag}
		}
	}
	for _, i := range c.Inbounds {
		if _, dup := p.ins[i.Tag]; dup {
			return &CtlError{Exit: 1, Text: "existing tag found: " + i.Tag}
		}
	}
	for _, o := range c.Outbounds {
		p.outs[o.Tag], p.outT[o.Tag] = o.Settings.Address, now
	}
	for _, i := range c.Inbounds {
		p.ins[i.Tag], p.routeT[i.Tag] = i.Port, now
	}
	for _, r := range c.Routing.Rules {
		p.rules[r.RuleTag] = route{r.InboundTag[0], r.OutboundTag}
	}
	return nil
}

// hostOf is the host that a connection to this inbound reaches, or "".
func (p *wproc) hostOf(in string) string {
	for _, r := range p.rules {
		if r.in == in {
			return p.outs[r.out]
		}
	}
	return ""
}

// atPort is the inbound of a config at a port, the host it reaches and how many listen there.
func (p *wproc) atPort(port int) (in, host string, n int) {
	for tag, q := range p.ins {
		if q == port && tag != "direct" {
			in, host, n = tag, p.hostOf(tag), n+1
		}
	}
	return in, host, n
}

// spawnProc starts the slot's process from its file, which is what makes a stale file matter.
func (w *world) spawnProc(slot string) {
	u := w.units[slot]
	w.pids++
	u.active, u.window, u.pid, u.kept = true, false, w.pids, false
	b, err := w.files.read(w.layout.SlotJSON(slot))
	if u.fails > 0 || w.broken || err != nil {
		if u.fails > 0 {
			u.fails--
		}
		// The unit file has Restart=always and no start limit: it is tried again for ever.
		u.window, u.pid, u.proc, u.result, u.exit, u.due = true, 0, nil, "exit-code", 23, w.now.Add(2*time.Second)
		return
	}
	u.killAt = time.Time{}
	u.proc = newProc(w.now)
	u.proc.file = b
	_ = u.proc.add(b, w.now)
}

func newProc(now time.Time) *wproc {
	return &wproc{outs: map[string]string{}, outT: map[string]time.Time{}, rules: map[string]route{}, ins: map[string]int{},
		since: now, routeT: map[string]time.Time{}}
}

// noteEnd keeps what the process that ends held: only that may be blamed for it.
func (w *world) noteEnd(p *wproc) {
	e := endRec{at: w.now, held: map[string]bool{}, trial: w.m.st.Trial != nil}
	for in := range p.ins {
		if h := p.hostOf(in); h != "" {
			e.held[h] = true
		}
	}
	w.ends = append(w.ends, e)
	if t := w.m.st.Trial; t != nil && w.marksKept() && e.held[w.hosts[t.Rec.Hash]] {
		w.blame(tagID(t.Rec.ID), w.hosts[t.Rec.Hash])
	}
}

// blame keeps the fragment that ended a trial or a new slot. A second such end of it says that
// the agent put it in again: systemd starting the same new slot once more is no such thing.
func (w *world) blame(n byte, host string) {
	if w.wanted[n] == "" {
		return // disabled while the trial or the new slot ran: a disable ends the mark (7.5)
	}
	if w.blamed[n] == host && w.blamedAct[n] != w.acts {
		w.failf("CrashAgain: config %d ran %s in a second trial or new slot that ended", n, host)
	}
	w.blamed[n], w.blamedAct[n] = host, w.acts
}

// marksKept reports a node on which a mark that is made now also reaches the disk.
func (w *world) marksKept() bool { return w.well() && w.fill == 0 && w.files.blip == 0 && w.die == 0 }

// endIdle ends the new slot of a rebuild: what it holds and the active process does not is what
// the end speaks against.
func (w *world) endIdle(slot string) {
	p := w.units[slot].proc
	e := endRec{at: w.now, held: map[string]bool{}, trial: true} // it answers for the new slot alone
	for in := range p.ins {
		h := p.hostOf(in)
		if h == "" {
			continue
		}
		e.held[h] = true
		// New in this slot: the record of the active one does not hold it, whether or not that
		// process lives. A process that the agent gave up and could not stop is no new slot
		// any more: its end comes after the rebuild that judged nothing.
		n := tagID(in)
		if r := w.m.running(hexID(n)); in != "direct" && w.wanted[n] == h && (r == nil || w.hosts[r.Hash] != h) && w.marksKept() && !w.units[slot].kept {
			w.blame(n, h)
		}
	}
	w.ends = append(w.ends, e)
	w.end(slot, "exit-code", 2)
}

// end is a process that ended by itself.
func (w *world) end(slot, result string, exit int) {
	u := w.units[slot]
	if u.proc == nil {
		return
	}
	if !u.killAt.IsZero() {
		w.kill(slot) // a stop is under way: systemd does not start it again
		return
	}
	// A failed start that nobody could read counts as an end (7.5 step 4).
	if (IsEnd(result, exit) || w.silent) && slot == w.m.st.Slot {
		w.noteEnd(u.proc)
	}
	u.proc, u.window, u.pid, u.result, u.exit, u.due = nil, true, 0, result, exit, w.now.Add(2*time.Second)
}

// crashTime is how long an exit whose own config ends Xray runs before it does: longer than a
// trial, so the change goes in and the ends come outside one.
const crashTime = 20 * time.Second

// advance moves the clock, ends a process that holds an exit that ends it, and lets systemd make
// the restarts that are due.
func (w *world) advance(d time.Duration) {
	w.now = w.now.Add(d)
	for _, s := range []string{"a", "b"} {
		if u := w.units[s]; !u.killAt.IsZero() {
			if !w.now.Before(u.killAt) {
				w.kill(s)
			}
			continue
		}
		if p := w.units[s].proc; p != nil {
			for tag, h := range p.outs {
				if age := w.now.Sub(p.outT[tag]); crashes(h) && age >= crashTime || crashesAtOnce(h) && age >= 2*time.Second {
					// The new slot of a rebuild is neither the active one nor the one that drains.
					if d := w.m.st.Drain; s != w.m.st.Slot && (d == nil || d.Slot != s) {
						w.endIdle(s)
					} else {
						w.end(s, "exit-code", 2)
					}
					break
				}
			}
		}
		if u := w.units[s]; u.window && !w.now.Before(u.due) {
			u.restarts++
			u.result, u.exit = "success", 0
			w.spawnProc(s)
		}
	}
}

func (w *world) Start(_ context.Context, slot string) error {
	w.acts++
	if w.silent || w.dead {
		return errors.New("systemctl did not answer")
	}
	if w.startRefused {
		w.startRefused = false
		w.downSince = w.now // the agent has tried: its next try is due a while from here
		return errors.New("start job refused")
	}
	if u := w.units[slot]; !u.active {
		u.result, u.exit = "success", 0
		w.spawnProc(slot)
		w.effect()
	}
	return nil
}

func (w *world) Stop(_ context.Context, slot string) error {
	if w.silent || w.dead {
		return errors.New("systemctl did not answer")
	}
	if w.refuse {
		w.units[slot].kept = true
		return errors.New("stop job refused")
	}
	u := w.units[slot]
	if u.proc != nil && u.proc.deafStop {
		// The stop job waits for TimeoutStopSec, and the runner gives up on it first.
		if u.killAt.IsZero() {
			u.killAt = w.now.Add(90 * time.Second)
		}
		return errors.New("systemctl stop: signal: killed")
	}
	// Only a process that is there can be cut: a unit that waits to be started again serves nothing.
	if u.active && slot == w.m.st.Slot && u.proc != nil {
		w.noteOwed()
		u.stops++
		if u.proc.hung {
			w.noteEnd(u.proc) // the agent ends a process that hangs: an end like any other
		}
	}
	u.active, u.window, u.pid, u.proc, u.result, u.exit, u.killAt = false, false, 0, nil, "success", 0, time.Time{}
	w.effect()
	return nil
}

func (w *world) Status(_ context.Context, slot string) (UnitStatus, error) {
	if w.silent {
		return UnitStatus{}, errors.New("systemctl did not answer")
	}
	u := w.units[slot]
	if w.idleEnd > 0 && slot != w.m.st.Slot && u.proc != nil && w.m.st.Drain == nil {
		// The second look at a new slot that is up is the one after its probes.
		if w.idleEnd--; w.idleEnd == 0 {
			w.endIdle(slot)
		}
	}
	return UnitStatus{Active: u.active, PID: u.pid, Restarts: u.restarts, Result: u.result, ExitStatus: u.exit, AutoRestart: u.window,
		Stopping: !u.killAt.IsZero()}, nil
}

// walkRefusal is what the fake binary says while it refuses every test.
const walkRefusal = "walk-refuses"

// Do plays ctrlz-xrayctl and the slot's API. `test` runs the binary on its own and needs no API.
func (w *world) Do(_ context.Context, r sock.CtlRun) error {
	// The tests of a change of the whole set: each may take the ctl's whole time limit, so a
	// removal does not wait for the next one, and one that got no answer speaks for the rest.
	deciding := r.Op == sock.OpTest && w.m.staged
	if deciding {
		if w.removalUnseen() {
			w.failf("RemovalWaits: a change of the set goes on testing while a removal that was sent is not looked at")
		}
		if w.silentAt.Equal(w.now) && w.silentActs == w.acts {
			w.failf("StalledAgain: a change of the set asks for another test after one got no answer")
		}
		if w.testOff && w.wanted[1] != "" && w.running(1) != "" { // a removal of what runs
			w.testOff = false
			w.disable(1)
			w.offSent = true
		}
	}
	if w.ctlDown {
		if deciding {
			w.silentAt, w.silentActs = w.now, w.acts
		}
		return errors.New("ctl.sock does not answer")
	}
	if r.Op == sock.OpTest {
		if w.refuseTest && w.refusedByBinary(r.Stdin) {
			return &CtlError{Exit: 23, Text: walkRefusal}
		}
		return nil
	}
	p := w.units[r.Slot].proc
	if p == nil || p.hung || w.dead {
		return &CtlError{Exit: 1, Text: apiNotDialled + w.layout.APISock(r.Slot)}
	}
	if p.mute {
		return &CtlError{Exit: 1, Text: apiDeadline}
	}
	defer w.effect()
	if r.Op == sock.OpAddOut {
		w.acts++
	}
	if r.Op == sock.OpAddOut && w.removalUnseen() {
		w.failf("RemovalWaits: an exit is put into Xray while a removal that was sent before is not looked at")
	}
	switch r.Op {
	case sock.OpAddOut, sock.OpAddRules, sock.OpAddIn:
		err := p.add(r.Stdin, w.now)
		if r.Op == sock.OpAddIn {
			w.crossWired() // the moment a listener opens, under whatever list dns holds
		}
		return err
	case sock.OpRmRules:
		for _, t := range r.Tags {
			delete(p.rules, t)
		}
	case sock.OpRmIn:
		for _, t := range r.Tags {
			if _, ok := p.ins[t]; !ok {
				return &CtlError{Exit: 1, Text: apiNoSuchInbound}
			}
			delete(p.ins, t)
		}
	case sock.OpRmOut:
		for _, t := range r.Tags {
			delete(p.outs, t)
		}
	}
	return nil
}

// refusedByBinary plays a binary that refuses every fragment but the ones the active process or
// its file holds, as a release does that is newer than a good file: it never newly refuses what
// it runs.
// What it refuses is judged, and no longer an exit that the node owes anybody.
func (w *world) refusedByBinary(cfg []byte) bool {
	test, held := newProc(w.now), map[string]bool{}
	_ = test.add(cfg, w.now)
	if p := w.units[w.m.st.Slot].proc; p != nil {
		for _, h := range p.outs {
			held[h] = true
		}
	}
	if b, err := w.files.read(w.layout.SlotJSON(w.m.st.Slot)); err == nil {
		file := newProc(w.now)
		_ = file.add(b, w.now)
		for _, h := range file.outs {
			held[h] = true
		}
	}
	refused := false
	for _, h := range test.outs {
		if held[h] {
			continue
		}
		refused, w.judged[h] = true, true
		for n, has := range w.working {
			if has == h {
				delete(w.working, n)
			}
		}
	}
	return refused
}

// crossWired is judged at every moment and not only between two ticks: dns routes by the last
// list it got, and the SOCKS inbound asks for nothing that would tell it of another exit.
func (w *world) crossWired() {
	if w.pub == nil || w.dead {
		return
	}
	for _, c := range w.pub.Configs {
		p, port := w.procAt(c.Socks)
		if p == nil {
			continue
		}
		for tag, q := range p.ins {
			if q == port && tag != "direct" && tagID(tag) != c.ID[0] {
				w.failf("CrossWired: config %d is listed at port %d and the inbound of config %d listens there", c.ID[0], port, tagID(tag))
			}
		}
	}
}

// removalUnseen reports a NodeConfig that takes an exit away and that the loop has not taken.
func (w *world) removalUnseen() bool {
	w.m.mu.Lock()
	defer w.m.mu.Unlock()
	w.offSent = w.offSent && w.m.fresh
	return w.offSent
}

func (w *world) pidAt(addr string) int {
	if strings.HasPrefix(addr, slotBAddr+":") {
		return w.units["b"].pid
	}
	return w.units["a"].pid
}

func (w *world) procAt(addr string) (*wproc, int) {
	i := strings.LastIndexByte(addr, ':')
	slot := "a"
	if addr[:i] == slotBAddr {
		slot = "b"
	}
	n, _ := strconv.Atoi(addr[i+1:])
	return w.units[slot].proc, n
}

func lastByte(host string) int {
	n, _ := strconv.Atoi(host[strings.LastIndexByte(host, '.')+1:])
	return n
}

// answers says which exits of the walk work: those whose last byte is below 128.
func answers(host string) bool { return lastByte(host) < 128 }

// crashes says which exits end Xray: they answer, and their own config kills the process later.
func crashes(host string) bool { n := lastByte(host); return n >= 60 && n < 100 }

// crashesAtOnce says which exits end Xray inside their trial.
func crashesAtOnce(host string) bool { n := lastByte(host); return n >= 100 && n < 128 }

// Probe reads only: a rebuild calls it from several goroutines at once.
func (w *world) Probe(_ context.Context, socks string, _ []string) (time.Duration, bool) {
	p, port := w.procAt(socks)
	if p == nil || p.hung {
		return 0, false
	}
	_, host, _ := p.atPort(port)
	return 20 * time.Millisecond, host != "" && w.up(host)
}

func (w *world) Greet(_ context.Context, addr string) bool {
	p, _ := w.procAt(addr)
	return p != nil && !p.hung
}

func (w *world) Check() bool          { return !w.guardOff }
func (w *world) Changed() <-chan bool { return nil }

func (w *world) Count(context.Context) (SockCounts, error) { return SockCounts{}, nil }

// publish judges every list, not only the one that stands at the end of a tick: dns acts on each.
func (w *world) publish(m *sock.Msg) error {
	if err := sock.Check(m); err != nil {
		return err
	}
	l := *m.Locations
	if v, u := w.prev, w.units[w.m.st.Slot]; v != nil && v.guard && !l.Guard && !w.guardOff && u.proc != nil && !u.proc.hung && u.pid == v.pid && v.slot == w.m.st.Slot {
		w.failf("Disturbed: a list withdrew every location and the process runs on")
	}
	if w.pub != nil && l.Direct != "" && w.pub.Direct != "" && l.Direct != w.pub.Direct && w.removalUnseen() {
		w.failf("RemovalWaits: the switch to a new slot is made while a removal that was sent before is not looked at")
	}
	// dns ends a connection only when its address leaves the list or serves another location, so
	// an address goes from draining to a new exit of the same process only past a list without it.
	for _, c := range l.Configs {
		if pid, ok := w.drainAt[c.Socks]; ok && pid == w.pidAt(c.Socks) && pid != 0 {
			w.failf("DrainReused: %s was under draining and is the address of config %d in the next list", c.Socks, c.ID[0])
		}
	}
	clear(w.drainAt)
	for _, a := range l.Draining {
		w.drainAt[a] = w.pidAt(a)
	}
	w.pub = &l
	return nil
}
