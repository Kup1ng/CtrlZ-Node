// Package nodeupgrade is the agent's half of the node's own upgrade (p7-admin-ops 10.3). The hub puts
// the version an admin asked for in NodeConfig.node_target_version and, through wanted_bundles, has the
// bundles part fetch and verify the bundle. When that bundle is ready and newer than what runs, this part
// does the one thing the agent may do: it writes /var/lib/ctrlz/upgrade/request. A root path unit sees the
// file and a root one-shot installs the bundle, after it verified the bundle again from its own copy
// against the root-owned root.json (R16: the agent holds no install right, and an agent that wrote a
// request for a version nobody signed would only have a refusal to show for it).
//
// The part also reports where that unit stands (Heartbeat.node_upgrade), from the one file the unit
// leaves for it, /var/lib/ctrlz-upgrade/result.json, and from the root-owned version files.
//
// What it never does: read or write anything but its own request directory and those two root-owned
// places, run a command, or ask for a version it was told is bad. A version whose last attempt did not end
// well is not asked for again while its target stands; the admin clears the target and sets it again
// (the hub's own rule for raising a target, 10.3).
package nodeupgrade

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// Production paths.
const (
	DefaultRequestDir = "/var/lib/ctrlz/upgrade"
	DefaultResult     = "/var/lib/ctrlz-upgrade/result.json"
	DefaultVersions   = "/etc/ctrlz/versions"
	requestName       = "request"
)

// The words of the unit's result.json (internal/upgrade.Result; a test holds the two to each other).
const (
	StateRunning    = "running"
	StateOK         = "ok"
	StateRolledBack = "rolled_back"
	StateFailed     = "failed"
	StateRefused    = "refused"
)

// WordUnitLost is what the part reports when the unit started a run and never wrote its end: it died,
// or the machine restarted under it.
const WordUnitLost = "unit_lost"

const (
	// unitLostAfter is how long a run may be "running" before it is called lost. A run is a copy, an
	// install and a watch of a minute: far below this.
	unitLostAfter = 30 * time.Minute
	// askAgainAfter is how long a request that nothing answered is waited for before it is written again.
	askAgainAfter = 15 * time.Minute
	maxResult     = 4 << 10
	// MaxError is the bound of NodeUpgrade.error in the contract.
	MaxError = 64
)

// Config is what a Part needs.
type Config struct {
	// RequestDir is the agent's own 0700 directory; ResultFile and Versions are root's.
	RequestDir, ResultFile, Versions string
	// Ready says the node bundle of this version is on disk and verified (the bundles part).
	Ready func(version uint64) bool
	// Now is the clock; nil is time.Now. Interval is how often the part looks; zero is 5 s.
	Now      func() time.Time
	Interval time.Duration
}

// Part is the agent Part.
type Part struct {
	cfg  Config
	wake chan struct{}

	mu     sync.Mutex
	target uint64
	// seen is set by the first Config; before it the target is not known, which is not a clear.
	seen bool
	// released is the key of the result that a clear of the target has released: a failed result is
	// waited on until the target was seen cleared, and after that its version may be asked for once more.
	released string
	// asked is when the request was last written and for which version, so that the unit's work between
	// removing the request and writing its result is not taken for "nothing happened".
	askedV  uint64
	askedAt time.Time
}

// New returns a Part.
func New(cfg Config) *Part {
	if cfg.RequestDir == "" {
		cfg.RequestDir = DefaultRequestDir
	}
	if cfg.ResultFile == "" {
		cfg.ResultFile = DefaultResult
	}
	if cfg.Versions == "" {
		cfg.Versions = DefaultVersions
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Interval <= 0 {
		cfg.Interval = 5 * time.Second
	}
	if cfg.Ready == nil {
		cfg.Ready = func(uint64) bool { return false }
	}
	return &Part{cfg: cfg, wake: make(chan struct{}, 1)}
}

// Config takes the target of an applied NodeConfig (Part).
func (p *Part) Config(nc *hubv1.NodeConfig) {
	p.mu.Lock()
	p.target = nc.GetNodeTargetVersion()
	p.seen = true
	p.mu.Unlock()
	select {
	case p.wake <- struct{}{}:
	default:
	}
}

// Run looks at the target on each change and every Interval (Part).
func (p *Part) Run(ctx context.Context) {
	t := time.NewTicker(p.cfg.Interval)
	defer t.Stop()
	for {
		p.Step()
		select {
		case <-ctx.Done():
			return
		case <-p.wake:
		case <-t.C:
		}
	}
}

// result is result.json as the unit writes it.
type result struct {
	Target uint64 `json:"target"`
	State  string `json:"state"`
	Error  string `json:"error"`
	At     int64  `json:"at"`
}

func (r result) key() string {
	return strconv.FormatUint(r.Target, 10) + "@" + strconv.FormatInt(r.At, 10) + r.State
}

// transient is a refusal that says nothing about the version: the unit was asked too often, did not
// find the bundle it was asked to install, or could not write its note of the run (a full disk).
func (r result) transient() bool {
	return r.State == StateRefused && (r.Error == "rate_limit" || r.Error == "no_bundle" || r.Error == "no_note")
}

func (r result) bad() bool {
	return r.State == StateRolledBack || r.State == StateFailed || r.State == StateRefused
}

// readResult reads the unit's file: a regular file of at most 4 KiB that parses and names a state it
// knows. Anything else is no result, so a damaged or hostile file costs a report and nothing more.
func (p *Part) readResult() (result, bool) {
	fi, err := os.Lstat(p.cfg.ResultFile)
	if err != nil || !fi.Mode().IsRegular() || fi.Size() > maxResult {
		return result{}, false
	}
	f, err := os.Open(p.cfg.ResultFile)
	if err != nil {
		return result{}, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxResult+1))
	if err != nil || len(b) > maxResult {
		return result{}, false
	}
	var r result
	if json.Unmarshal(b, &r) != nil {
		return result{}, false
	}
	switch r.State {
	case StateRunning, StateOK, StateRolledBack, StateFailed, StateRefused:
	default:
		return result{}, false
	}
	return r, true
}

// Running is the version the node runs: node.running, else node (the floor). The second is what the
// install wrote before P7 and what a node that never rolled back has.
func (p *Part) running() uint64 {
	for _, name := range []string{"node.running", "node"} {
		b, err := os.ReadFile(filepath.Join(p.cfg.Versions, name))
		if err != nil {
			continue
		}
		if v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64); err == nil {
			return v
		}
	}
	return 0
}

func (p *Part) requestPath() string { return filepath.Join(p.cfg.RequestDir, requestName) }

func (p *Part) requestPending() bool {
	_, err := os.Lstat(p.requestPath())
	return err == nil
}

// Request is the one exact form of the request, "node <n>\n" (internal/upgrade.FormatRequest).
func Request(v uint64) []byte { return []byte("node " + strconv.FormatUint(v, 10) + "\n") }

// Step is one look: it releases a failed result when the target was seen cleared, and writes the request
// when everything the spec asks for holds. It is exported for the tests and for Run.
func (p *Part) Step() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.seen {
		return
	}
	res, haveRes := p.readResult()
	if p.target == 0 {
		if haveRes {
			p.released = res.key()
		}
		return
	}
	running := p.running()
	if p.target <= running || !p.cfg.Ready(p.target) || p.requestPending() {
		return
	}
	if haveRes && res.State == StateRunning && p.cfg.Now().Unix()-res.At < int64(unitLostAfter/time.Second) {
		return // the unit is working
	}
	if haveRes && res.Target == p.target && res.bad() {
		if res.transient() {
			// The unit could not even look yet (its hourly limit, a bundle it did not find). It is asked
			// again after a pause, counted from the unit's own clock so that a restart of the agent does
			// not turn the pause into a loop of starts.
			if p.cfg.Now().Unix()-res.At < int64(askAgainAfter/time.Second) {
				return
			}
		} else if res.key() != p.released {
			return // asked and answered badly: not again until the target was cleared
		}
	}
	if p.askedV == p.target && p.cfg.Now().Sub(p.askedAt) < askAgainAfter && !(haveRes && res.Target == p.target && res.At >= p.askedAt.Unix()) {
		return // asked a moment ago, and the unit has not answered yet
	}
	if err := p.writeRequest(p.target); err != nil {
		return // the next look tries again; nothing is lost by waiting
	}
	p.askedV, p.askedAt = p.target, p.cfg.Now()
}

// writeRequest writes the file whole or not at all: a temporary name in the same directory, then a
// rename, so the path unit never sees a half-written request. The mode is 0600; the unit is root.
func (p *Part) writeRequest(v uint64) error {
	// The unit removes the directory when it finds a link in its place (the path unit would follow it
	// for ever), so the agent makes it again, in its own tree, with the mode of dirs.conf.
	if err := os.MkdirAll(p.cfg.RequestDir, 0o700); err != nil {
		return err
	}
	tmp := filepath.Join(p.cfg.RequestDir, "."+requestName+".tmp")
	if err := os.WriteFile(tmp, Request(v), 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, p.requestPath()); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Heartbeat fills node_upgrade (Part).
func (p *Part) Heartbeat(hb *hubv1.Heartbeat) {
	p.mu.Lock()
	defer p.mu.Unlock()
	hb.NodeUpgrade = p.report()
}

func word(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0x20 && r < 0x7f && b.Len() < MaxError {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// report is where the upgrade stands, for the version asked for.
func (p *Part) report() *hubv1.NodeUpgrade {
	idle := &hubv1.NodeUpgrade{State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE}
	if !p.seen || p.target == 0 {
		return idle
	}
	requested := &hubv1.NodeUpgrade{Target: p.target, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED}
	res, have := p.readResult()
	now := p.cfg.Now()
	if have && res.State == StateRunning && res.Target == p.target {
		if now.Unix()-res.At >= int64(unitLostAfter/time.Second) {
			return &hubv1.NodeUpgrade{Target: p.target, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, Error: WordUnitLost}
		}
		return requested
	}
	if p.requestPending() {
		return requested
	}
	if p.askedV == p.target && now.Sub(p.askedAt) < askAgainAfter && !(have && res.Target == p.target && res.At >= p.askedAt.Unix()) {
		return requested // the unit took the file and has not written anything yet
	}
	if have && res.Target == p.target {
		switch res.State {
		case StateOK:
			return &hubv1.NodeUpgrade{Target: p.target, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_OK}
		case StateRolledBack:
			return &hubv1.NodeUpgrade{Target: p.target, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_ROLLED_BACK, Error: word(res.Error)}
		case StateFailed:
			return &hubv1.NodeUpgrade{Target: p.target, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, Error: word(res.Error)}
		case StateRefused:
			return &hubv1.NodeUpgrade{Target: p.target, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REFUSED, Error: word(res.Error)}
		}
	}
	if p.running() >= p.target {
		return &hubv1.NodeUpgrade{Target: p.target, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_OK}
	}
	return idle
}

// Transient says a refusal word is one that tells nothing about the version (see result.transient), for the
// test that holds the words to the unit's.
func Transient(word string) bool {
	return result{State: StateRefused, Error: word}.transient()
}
