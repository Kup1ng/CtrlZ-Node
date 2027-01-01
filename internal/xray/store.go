package xray

import (
	"bytes"
	"encoding/json"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
)

// The files of the manager (7.5). Everything under dir is the agent's alone (mode
// 0700 directory, 0600 files): the fragments hold the credentials of the exits.
//
//	wanted.json      the configs the hub wants, with their fragments
//	state.json       the active slot, the running set, drains, the trial and the marks
//	good/<id>.json   the last good fragment of a config

// maxStateFile bounds what is read back: 64 configs of 32 KiB, twice, with room.
const maxStateFile = 8 << 20

// retiredRec is an older generation that still carries connections until Until.
type retiredRec struct {
	Rec   runRec `json:"rec"`
	Until int64  `json:"until"` // unix nanoseconds
}

// drainRec is the slot that an upgrade or rebuild left behind (7.7 step 5).
type drainRec struct {
	Slot    string   `json:"slot"`
	Version string   `json:"version"`
	Running []runRec `json:"running"`
	Until   int64    `json:"until"`
}

// trialRec is the write-ahead record of a live add (7.5 step 2): config, hash, boot
// and the PID of the process it was added to, so a restart of the agent can tell a
// trial that the slot survived from one that ended it.
type trialRec struct {
	Rec  runRec `json:"rec"`
	Boot string `json:"boot"`
	PID  int    `json:"pid"`
}

// persisted is state.json.
type persisted struct {
	Slot    string       `json:"slot"`    // active slot, "a" when lost (7.7 step 6)
	Version string       `json:"version"` // its release
	Running []runRec     `json:"running"`
	Retired []retiredRec `json:"retired,omitempty"`
	Drain   *drainRec    `json:"drain,omitempty"`
	// Held is the changes that wait because an exit did not answer, by config id.
	Held map[string]heldRec `json:"held,omitempty"`
	// Leaving is what was removed or replaced and may still be in a slot's process.
	Leaving []leavingRec `json:"leaving,omitempty"`
	// Stale: the last write of the active slot's file failed, so it may name what Running
	// does not. Until it is written no leaving record of that slot is dropped.
	Stale bool `json:"stale_file,omitempty"`
	// NodeAddrs are the addresses of the last NodeConfig, which the base of a slot file
	// refuses (7.4): a file written before the panel is heard again holds them too.
	NodeAddrs []netip.Addr      `json:"node_addrs,omitempty"`
	Trial     *trialRec         `json:"trial,omitempty"`
	Crashed   map[string]string `json:"crashed,omitempty"` // config id -> hash of the fragment that ended the process
	Gens      map[string]int    `json:"gens,omitempty"`    // last generation of each config
	// Restore is the configs whose good/ fragment is owed a -test before it goes back into the
	// slot (config id to the hash of the good fragment). A third end or a failed start puts a
	// config here when the ctl gave no verdict: the binary is never handed a fragment nothing
	// judged, and the entry is kept in state.json so an agent restart does not forget it
	// (B5 r1-1, r1-4).
	Restore map[string]string `json:"restore,omitempty"`
	// RestoreFailed is, for the same configs, the hash of the fragment that ended the process.
	// An edit into another fragment ends the debt instead of being held out behind it.
	RestoreFailed map[string]string `json:"restore_failed,omitempty"`
	// RestoreFailedAcc is the accepted list (accKey) that fragment ran under: the fragment hash
	// does not cover it, so an edit of the list alone is told from the fragment that failed.
	RestoreFailedAcc map[string]string `json:"restore_failed_acc,omitempty"`
	// RestoreStart marks the debts that a failed start wrote. A failed start ends the process
	// for the whole slot and marks no config, so the fragment such a debt names ran but was not
	// judged: it stays held out until the good fragment is back, and nothing that comes out of
	// the restore is stamped on it (XD r1-4).
	RestoreStart map[string]bool `json:"restore_start,omitempty"`
	// RestoreSearch marks the debts that the crash search wrote when it took a config out (7.5
	// step 4). Such a debt is dropped when what is wanted is still what was taken out.
	RestoreSearch map[string]bool `json:"restore_search,omitempty"`
	// BaseSig is the signature of the base (the blocked ranges) that the active slot's
	// process was started with: the slots outlive the agent, so a change of the node
	// addresses while the agent was down is found by comparing it at the next start.
	BaseSig string `json:"base_sig,omitempty"`
	// Bare: the process of the active slot started with no exit, or was switched to with none
	// from one that was bare, and none has gone in since, so a switch away from it has no
	// connections made beside an exit to drain (7.5 step 5). The zero value means
	// "may have carried one": a lost state, or one from an agent before this field, must not get
	// a running slot stopped under its connections.
	Bare bool `json:"bare,omitempty"`
	// CandidateRun is the run id of the last xray.candidate this agent acted on.
	CandidateRun string `json:"candidate_run,omitempty"`
	// Healthy is what the last list called healthy and of which process, for an agent that
	// starts over that very process (keep.go). An older agent ignores it.
	Healthy *healthyRec `json:"healthy,omitempty"`
}

// wantedFile is wanted.json.
type wantedFile struct {
	Configs []wantedRec `json:"configs"`
}

type wantedRec struct {
	ID       string   `json:"id"`
	Location uint32   `json:"loc"`
	Tag      string   `json:"tag"`
	Priority uint32   `json:"prio"`
	Fragment []byte   `json:"frag"`
	Accepted []string `json:"accepted,omitempty"`
}

// goodRec is good/<id>.json.
type goodRec struct {
	Hash     string `json:"hash"`
	Frag     []byte `json:"frag"`
	Location uint32 `json:"loc"`
	Priority uint32 `json:"prio"`
	Stateful bool   `json:"stateful,omitempty"`
	// Accepted is the list the fragment was accepted with: a restored good fragment is judged
	// by it and not by the list of the newer fragment that ended the process (B5 r3-2).
	Accepted []string `json:"accepted,omitempty"`
	// Unproven: no quiet hour has called it good. It is kept so that a failed start and the search
	// can bring the exit back (keepUntried); a third end does not take it for good settings.
	Unproven bool `json:"unproven,omitempty"`
}

// writeFile writes atomically: a temporary file in the directory, then a rename, so
// a crash leaves the old file or the new one and never half of either.
func writeFile(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := f.Name()
	ok := false
	defer func() {
		if !ok {
			_ = f.Close()
			_ = os.Remove(name)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Chmod(mode); err != nil && !errors.Is(err, errors.ErrUnsupported) {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return nil
}

// decodeJSON reads one of the manager's files.
func decodeJSON(s fileStore, path string, v any) error {
	b, err := s.read(path)
	if err != nil {
		return err
	}
	return json.NewDecoder(bytes.NewReader(b)).Decode(v)
}

func (m *Manager) statePath(name string) string { return filepath.Join(m.opt.StateDir, name) }
func (m *Manager) goodPath(id string) string {
	return filepath.Join(m.opt.StateDir, "good", id+".json")
}

func (m *Manager) saveState() error {
	if m.staged {
		return nil // replaceSet saves what it commits, or nothing
	}
	// Whatever path put an exit in, its record ends Bare. The trial record is saved before the
	// add, so a crash cannot leave a process with an exit under a record that says bare.
	if len(m.st.Running) > 0 || len(m.st.Retired) > 0 || m.st.Trial != nil {
		m.st.Bare = false
	}
	m.st.Held = m.heldRecords()
	b, err := json.Marshal(&m.st)
	if err != nil {
		return err
	}
	err = m.files.write(m.statePath("state.json"), b, 0o600)
	if err != nil && !m.stateBad && !m.st.Stale {
		m.opt.Alert.Alert(alert.Alert{Code: "xray_slot_file_failed", Detail: "the state of the Xray slots could not be saved"})
	}
	m.stateBad = err != nil
	m.gated = m.gated || m.stateBad
	return err
}

func (m *Manager) loadState() {
	var p persisted
	if err := decodeJSON(m.files, m.statePath("state.json"), &p); err == nil {
		m.st = p
	}
	m.fillMaps()
	m.loadHolds()
}

// fillMaps gives the state read from JSON what the rest of the manager takes for there.
func (m *Manager) fillMaps() {
	// With the state lost, slot a and the lowest allowed version (7.7 step 6): the
	// version is filled by the first start, which reads the allow file.
	if m.st.Slot != "a" && m.st.Slot != "b" {
		m.st.Slot = "a"
	}
	if m.st.Crashed == nil {
		m.st.Crashed = map[string]string{}
	}
	if m.st.Restore == nil {
		m.st.Restore = map[string]string{}
	}
	if m.st.RestoreFailed == nil {
		m.st.RestoreFailed = map[string]string{}
	}
	if m.st.RestoreFailedAcc == nil {
		m.st.RestoreFailedAcc = map[string]string{}
	}
	if m.st.RestoreStart == nil {
		m.st.RestoreStart = map[string]bool{}
	}
	if m.st.RestoreSearch == nil {
		m.st.RestoreSearch = map[string]bool{}
	}
	if m.st.Gens == nil {
		m.st.Gens = map[string]int{}
	}
}

func (m *Manager) saveWanted(cs []*cfgRec) {
	f := wantedFile{}
	for _, c := range cs {
		f.Configs = append(f.Configs, wantedRec{ID: c.hex, Location: c.Location, Tag: c.Tag,
			Priority: c.Priority, Fragment: c.Fragment, Accepted: c.Accepted})
	}
	b, err := json.Marshal(f)
	if err == nil {
		err = m.files.write(m.statePath("wanted.json"), b, 0o600)
	}
	// Written again until it works (rewriteStale): the hub does not resend an unchanged config,
	// and the older file still holds the credential of an exit that was removed since (7.5),
	// which `upgrade xray` would also test. It shuts no gate: nothing runs from this file.
	if err != nil && !m.wantedBad && !m.st.Stale && !m.stateBad {
		m.opt.Alert.Alert(alert.Alert{Code: "xray_slot_file_failed", Detail: "the list of wanted Xray configs could not be saved"})
	}
	m.wantedBad = err != nil
}

func (m *Manager) readGood(id string) (goodRec, bool) {
	var g goodRec
	if decodeJSON(m.files, m.goodPath(id), &g) != nil || len(g.Frag) == 0 {
		return goodRec{}, false
	}
	return g, true
}

func (m *Manager) writeGood(r runRec) { m.saveGood(r.ID, goodOf(r)) }

func goodOf(r runRec) goodRec {
	return goodRec{Hash: r.Hash, Frag: r.Frag, Location: r.Location, Priority: r.Priority, Stateful: r.Stateful, Accepted: r.Accepted}
}

// keepUntried writes down the running generation of a config that has no good file, before
// something takes it out of the process. With no file the exit would be gone from the node, and
// an edit that waits for its answer would go in as a first add, which needs none (7.5).
func (m *Manager) keepUntried(r runRec) goodRec {
	g := goodOf(r)
	g.Unproven = true
	m.saveGood(r.ID, g)
	return g
}

func (m *Manager) saveGood(id string, g goodRec) {
	b, _ := json.Marshal(g)
	_ = m.files.write(m.goodPath(id), b, 0o600)
}

func (m *Manager) deleteGood(id string) { m.files.remove(m.goodPath(id)) }

// sweepGood leaves good/, which holds credentials, to what is wanted or runs. The statuses that
// name the others are in memory: after a restart of the agent only the directory still knows of
// a config that was not running when it was removed.
func (m *Manager) sweepGood() {
	for _, name := range m.files.list(filepath.Join(m.opt.StateDir, "good")) {
		if id, ok := strings.CutSuffix(name, ".json"); ok && m.wanted[id] == nil && m.running(id) == nil {
			m.deleteGood(id)
		}
	}
}
