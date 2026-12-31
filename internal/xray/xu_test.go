package xray

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"
)

// refuseCandidateTests makes the fake binary of every release but the running one refuse a config
// in `run -test`, as the v3 release of the lab does.
func refuseCandidateTests(r *rig, text string) {
	r.ctl.mu.Lock()
	defer r.ctl.mu.Unlock()
	r.ctl.onCall = func(c sock.CtlRun) error {
		if c.Op == sock.OpTest && c.Version != "v26.11.9" {
			return &CtlError{Exit: 23, Text: text}
		}
		return nil
	}
}

// XLAB-r1-1 (D106): an upgrade that the candidate release's test blocks leaves a healthy config on
// the running release exactly as it was (applied, no text), and the refusal appears only in the
// upgrade's own result: the config's id in failed_ids, the candidate's text in the manager's record.
func TestBlockedUpgradeOnACandidateRefusalLeavesTheConfigApplied(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.eventually("healthy", func() bool { return r.healthyConfigs() == 1 })
	const text = "candidate does not know this spelling"
	refuseCandidateTests(r, text)
	r.writeAllow("v26.11.9", "v26.11.10")
	if err := os.WriteFile(r.layout.Candidate(), []byte("v26.11.10 run-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.eventually("the upgrade is blocked", func() bool {
		u := r.hb().XrayUpgrade
		return u != nil && u.Blocked && u.Version == "v26.11.10"
	})
	if r.activeSlot() != "a" {
		t.Fatalf("the slot changed to %s", r.activeSlot())
	}
	if k, e := r.stateOf(1); k != kApplied || e != "" {
		t.Errorf("the config on the running release shows %v with text %q, want applied with none", k, e)
	}
	u := r.hb().XrayUpgrade
	if len(u.FailedIds) != 1 || !bytes.Equal(u.FailedIds[0], cid(1)) {
		t.Errorf("failed ids %x, want the one config", u.FailedIds)
	}
	r.stop() // the loop no longer writes the manager's records
	if got := r.m.upgrade.refusals[hexID(1)]; !strings.Contains(got, text) {
		t.Errorf("the upgrade's record of the refusal is %q, want the candidate's text", got)
	}
	if s := r.m.status[hexID(1)]; s == nil || s.kind != kApplied || s.err != "" {
		t.Errorf("status %+v", s)
	}
	// XU-r1-1: the hub's state carries ids only, so the text reaches the operator in the alert's detail.
	if d := r.alerts.Last("xray_upgrade_refusal"); !strings.Contains(d, text) || !strings.Contains(d, hexID(1)) {
		t.Errorf("the alert's detail is %q, want the config and the candidate's text", d)
	}
	// XU-r2-1: the text has a code of its own, so a blocked alert without text cannot hold it back.
	if d := r.alerts.Last("xray_upgrade_blocked"); d != "" {
		t.Errorf("xray_upgrade_blocked carries %q, want no detail", d)
	}
}

// XU-r1-2: the poll of xray.failed, which the root command writes, must not wipe what the node's own
// rebuild found for the same release: the texts stay and the ids are the union.
func TestPollOfFailedFileKeepsTheNodesOwnRefusals(t *testing.T) {
	r := newRig(t, nil)
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	r.eventually("healthy", func() bool { return r.healthyConfigs() == 1 })
	const text = "candidate does not know this spelling"
	refuseCandidateTests(r, text)
	r.writeAllow("v26.11.9", "v26.11.10")
	if err := os.WriteFile(r.layout.Failed(), []byte("v26.11.10\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(r.layout.Candidate(), []byte("v26.11.10 run-1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r.eventually("the node found the refusal", func() bool {
		u := r.hb().XrayUpgrade
		return u != nil && u.Blocked && len(u.FailedIds) == 1
	})
	time.Sleep(200 * time.Millisecond) // many polls (20 ms) with the file present
	u := r.hb().XrayUpgrade
	r.stop()
	if len(u.FailedIds) != 1 || !bytes.Equal(u.FailedIds[0], cid(1)) {
		t.Errorf("failed ids %x after the polls, want the node's one", u.FailedIds)
	}
	if got := r.m.upgrade.refusals[hexID(1)]; !strings.Contains(got, text) {
		t.Errorf("the polls wiped the refusal: %q", got)
	}
}

// XU-r1-3: a candidate's allow list is a candidate's verdict too: it is recorded for the upgrade's
// result and never stamped on a config of the running release, in the wanted fragment and in the
// carried one.
func TestCandidateAllowListRefusalIsNotStamped(t *testing.T) {
	r := newRig(t, nil)
	m := r.m
	tbl, err := xrayschema.For("v26.11.9")
	if err != nil {
		t.Fatal(err)
	}
	m.version = "v26.11.9"
	const cand = "v26.11.10"
	c := &cfgRec{hex: hexID(1), hash: "wanted", Fragment: []byte(bogusFrag())}
	m.wanted[c.hex] = c
	m.setStatus(c.hex, kApplied, "", "old")
	rb := &rebuildReq{reason: rbUpgrade, version: cand}
	if _, ok, fatal := m.renderForRebuild(context.Background(), rb, cand, tbl, "b", c, FirstPort); ok || fatal {
		t.Fatalf("a refused wanted fragment was rendered: ok=%v fatal=%v", ok, fatal)
	}
	if rb.refused[c.hex] == "" {
		t.Error("the candidate's refusal of the wanted fragment was not recorded")
	}
	if s := m.status[c.hex]; s == nil || s.kind != kApplied || s.err != "" {
		t.Errorf("the wanted fragment's refusal reached the status: %+v", s)
	}
	rb = &rebuildReq{reason: rbUpgrade, version: cand}
	old := &runRec{ID: c.hex, Hash: "old", Frag: []byte(bogusFrag())}
	if _, ok, fatal := m.carryRunning(context.Background(), rb, cand, tbl, "b", c, old, FirstPort); ok || fatal {
		t.Fatalf("a refused carried fragment was rendered: ok=%v fatal=%v", ok, fatal)
	}
	if rb.refused[c.hex] == "" {
		t.Error("the candidate's refusal of the carried fragment was not recorded")
	}
	if s := m.status[c.hex]; s == nil || s.kind != kApplied || s.err != "" {
		t.Errorf("the carried fragment's refusal reached the status: %+v", s)
	}
}

// XU-r1-4: a block that the candidate's refusal did not cause does not name a config whose carried
// fragment went into the new slot; one that is missing from the slot is named with its text.
func TestBlockNamesOnlyTheConfigsMissingFromTheSlot(t *testing.T) {
	r := newRig(t, nil)
	m := r.m
	rb := &rebuildReq{reason: rbUpgrade, version: "v26.11.10",
		refused: map[string]string{hexID(1): "wanted refused", hexID(2): "both refused"},
		inSlot:  map[string]bool{hexID(1): true}}
	m.upgrade = upgradeState{version: "v26.11.10"}
	m.reportRefusals(rb)
	if len(m.upgrade.failed) != 1 || !bytes.Equal(m.upgrade.failed[0], cid(2)) || m.upgrade.refusals[hexID(2)] != "both refused" || len(m.upgrade.refusals) != 1 {
		t.Errorf("failed %x refusals %v, want config 2 only", m.upgrade.failed, m.upgrade.refusals)
	}
	// A block before the render ended (no slot set yet) names nobody and keeps the root's ids.
	m.upgrade = upgradeState{version: "v26.11.10", failed: [][]byte{cid(3)}}
	m.reportRefusals(&rebuildReq{version: "v26.11.10", refused: map[string]string{hexID(1): "x"}})
	if len(m.upgrade.failed) != 1 || !bytes.Equal(m.upgrade.failed[0], cid(3)) {
		t.Errorf("failed %x, want the root's id kept", m.upgrade.failed)
	}
}
