package xray

import (
	"bytes"
	"os"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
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
}
