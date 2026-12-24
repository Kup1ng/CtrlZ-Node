package upgrade

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/nodeupgrade"
)

// The agent reads result.json and writes the request without importing this package (it is the agent's,
// unprivileged). The words they share are held to each other here, so a rename on one side is a failing
// test and not a node that never reports its upgrade.
func TestAgentSharesTheUnitsWords(t *testing.T) {
	for got, want := range map[string]string{
		nodeupgrade.StateRunning: StateRunning, nodeupgrade.StateOK: StateOK, nodeupgrade.StateRolledBack: StateRolledBack,
		nodeupgrade.StateFailed: StateFailed, nodeupgrade.StateRefused: StateRefused,
	} {
		if got != want {
			t.Errorf("the agent reads state %q, the unit writes %q", got, want)
		}
	}
	if string(nodeupgrade.Request(23)) != string(FormatRequest(23)) {
		t.Fatalf("the agent writes %q, the unit reads %q", nodeupgrade.Request(23), FormatRequest(23))
	}
	if v, err := ParseRequest(nodeupgrade.Request(23)); err != nil || v != 23 {
		t.Fatal("the unit refuses the agent's request")
	}
	for _, w := range []string{ErrRateLimit, ErrNoBundle, ErrNoNote} {
		if !nodeupgrade.Transient(w) {
			t.Errorf("%s must be a transient refusal for the agent", w)
		}
	}
	for _, w := range []string{ErrBadRequest, ErrNoInstall, ErrNotAbove, ErrBelowFloor, ErrFailedBefore, ErrVerify, ErrApply, ErrUnitFailed, ErrNotServing, ErrAgent, ErrSOA, ErrPolicy} {
		if nodeupgrade.Transient(w) {
			t.Errorf("%s must not be retried by the agent on its own", w)
		}
	}
}
