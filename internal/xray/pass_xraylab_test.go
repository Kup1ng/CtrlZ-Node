//go:build ctrlz_xraylab

package xray_test

// Health during a pass (p4b-proxy 7.5, lane PROXYPLACES), against the real Xray: the trial of each config
// holds the loop for its wait, and the first one has to be shown to the hub before the last is in.

import (
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

// Mutation: the Heartbeat's view not rebuilt in the look between two configs.
func TestLabTheHeartbeatShowsAConfigWhileThePassGoesOn(t *testing.T) {
	lab := xraylab.New(t, nil)
	var cs []*hubv1.XrayConfig
	for i := byte(1); i <= 3; i++ {
		exit := xraylab.NewExit(t, "pass"+string('0'+i))
		cs = append(cs, xraylab.XC(i, uint32(i), 1, exit.Fragment()))
	}
	lab.Start()
	lab.Config(cs...)
	lab.Eventually("config 1 healthy in the Heartbeat while config 3 is not applied", func() bool {
		first, ok := lab.State(1)
		third, has := lab.State(3)
		return ok && first.Healthy && (!has || third.Kind != hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_APPLIED)
	})
}
