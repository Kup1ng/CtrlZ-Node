package querypath_test

// What the Heartbeats of one case window say, read for the flood lab
// (flood_lab_test.go). It is here, with no build tag, so that the judgement has a
// test of its own: the lab runs only in its network namespace.

import (
	"encoding/hex"
	"fmt"
	"slices"
	"testing"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// beats is what the Heartbeats of a window say of the node's resolve paths.
type beats struct {
	// seen counts the Heartbeats that list a path. One that lists none says
	// nothing of any (an unmeasured path is left out, T-573).
	seen int
	// unhealthy are the paths reported down, and "isolated" if the node said so.
	unhealthy []string
}

func readBeats(msgs []*hubv1.NodeMessage) beats {
	var b beats
	for _, m := range msgs {
		hb := m.GetHeartbeat()
		if hb == nil {
			continue
		}
		if len(hb.Upstreams) > 0 {
			b.seen++
		}
		if hb.Isolated {
			b.unhealthy = append(b.unhealthy, "isolated")
		}
		for _, u := range hb.Upstreams {
			if !u.Healthy {
				b.unhealthy = append(b.unhealthy, hex.EncodeToString(u.Id[:2]))
			}
		}
	}
	slices.Sort(b.unhealthy)
	b.unhealthy = slices.Compact(b.unhealthy)
	return b
}

// problem is why the window does not show a node that kept its paths, or "". A
// window with no Heartbeat shows nothing: an agent that stalled under the flood
// would otherwise pass as one that reported no path down.
func (b beats) problem() string {
	switch {
	case b.seen == 0:
		return "no Heartbeat arrived, so nothing says the resolve paths stayed healthy"
	case len(b.unhealthy) != 0:
		return fmt.Sprintf("a heartbeat reported %v", b.unhealthy)
	}
	return ""
}

// Mutations: a window without a Heartbeat is judged quiet; a Heartbeat that lists
// no path counts as one that does; a down path or Isolated is not reported.
func TestAFloodWindowWithoutAHeartbeatFails(t *testing.T) {
	beat := func(isolated bool, up ...bool) *hubv1.NodeMessage {
		hb := &hubv1.Heartbeat{Isolated: isolated}
		for i, h := range up {
			hb.Upstreams = append(hb.Upstreams, &hubv1.UpstreamHealth{Id: []byte{byte(i + 1), 0}, Healthy: h})
		}
		return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: hb}}
	}
	other := &hubv1.NodeMessage{Body: &hubv1.NodeMessage_ApplyResult{ApplyResult: &hubv1.ApplyResult{}}}
	for name, c := range map[string]struct {
		msgs []*hubv1.NodeMessage
		bad  bool
	}{
		"nothing":             {nil, true},
		"no heartbeat":        {[]*hubv1.NodeMessage{other}, true},
		"no path listed":      {[]*hubv1.NodeMessage{beat(false)}, true},
		"healthy":             {[]*hubv1.NodeMessage{other, beat(false, true, true)}, false},
		"a path down once":    {[]*hubv1.NodeMessage{beat(false, true), beat(false, false)}, true},
		"isolated, no path":   {[]*hubv1.NodeMessage{beat(false, true), beat(true)}, true},
		"isolated and listed": {[]*hubv1.NodeMessage{beat(true, true)}, true},
	} {
		if got := readBeats(c.msgs).problem(); (got != "") != c.bad {
			t.Errorf("%s: %q, want a problem %v", name, got, c.bad)
		}
	}
}
