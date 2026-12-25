package xray

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// A control service that does not know the release is named as such: the word about no answer
// sent the operator after the wrong cause. Each cause replaces the other, and the change goes in
// once the release is known.
func TestAReleaseTheControlServiceDoesNotKnowIsNamed(t *testing.T) {
	r := newRig(t, nil)
	unknown := &CtlError{Exit: xrayrun.CtlNotJudged, Text: xrayrun.RefusedRelease}
	r.setTestAnswer(func() error { return unknown })
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	says := func(want string) {
		t.Helper()
		r.eventually("the config says: "+want, func() bool {
			_, text := r.stateOf(1)
			return text == want
		})
	}
	says(unknownText)
	r.setTestAnswer(func() error { return errors.New("xray: ctl.sock does not answer") })
	says(noWordText)
	r.setTestAnswer(func() error { return unknown })
	says(unknownText)
	r.setTestAnswer(nil)
	r.waitState(1, kApplied)
}

type oneAnswer struct {
	err  error
	asks []sock.CtlRun
}

func (o *oneAnswer) Do(_ context.Context, r sock.CtlRun) error {
	o.asks = append(o.asks, r)
	return o.err
}

// CheckRelease is one test of a configuration with no config, and each way it can fail is said
// in words an operator can act on.
func TestCheckRelease(t *testing.T) {
	for name, c := range map[string]struct {
		err  error
		want string
	}{
		"accepted":          {},
		"release not known": {&CtlError{Exit: xrayrun.CtlNotJudged, Text: xrayrun.RefusedRelease}, "systemctl restart ctrlz-xrayctl"},
		"binary not run":    {&CtlError{Exit: xrayrun.CtlNoRun, Text: "the binary did not run"}, "cannot run the binary"},
		"base refused":      {&CtlError{Exit: 23, Text: "no"}, "refuses the base configuration"},
		"cancelled":         {&CtlError{Exit: xrayrun.CtlNotJudged, Text: "cancelled"}, "got no answer"},
		"no socket":         {errors.New("xray: ctl.sock does not answer"), "got no answer"},
	} {
		ctl := &oneAnswer{err: c.err}
		err := CheckRelease(context.Background(), ctl, xrayrun.DefaultLayout(), "", "v26.11.9")
		if (err == nil) != (c.want == "") || (err != nil && !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		if len(ctl.asks) != 1 || ctl.asks[0].Op != sock.OpTest || ctl.asks[0].Version != "v26.11.9" || len(ctl.asks[0].Stdin) == 0 {
			t.Errorf("%s: asked %+v", name, ctl.asks)
		}
	}
}
