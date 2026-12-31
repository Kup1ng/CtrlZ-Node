package xray

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// While state.json cannot be saved nothing goes into Xray: after a restart the agent would
// not know that it runs. The panel is told why the change waits.
func TestNothingGoesInWhileTheStateCannotBeSaved(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	c := wantedRecOf(1, vless("198.51.100.7"))
	m.want(c)
	// A directory where the file belongs is a disk that refuses the write.
	_ = os.Remove(m.statePath("state.json"))
	if err := os.MkdirAll(m.statePath("state.json"), 0o700); err != nil {
		t.Fatal(err)
	}
	if m.saveState() == nil {
		t.Fatal("the write was not refused")
	}
	m.reconcile(ctx)
	if n := len(r.ctl.ops(sock.OpAddOut)); n != 0 || m.running(c.hex) != nil {
		t.Errorf("%d adds, running %+v", n, m.running(c.hex))
	}
	if got := m.waiting(c); got != diskText {
		t.Errorf("shown %q", got)
	}
	// Nor does a rebuild of the slot start, and waiting costs it no try.
	m.queueRebuild(rbBase, "")
	m.runRebuild(ctx)
	if m.rb == nil || m.rb.tries != 0 || m.st.Slot != "a" {
		t.Errorf("rebuild %+v in slot %s", m.rb, m.st.Slot)
	}
}

// startSpy runs a check at the moment a slot is started.
type startSpy struct {
	*fakeUnits
	onStart func()
}

func (u *startSpy) Start(ctx context.Context, slot string) error {
	if u.onStart != nil {
		u.onStart()
	}
	return u.fakeUnits.Start(ctx, slot)
}

// The list that dns reads is renewed before the new process listens: under the old list a port
// that the change freed would still be taken for the location that left.
func TestTheNewListIsPublishedBeforeTheReplacedSetStarts(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.Tick = time.Hour })
	u := &startSpy{fakeUnits: r.units}
	r.opts.Units = u
	r.m = r.newManager()
	m, ctx := r.inHand()
	run := runOf(1, 1, FirstPort, vless("198.51.100.7"))
	m.want(wantedRecOf(1, vless("198.51.100.7")))
	m.st.Running = []runRec{run}
	m.publish()
	if l := r.locs(); l == nil || len(l.Configs) != 1 {
		t.Fatalf("before: %+v", l)
	}
	listed := -1
	u.onStart = func() { listed = len(r.locs().Configs) }
	if !m.replaceSet(ctx, func() bool { m.st.Running = nil; return true }) {
		t.Fatal("the set was not replaced")
	}
	if listed != 0 {
		t.Errorf("%d configs listed when the new process started", listed)
	}
}
