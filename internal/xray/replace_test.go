package xray

// What the walk does not look at, on the same fake node (walk_fake_test.go).

import (
	"bytes"
	"context"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// The base of a slot file refuses the node's addresses (7.4). Removals and a changed set are
// written also before the panel is heard again, so the last NodeConfig's addresses are kept.
func TestAFileWrittenBeforeThePanelIsHeardRefusesTheNodesAddresses(t *testing.T) {
	w := newWorld(false, false)
	nc := &hubv1.NodeConfig{Version: 9, ProxyAdvertisedIp: []byte{5, 6, 7, 8}}
	for n := byte(1); n <= 2; n++ {
		nc.XrayConfigs = append(nc.XrayConfigs, xc(n, uint32(n), 1, w.frag(n, w.wanted[n])))
	}
	w.m.Config(nc)
	w.m.step(context.Background())
	w.restart(false)
	if w.m.cur != nil {
		t.Fatal("the new agent has heard the panel")
	}
	w.files.files[w.layout.SlotJSON(w.m.st.Slot)] = nil
	if err := w.m.writeActive(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(w.files.files[w.layout.SlotJSON(w.m.st.Slot)], []byte("5.6.7.8")) {
		t.Fatal("the file lets the exit reach an address of the node")
	}
}

// unitAlerts counts what is said about a unit that cannot be read.
type unitAlerts struct {
	alert.Memory
	unread int
}

func (u *unitAlerts) Alert(a alert.Alert) {
	if strings.HasPrefix(a.Detail, "the service manager does not answer") {
		u.unread++
	}
	u.Memory.Alert(a)
}

// While the unit cannot be read nothing goes in, and the operator is told once a stretch.
func TestAUnitThatCannotBeReadIsSaidOnce(t *testing.T) {
	w := newWorld(false, false)
	said := &unitAlerts{}
	w.m.opt.Alert = said
	for stretch := 1; stretch <= 2; stretch++ {
		w.silent = true
		w.settle(5)
		if said.unread != stretch {
			t.Fatalf("stretch %d: said %d times", stretch, said.unread)
		}
		w.silent = false
		w.settle(2)
	}
}

// Nothing is added whose trial is on no record: the process could not be told from one that the
// trial ended.
func TestAnAddWaitsWhenItsTrialCannotBeRecorded(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	c := wantedRecOf(1, vless("198.51.100.7"))
	m.want(c)
	r.ctl.onCall = func(call sock.CtlRun) error {
		if call.Op == sock.OpTest {
			// The disk fails between the test of the add and the record of it.
			_ = os.Remove(m.statePath("state.json"))
			_ = os.MkdirAll(m.statePath("state.json"), 0o700)
		}
		return nil
	}
	m.reconcile(ctx)
	if len(r.ctl.ops(sock.OpAddOut)) != 0 || m.running(c.hex) != nil || m.st.Trial != nil {
		t.Errorf("added with no record: running %+v, trial %+v", m.running(c.hex), m.st.Trial)
	}
}

// decide changes memory only. state.json has the new set once the file has it, so an agent that is
// stopped while the set is decided finds the set that runs.
func TestASetBeingDecidedIsNotOnRecord(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	m.st.Running = []runRec{runOf(1, 1, FirstPort, vless("198.51.100.7"))}
	seen := -1
	m.replaceSet(ctx, func() bool {
		m.st.Running = nil
		_ = m.saveState()
		seen = len(r.persisted().Running)
		return true
	})
	if seen != 1 || len(r.persisted().Running) != 0 {
		t.Errorf("on record while decided: %d, after: %d", seen, len(r.persisted().Running))
	}
}

// An agent that was stopped between the file of a passed add and the record of it: the file names a
// generation that only the trial knows, and the trial ends with the start of the new agent.
func TestANewAgentWritesTheFileOverTheTrialItEnds(t *testing.T) {
	w := newWorld(false, false)
	m := w.m
	next := m.st.Running[0]
	next.Gen, next.Port = 2, FirstPort+2
	m.st.Trial = &trialRec{Rec: next, Boot: "boot", PID: w.units["a"].pid}
	if err := m.saveState(); err != nil {
		t.Fatal(err)
	}
	if err := m.writeSlotFiles("a", m.version, append(slices.Clone(m.st.Running), next)); err != nil {
		t.Fatal(err)
	}
	w.manager()
	w.m.recover(context.Background())
	if bytes.Contains(w.files.files[w.layout.SlotJSON("a")], []byte(inTag(next.ID, next.Gen))) {
		t.Error("the file still names a generation that no record does")
	}
}

// While state.json cannot be saved it may name an older generation as the one that runs.
func TestAnOlderGenerationStaysWhileTheStateCannotBeSaved(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	m.st.Retired = []retiredRec{{Rec: runOf(1, 1, FirstPort, vless("198.51.100.7")), Until: 1}}
	m.stateBad = true
	m.expireRetired(ctx, time.Now())
	if len(m.st.Retired) != 1 || r.called(sock.OpRmIn, "a", hexID(1)) {
		t.Errorf("retired %+v", m.st.Retired)
	}
}

// A rebuild that the node cannot carry out now costs no try.
func TestARebuildWaitsWhileTheUnitCannotBeRead(t *testing.T) {
	r := newRig(t, nil)
	m, ctx := r.inHand()
	m.queueRebuild(rbBase, "")
	m.unread = true
	for range 4 {
		m.runRebuild(ctx)
	}
	if m.rb == nil || m.rb.tries != 0 || !m.rb.retryAt.IsZero() || m.st.Slot != "a" {
		t.Errorf("rebuild %+v in slot %s", m.rb, m.st.Slot)
	}
}

// The search holds a config whatever is wanted of it by now, and says so about what is wanted: the
// panel shows the text of a state about another fragment to nobody.
func TestAConfigTheSearchHoldsSaysSoOfItsNewFragment(t *testing.T) {
	m, _ := newRig(t, nil).inHand()
	c := wantedRecOf(1, vless("198.51.100.9"))
	m.want(c)
	m.searchOut = []searchRec{{id: c.hex, hash: "the one that ran"}}
	m.st.Restore[c.hex] = "good"
	m.setStatus(c.hex, kRefused, "crash_suspect", "the one that ran")
	if got := m.waiting(c); got != "crash_suspect" {
		t.Errorf("shown %q", got)
	}
}

// A disk that refuses one write can take the next before a tick comes. What the gate held back in
// between is taken up all the same.
func TestAFaultThatEndsBeforeTheTickStillLetsTheChangeIn(t *testing.T) {
	w := newWorld(false, false)
	// The step saves the node addresses before it looks at the configs, and that write is the one
	// that is refused. The last save of the pass works again.
	w.m.st.NodeAddrs = []netip.Addr{netip.MustParseAddr("192.0.2.9")}
	w.files.blip, w.files.onlyBlip = 1, "state.json"
	w.want(1, "198.51.100.11")
	w.config()
	w.step()
	if got := w.running(1); got != "198.51.100.1" || w.files.blip != 0 || w.m.stateBad {
		t.Fatalf("the change was not held back by a fault that has ended: runs %q, refused %d, bad %v", got, w.files.blip, w.m.stateBad)
	}
	w.settle(3)
	if got := w.running(1); got != "198.51.100.11" {
		t.Fatalf("the change that waited never went in: config 1 runs %q", got)
	}
}
