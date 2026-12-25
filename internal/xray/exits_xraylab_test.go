//go:build ctrlz_xraylab

package xray_test

// Exits that are removed and exits that do not answer (p4b-proxy 7.5), against the real Xray. The fake
// runner cannot show that the real process closes a removed exit's port while it lives, that a
// connection of another exit goes on through the switch that ends the removed one, or that the process
// comes back from its slot file without it.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

// statefulExit is an exit's fragment with a key that the allow list does not know and the admin accepted:
// Xray ignores it, and the manager treats the config as stateful (it changes through the idle slot), as it
// does a wireguard or a hysteria exit, which the lab cannot serve.
func statefulExit(n byte, loc uint32, e *xraylab.Exit) (*hubv1.XrayConfig, string) {
	frag := fmt.Sprintf(`{"outbounds":[{"protocol":"socks","settings":{"address":"127.0.0.1","port":%d,"ctrlzLabUnknownKey":1}}]}`, e.Port())
	c := xraylab.XC(n, loc, 1, frag)
	c.AcceptedUnknown = []string{"outbounds[0].settings.ctrlzLabUnknownKey"}
	return c, frag
}

// namesExit reports whether a slot file holds an outbound to the port of e.
func namesExit(slotJSON string, e *xraylab.Exit) bool {
	p := `"port":` + strconv.Itoa(e.Port())
	return strings.Contains(slotJSON, p+"}") || strings.Contains(slotJSON, p+",")
}

// inSlot reports whether the list that dns reads names config n in the slot.
func inSlot(lab *xraylab.Lab, n byte, slot string) bool {
	addr, _, ok := lab.Pub.Socks(n)
	return ok && strings.HasPrefix(addr, xray.SlotAddr(slot)+":")
}

// A stateful exit is removed: its port closes while the old process still runs, a connection that another
// exit carries in that process goes on through the switch, and the drain then ends the process that held
// the removed exit, within the drain time.
//
// Mutation: leaving the removed inbound to the end of the drain fails the check that slot a still runs;
// stopping the old slot at the switch fails the connection.
func TestLabRemovedExitLeavesTheRunningProcess(t *testing.T) {
	lab := xraylab.New(t, func(tm *xray.Timing) { tm.Drain = 10 * time.Second; tm.RemoveBy = time.Minute })
	e1, e2 := xraylab.NewExit(t, "exit1"), xraylab.NewExit(t, "exit2")
	sink := xraylab.NewSink(t, "127.0.0.1:0")
	const target = "192.0.2.9"
	e1.Route(target+":80", sink.Addr.String())
	lab.Start()
	f1 := e1.Fragment()
	c2, f2 := statefulExit(2, 2, e2)
	lab.Config(xraylab.XC(1, 1, 1, f1), c2)
	lab.WaitApplied(1, f1)
	lab.WaitApplied(2, f2)
	lab.WaitHealthy(1)
	lab.WaitHealthy(2)
	socks1, socks2 := lab.Socks(1), lab.Socks(2)
	if !xraylab.Reach(socks2, "before") || !e2.SawHost("before.lab") {
		t.Fatal("the config that is to be removed does not reach its exit")
	}

	conn, err := xraylab.Connect(socks1, target, 80)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	if _, err := conn.Write([]byte("ping\n")); err != nil {
		t.Fatal(err)
	}
	greeting := make([]byte, len(sink.Banner))
	if _, err := io.ReadFull(conn, greeting); err != nil || string(greeting) != sink.Banner {
		t.Fatalf("the connection through the other exit is not up: %q %v", greeting, err)
	}

	starts := lab.Sup.Starts("a")
	lab.Config(xraylab.XC(1, 1, 1, f1))
	lab.Eventually("the removed exit's port is closed", func() bool { return !xraylab.Dialable(socks2) })
	if !lab.Sup.Active("a") {
		t.Fatal("the port closed only because its process was stopped")
	}
	lab.Eventually("the switch to slot b", func() bool { return inSlot(lab, 1, "b") })
	if _, _, ok := lab.Pub.Socks(2); ok {
		t.Fatal("the removed config is still in the locations list")
	}
	if namesExit(lab.SlotJSON("a"), e2) || namesExit(lab.SlotJSON("b"), e2) {
		t.Fatal("a slot file still holds the removed exit")
	}
	if _, err := conn.Write([]byte("still\n")); err != nil {
		t.Fatalf("the switch cut the connection of another exit: %v", err)
	}
	lab.Eventually("the open connection of the other exit still carries data", func() bool {
		return sink.Received() >= int64(len("ping\nstill\n"))
	})
	// The device, the session and the credential of the removed exit end with their process.
	lab.Eventually("the process that held the removed exit has ended", func() bool { return !lab.Sup.Active("a") })
	lab.Eventually("the other config serves from slot b", func() bool { return xraylab.Reach(lab.Socks(1), "after") })
	if n := lab.Sup.Restarts("a") + lab.Sup.Restarts("b"); n != 0 || lab.Sup.Starts("a") != starts || lab.Sup.Starts("b") != 1 {
		t.Fatalf("a removal is one switch: starts %d and %d, restarts %d", lab.Sup.Starts("a"), lab.Sup.Starts("b"), n)
	}
}

// deafCtl plays a ctl.sock that stops answering: nothing reaches a running process through the API.
type deafCtl struct {
	xray.Ctl
	deaf atomic.Bool
}

func (c *deafCtl) Do(ctx context.Context, r sock.CtlRun) error {
	if c.deaf.Load() {
		return errors.New("lab: ctl.sock does not answer")
	}
	return c.Ctl.Do(ctx, r)
}

// Neither the API nor a rebuild can take a removed exit out: at the limit the slot is started again from
// its file, which does not hold it, and the other exit serves again.
//
// Mutation: no limit keeps the removed port open for good; a slot file written before the removal brings
// the exit back with the new process.
func TestLabRemovalPastItsLimitStartsTheSlotAgain(t *testing.T) {
	ctl := &deafCtl{}
	lab := xraylab.New(t, func(tm *xray.Timing) { tm.RemoveBy = 4 * time.Second })
	lab.Configure(func(o *xray.Options) { ctl.Ctl = o.Ctl; o.Ctl = ctl })
	e1, e2 := xraylab.NewExit(t, "exit1"), xraylab.NewExit(t, "exit2")
	lab.Start()
	f1, f2 := e1.Fragment(), e2.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, f1), xraylab.XC(2, 2, 1, f2))
	lab.WaitApplied(1, f1)
	lab.WaitApplied(2, f2)
	lab.WaitHealthy(1)
	lab.WaitHealthy(2)
	socks2 := lab.Socks(2)
	starts := lab.Sup.Starts("a")

	ctl.deaf.Store(true)
	lab.Config(xraylab.XC(1, 1, 1, f1))
	lab.Eventually("the removed config is out of the list", func() bool { _, _, ok := lab.Pub.Socks(2); return !ok })
	if !xraylab.Dialable(socks2) {
		t.Fatal("the port closed although no API call got through: this test does not reach the limit")
	}
	lab.Eventually("the removed exit's port is closed", func() bool { return !xraylab.Dialable(socks2) })
	lab.Eventually("the other exit serves again", func() bool { return xraylab.Reach(lab.Socks(1), "after-restart") })
	if namesExit(lab.SlotJSON("a"), e2) {
		t.Fatal("the slot file still holds the removed exit")
	}
	if lab.Sup.Starts("a") != starts+1 || lab.Sup.Starts("b") != 0 {
		t.Fatalf("starts %d and %d, want the one forced start of slot a", lab.Sup.Starts("a"), lab.Sup.Starts("b"))
	}
	if lab.Alerts.Count("xray_removal_forced") == 0 {
		t.Fatal("the forced start was not told")
	}
}

// removalErrors counts the removal calls that came back with an error.
type removalErrors struct {
	xray.Ctl
	n atomic.Int32
}

func (c *removalErrors) Do(ctx context.Context, r sock.CtlRun) error {
	err := c.Ctl.Do(ctx, r)
	if err != nil && (r.Op == sock.OpRmRules || r.Op == sock.OpRmIn || r.Op == sock.OpRmOut) {
		c.n.Add(1)
	}
	return err
}

// The slot's API does not answer while its process is stopped, and the real `xray api` then exits 1, the
// status it also has for a tag that is not there. The removed exit still has to leave once the process runs
// again: only the words the real client prints tell the two apart.
//
// Mutation: taking that exit status for a done removal drops the record, and the port stays open for good.
func TestLabRemovalTheAPIDidNotAnswerIsNotForgotten(t *testing.T) {
	ctl := &removalErrors{}
	// No greeting is due while the process is stopped, so no hang restart does the work instead.
	lab := xraylab.New(t, func(tm *xray.Timing) { tm.HangEvery = time.Hour; tm.RemoveBy = time.Minute })
	lab.Configure(func(o *xray.Options) { ctl.Ctl = o.Ctl; o.Ctl = ctl })
	e1, e2 := xraylab.NewExit(t, "exit1"), xraylab.NewExit(t, "exit2")
	lab.Start()
	f1, f2 := e1.Fragment(), e2.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, f1), xraylab.XC(2, 2, 1, f2))
	lab.WaitApplied(1, f1)
	lab.WaitApplied(2, f2)
	lab.WaitHealthy(1)
	lab.WaitHealthy(2)
	socks2 := lab.Socks(2)

	pid := strconv.Itoa(lab.Sup.PID("a"))
	signal := func(sig string) {
		if out, err := exec.Command("kill", sig, pid).CombinedOutput(); err != nil {
			t.Logf("kill %s: %v %s", sig, err, out)
		}
	}
	signal("-STOP")
	t.Cleanup(func() { _ = exec.Command("kill", "-CONT", pid).Run() }) // a failed wait must not leave it stopped
	lab.Config(xraylab.XC(1, 1, 1, f1))
	lab.Eventually("a removal call has failed", func() bool { return ctl.n.Load() >= 1 })
	// The first call with no answer ends them. Time for the other two, at the client's 3 s each: an agent
	// that took the exit status for done would by now have dropped its record with the process still stopped.
	time.Sleep(10 * time.Second)
	signal("-CONT")
	lab.Eventually("the removed exit's port is closed", func() bool { return !xraylab.Dialable(socks2) })
	lab.Eventually("the other exit serves", func() bool { return xraylab.Reach(lab.Socks(1), "after-stall") })
}

// An edit whose exit does not answer yet (a credential that the provider has not switched on): the exit in
// use goes on in the same process, the config says why, and the node tries again by itself.
//
// Mutation: putting the edit in without an answer loses the old exit; not asking again fails the last wait.
func TestLabRejectedEditKeepsTheRunningExitAndIsTriedAgain(t *testing.T) {
	lab := xraylab.New(t, func(tm *xray.Timing) { tm.RetryEvery = 2 * time.Second })
	e1, e2 := xraylab.NewExit(t, "exit1"), xraylab.NewExit(t, "exit2")
	e2.SetDown(true)
	lab.Start()
	f1, f2 := e1.Fragment(), e2.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, f1))
	lab.WaitApplied(1, f1)
	lab.WaitHealthy(1)
	pid, starts := lab.Sup.PID("a"), lab.Sup.Starts("a")

	lab.Config(xraylab.XC(1, 1, 1, f2))
	lab.Eventually("the edit is held with its reason", func() bool {
		s, ok := lab.State(1)
		return ok && s.Kind == lastGood && strings.Contains(s.Err, "did not answer")
	})
	if s, _ := lab.State(1); s.Sha != xraylab.SHA(f1) {
		t.Fatalf("the running fragment is not the old one: %+v", s)
	}
	if !xraylab.Reach(lab.Socks(1), "held") || !e1.SawHost("held.lab") {
		t.Fatal("the exit in use stopped serving while the edit is held")
	}

	e2.SetDown(false)
	lab.WaitApplied(1, f2)
	lab.Eventually("the edit serves", func() bool { return xraylab.Reach(lab.Socks(1), "applied") })
	if !e2.SawHost("applied.lab") {
		t.Fatal("the applied edit does not reach its exit")
	}
	if lab.Sup.PID("a") != pid || lab.Sup.Starts("a") != starts || lab.Sup.Starts("b") != 0 {
		t.Fatal("an edit of a stateless exit restarted Xray")
	}
}

// The same for a stateful exit, which is tried in the idle slot: a try that fails stops that slot again and
// leaves the active process alone, and the try that answers switches.
//
// Mutation: switching to a slot in which the edit did not answer changes slot a's part; a hold with no
// next try fails the last wait.
func TestLabRejectedStatefulEditIsTriedAgain(t *testing.T) {
	lab := xraylab.New(t, func(tm *xray.Timing) { tm.RetryEvery = 2 * time.Second })
	e1, e2 := xraylab.NewExit(t, "exit1"), xraylab.NewExit(t, "exit2")
	e2.SetDown(true)
	lab.Start()
	f1 := e1.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, f1))
	lab.WaitApplied(1, f1)
	lab.WaitHealthy(1)
	pid := lab.Sup.PID("a")

	edit, f2 := statefulExit(1, 1, e2)
	lab.Config(edit)
	lab.Eventually("the edit is held with its reason", func() bool {
		s, ok := lab.State(1)
		return ok && s.Kind == lastGood && strings.Contains(s.Err, "did not answer")
	})
	lab.Eventually("the idle slot is stopped again", func() bool { return !lab.Sup.Active("b") })
	if s, _ := lab.State(1); s.Sha != xraylab.SHA(f1) {
		t.Fatalf("the running fragment is not the old one: %+v", s)
	}
	if lab.Sup.PID("a") != pid || !inSlot(lab, 1, "a") {
		t.Fatal("a try that failed changed the active slot")
	}
	lab.Eventually("the exit in use serves", func() bool { return xraylab.Reach(lab.Socks(1), "held") })
	if !e1.SawHost("held.lab") {
		t.Fatal("the held config does not use its old exit")
	}

	e2.SetDown(false)
	lab.WaitApplied(1, f2)
	lab.Eventually("the edit serves from slot b", func() bool {
		return inSlot(lab, 1, "b") && xraylab.Reach(lab.Socks(1), "applied")
	})
	if !e2.SawHost("applied.lab") {
		t.Fatal("the applied edit does not reach its exit")
	}
}

// The API of the running process is gone while its proxy side still serves (here: its socket file is
// removed), which only the words of the real client show. A new exit is then taken by a new process,
// and the one that served goes on there.
//
// Mutation: no rebuild for adds the API does not answer leaves the new exit pending for good.
func TestLabDeadAPIBesideALiveProxyIsReplaced(t *testing.T) {
	// No removal is due: the calls that do not get through must not start slot a again.
	lab := xraylab.New(t, func(tm *xray.Timing) { tm.RemoveBy = time.Hour })
	e1, e2 := xraylab.NewExit(t, "exit1"), xraylab.NewExit(t, "exit2")
	lab.Start()
	f1, f2 := e1.Fragment(), e2.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, f1))
	lab.WaitApplied(1, f1)
	lab.WaitHealthy(1)

	if err := os.Remove(lab.Layout.APISock("a")); err != nil {
		t.Fatal(err)
	}
	lab.Config(xraylab.XC(1, 1, 1, f1), xraylab.XC(2, 2, 1, f2))
	// Each try waits for the client's own limit, for the add and for the first call of its removal:
	// longer than one wait of the lab.
	for deadline := time.Now().Add(4 * time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if s, ok := lab.State(2); ok && s.Kind == applied && inSlot(lab, 2, "b") {
			break
		} else if ok && s.Kind == refused && !strings.HasPrefix(s.Err, "not applied yet:") {
			// An exit that waits for the node and runs nothing is shown as refused with that text (7.5).
			t.Fatalf("an exit that nothing judged is refused: %q", s.Err)
		} else if time.Now().After(deadline) {
			t.Fatalf("the new exit was never taken\n%s", lab.Diag())
		}
	}
	lab.Eventually("both exits serve from the new process", func() bool {
		return inSlot(lab, 1, "b") && xraylab.Reach(lab.Socks(1), "one") && xraylab.Reach(lab.Socks(2), "two")
	})
}
