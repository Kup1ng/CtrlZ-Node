//go:build ctrlz_xraylab

package xray_test

// The Xray lab (p4b-proxy 15.6; T-072, T-073, T-074): the real manager against the real, pinned Xray binary
// that CTRLZ_XRAY_BIN names. Every other test of this package plays the binary with a fake; these are the
// ones that can fail because the binary behaves differently from the fake. Without the variable they skip,
// and the GitHub job that sets it fails on a skip (ci proposal xray-lab).
//
// What stays for the test servers, because it needs root, nftables, systemd or a reboot: the uid of the
// process and the polkit rule, MemoryMax kills, the kernel socket count, the guard flushed under load, and
// a host reboot with the panel cut.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

const (
	applied  = hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_APPLIED
	refused  = hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_REFUSED
	lastGood = hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_LAST_GOOD
)

// waitRestarted waits until the unit runs a process other than old and is out of the wait before it.
func waitRestarted(lab *xraylab.Lab, slot string, old int) {
	lab.T.Helper()
	lab.Eventually("a new process in slot "+slot, func() bool {
		st, err := lab.Sup.Status(context.Background(), slot)
		return err == nil && st.Active && !st.AutoRestart && st.PID != 0 && st.PID != old
	})
}

// A SIGKILL of the real process: the unit starts it again from the slot file, which holds the running
// set, and Xray binds its API socket anew because the launcher removed the stale one (B0 E11). The config
// keeps its port and its state, nothing is marked, and a live add through the new process's API works.
func TestLabSigkillRecoversFromTheSlotFile(t *testing.T) {
	lab := xraylab.New(t, nil)
	e1, e2 := xraylab.NewExit(t, "exit1"), xraylab.NewExit(t, "exit2")
	lab.Start()
	c1, c2 := e1.Fragment(), e2.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, c1))
	lab.WaitApplied(1, c1)
	lab.WaitHealthy(1)
	socks1 := lab.Socks(1)
	if !xraylab.Reach(socks1, "before-kill") || !e1.SawHost("before-kill.lab") {
		t.Fatal("the config does not carry a connection to its exit before the kill")
	}

	pid := lab.Sup.PID("a")
	killedAt := time.Now()
	if pid == 0 || lab.Sup.Kill("a") != pid {
		t.Fatalf("the slot's process was not killed: %d", pid)
	}
	waitRestarted(lab, "a", pid)

	// One end marks nothing: the state is the same and carries no error text (a crash mark would set it).
	if st, _ := lab.State(1); st.Kind != applied || st.Sha != xraylab.SHA(c1) || st.Err != "" {
		t.Fatalf("one end of the process changed the config's state: %+v", st)
	}
	if got := lab.Socks(1); got != socks1 {
		t.Fatalf("the config moved from %s to %s across a restart of Xray", socks1, got)
	}
	lab.Eventually("the restarted process carries c1 again", func() bool { return xraylab.Reach(socks1, "after-kill") })
	// 15.6: up again within 10 s from the same file. The lab waits 200 ms before a restart where the unit
	// waits 2 s (doc.go), so the bound here has room to spare and a slow bind still fails it.
	if d := time.Since(killedAt); d > 10*time.Second {
		t.Fatalf("Xray took %s to carry the config again after a SIGKILL, want under 10 s", d)
	}
	if st, _ := lab.State(1); st.Kind != applied || st.Err != "" {
		t.Fatalf("the state after the restart: %+v", st)
	}
	if !e1.SawHost("after-kill.lab") {
		t.Fatal("the restarted process did not route c1 to its exit")
	}

	// The new process's API socket works: a second config goes in live.
	lab.Config(xraylab.XC(1, 1, 1, c1), xraylab.XC(2, 2, 1, c2))
	lab.WaitApplied(2, c2)
	lab.WaitHealthy(2)
	if !xraylab.Reach(lab.Socks(2), "c2-after-kill") || !e2.SawHost("c2-after-kill.lab") {
		t.Fatal("the config added after the kill does not reach its exit")
	}
	if n := lab.Sup.Restarts("a"); n != 1 {
		t.Fatalf("the slot restarted %d times, want 1 (the kill)", n)
	}
	if lab.Sup.Starts("b") != 0 {
		t.Fatal("the idle slot was started")
	}
}

// Three ends in a row put the config back to its last good fragment (7.5 step 4): c1 runs F1 for a quiet
// period (F1 is written to its good file), is edited to F2, and Xray is killed until the manager acts. The
// slot file is rewritten with F1, the real binary tests it first, and the config reports last_good with
// "crashed". Fewer than three ends change nothing: the first kill leaves F2 running.
func TestLabThirdEndPutsTheLastGoodFragmentBack(t *testing.T) {
	lab := xraylab.New(t, func(tm *xray.Timing) { tm.QuietHour = 8 * time.Second })
	e1, e2 := xraylab.NewExit(t, "exit1"), xraylab.NewExit(t, "exit2")
	lab.Start()
	f1, f2 := e1.Fragment(), e2.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, f1))
	lab.WaitApplied(1, f1)
	lab.Eventually("F1 in the good file after a quiet period", func() bool {
		b, err := os.ReadFile(lab.GoodFile(1))
		return err == nil && len(b) > 0
	})

	lab.Config(xraylab.XC(1, 1, 1, f2))
	lab.WaitApplied(1, f2)
	lab.WaitHealthy(1)
	if !xraylab.Reach(lab.Socks(1), "f2-before") || !e2.SawHost("f2-before.lab") {
		t.Fatal("F2 does not reach its exit before the kills")
	}

	// A kill that finds no process (the unit is between the stop and the start of a put-back) waits for the
	// next one instead of failing: the put-back runs a real `run -test` first, which a loaded runner takes
	// longer than a few ticks to finish.
	kill := func() {
		t.Helper()
		var pid int
		lab.Eventually("a process of slot a to kill", func() bool { pid = lab.Sup.Kill("a"); return pid != 0 })
		waitRestarted(lab, "a", pid)
		// The manager counts one end a tick: give it a few, so that two kills are never one end.
		time.Sleep(6 * xraylab.LabTiming().Tick)
	}
	back := func() bool {
		st, ok := lab.State(1)
		return ok && st.Kind == lastGood
	}
	kill()
	if st, _ := lab.State(1); st.Kind != applied || st.Sha != xraylab.SHA(f2) {
		t.Fatalf("one end put the config back: %+v", st)
	}
	kill()
	// From the third end on, the put-back is under way or done: wait for it before another kill can land in
	// its window or on the process it starts (a kill then is an end of its own).
	for i := 0; i < 6 && !back(); i++ {
		kill()
		for end := time.Now().Add(5 * time.Second); time.Now().Before(end) && !back(); {
			time.Sleep(25 * time.Millisecond)
		}
	}
	lab.Eventually("the config is back on its last good fragment", back)
	// The sha of a running config is the running fragment's: F1 is back in the process, F2 is the wanted one that failed.
	if st, _ := lab.State(1); st.Err != "crashed" || st.Sha != xraylab.SHA(f1) {
		t.Fatalf("state after the third end: %+v", st)
	}
	if !strings.Contains(lab.SlotJSON("a"), "\"port\":"+portOf(e1.Fragment())) {
		t.Fatal("the slot file does not hold the good fragment's exit")
	}
	if strings.Contains(lab.SlotJSON("a"), "\"port\":"+portOf(e2.Fragment())) {
		t.Fatal("the slot file still holds the failed fragment's exit")
	}
	lab.Eventually("the good fragment serves", func() bool { return xraylab.Reach(lab.Socks(1), "f1-after") })
	if !e1.SawHost("f1-after.lab") || e2.SawHost("f1-after.lab") {
		t.Fatal("the connection after the put-back did not go to the good fragment's exit")
	}
}

func portOf(frag string) string {
	i := strings.Index(frag, `"port":`)
	if i < 0 {
		return ""
	}
	rest := frag[i+len(`"port":`):]
	if j := strings.IndexAny(rest, "},"); j >= 0 {
		return rest[:j]
	}
	return rest
}

// `xray run -test` is the judge: the allow list passes a plaintext VLESS to a public address, and the core
// refuses it (Xray 26.11.9 exits 23, p4b-proxy section 0 finding 6). The refused fragment never reaches the
// running process: the last good fragment keeps serving in the same process, a new config shows refused with
// a text that holds none of the pasted values, and no slot restarts.
func TestLabRefusedConfigKeepsTheLastGood(t *testing.T) {
	lab := xraylab.New(t, nil)
	e1 := xraylab.NewExit(t, "exit1")
	lab.Start()
	good := e1.Fragment()
	const uuid = "5783a3e7-e373-51cd-8642-c83782b807c5"
	bad := `{"outbounds":[{"protocol":"vless","settings":{"address":"198.51.100.7","port":443,"id":"` + uuid + `","encryption":"none"}}]}`

	// The binary can refuse at all: a ctl of the same socket that the manager uses.
	err := lab.Ctl.Do(context.Background(), sock.CtlRun{Version: xraylab.Release, Op: sock.OpTest,
		Stdin: []byte(`{"outbounds":[{"protocol":"ctrlz-no-such-protocol"}]}`)})
	var ce *xray.CtlError
	if !errors.As(err, &ce) || ce.Exit <= 0 {
		t.Fatalf("the real binary did not refuse a config it cannot load: %v", err)
	}

	lab.Config(xraylab.XC(1, 1, 1, good))
	lab.WaitApplied(1, good)
	lab.WaitHealthy(1)
	pid, starts := lab.Sup.PID("a"), lab.Sup.Starts("a")

	// A new config the core refuses.
	lab.Config(xraylab.XC(1, 1, 1, good), xraylab.XC(2, 2, 1, bad))
	lab.WaitState(2, refused, bad)
	st, _ := lab.State(2)
	if st.Err == "" || strings.Contains(st.Err, uuid) || strings.Contains(st.Err, "198.51.100.7") {
		t.Fatalf("the refusal text is empty or quotes the pasted values: %q", st.Err)
	}
	if _, _, ok := lab.Pub.Socks(2); ok {
		t.Fatal("a refused config is in the locations list")
	}
	if strings.Contains(lab.SlotJSON("a"), "198.51.100.7") {
		t.Fatal("a refused fragment reached the slot file")
	}

	// An edit of the running config into the refused fragment: the old generation stays as last_good.
	lab.Config(xraylab.XC(1, 1, 1, bad), xraylab.XC(2, 2, 1, bad))
	lab.WaitState(1, lastGood, good)
	socks1 := lab.Socks(1)
	if !xraylab.Reach(socks1, "kept") || !e1.SawHost("kept.lab") {
		t.Fatal("the last good fragment stopped serving after a refused edit")
	}
	if lab.Sup.PID("a") != pid || lab.Sup.Starts("a") != starts {
		t.Fatal("a refused config restarted Xray")
	}
}

// The live API (7.5 steps 2 and 3): add, edit and remove a config through `xray api` on the running process.
// Its pid and start count never change; an added inbound answers at once, an edit moves the config to a new
// port whose exit is the new one, and a removed config's listener is closed while the others go on.
func TestLabLiveApplyWithoutARestart(t *testing.T) {
	lab := xraylab.New(t, nil)
	e1, e2, e3 := xraylab.NewExit(t, "exit1"), xraylab.NewExit(t, "exit2"), xraylab.NewExit(t, "exit3")
	lab.Start()
	f1, f2, f3 := e1.Fragment(), e2.Fragment(), e3.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, f1))
	lab.WaitApplied(1, f1)
	lab.WaitHealthy(1)
	pid, starts := lab.Sup.PID("a"), lab.Sup.Starts("a")
	socks1 := lab.Socks(1)

	// Add.
	lab.Config(xraylab.XC(1, 1, 1, f1), xraylab.XC(2, 2, 1, f2))
	lab.WaitApplied(2, f2)
	lab.WaitHealthy(2)
	socks2 := lab.Socks(2)
	if !xraylab.Reach(socks2, "added") || !e2.SawHost("added.lab") || e1.SawHost("added.lab") {
		t.Fatal("the added config does not reach its own exit")
	}
	if !xraylab.Reach(socks1, "first-still") || !e1.SawHost("first-still.lab") {
		t.Fatal("the first config stopped serving when another was added")
	}

	// Edit: a new generation on a new port, through the new exit.
	lab.Config(xraylab.XC(1, 1, 1, f3), xraylab.XC(2, 2, 1, f2))
	lab.WaitApplied(1, f3)
	lab.WaitHealthy(1)
	socks1b := lab.Socks(1)
	if socks1b == socks1 {
		t.Fatal("an edited config kept its port: the new generation is not a new handler")
	}
	if !xraylab.Reach(socks1b, "edited") || !e3.SawHost("edited.lab") || e1.SawHost("edited.lab") {
		t.Fatal("the edited config does not reach its new exit")
	}

	// Remove: the listener of c2 is gone, c1 goes on.
	lab.Config(xraylab.XC(1, 1, 1, f3))
	lab.Eventually("the removed config's port is closed", func() bool { return !xraylab.Dialable(socks2) })
	if _, _, ok := lab.Pub.Socks(2); ok {
		t.Fatal("a removed config is still in the locations list")
	}
	if !xraylab.Reach(lab.Socks(1), "after-removal") || !e3.SawHost("after-removal.lab") {
		t.Fatal("the remaining config stopped serving after a removal")
	}

	if lab.Sup.PID("a") != pid || lab.Sup.Starts("a") != starts || lab.Sup.Restarts("a") != 0 {
		t.Fatalf("a live change restarted Xray: pid %d to %d, starts %d to %d", pid, lab.Sup.PID("a"), starts, lab.Sup.Starts("a"))
	}
	if lab.Sup.Starts("b") != 0 {
		t.Fatal("a live change went through the idle slot")
	}
}

// exeOf is the binary a process runs, from /proc, or "" where there is no /proc.
func exeOf(pid int) string {
	p, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe")
	if err != nil {
		return ""
	}
	return p
}

// Blue/green upgrade of the binary (7.7): a copy of the pinned binary is the new release, installed in its
// own directory and named by xray.candidate. The manager tests every config with it, starts the idle slot
// from the new path, probes, switches, and drains the old slot, which then stops. Then two releases that do
// not come up are tried: one that passes the test and dies at start, and one whose `run -test` refuses (a
// script that exits 23 for it and runs the real binary otherwise). Each ends blocked, the process of the
// good release is never touched, and the config goes on serving.
func TestLabBlueGreenUpgradeAndRollback(t *testing.T) {
	lab := xraylab.New(t, nil)
	e1 := xraylab.NewExit(t, "exit1")
	lab.Start()
	f1 := e1.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, f1))
	lab.WaitApplied(1, f1)
	lab.WaitHealthy(1)
	oldPID := lab.Sup.PID("a")
	if want := lab.Layout.Binary(xraylab.Release); exeOf(oldPID) != "" && exeOf(oldPID) != want {
		t.Fatalf("slot a runs %s, want %s", exeOf(oldPID), want)
	}

	const v2 = "v26.11.10"
	lab.InstallCopy(v2)
	lab.Allow(xraylab.Release, v2)
	lab.Candidate(v2, "run-1")
	lab.Eventually("the upgrade to "+v2+" is done", func() bool {
		hb := lab.Heartbeat()
		u := hb.GetXrayUpgrade()
		return hb.GetXrayVersion() == v2 && u != nil && u.GetOk() && u.GetVersion() == v2
	})
	newPID := lab.Sup.PID("b")
	if newPID == 0 || newPID == oldPID {
		t.Fatalf("no new process in slot b: %d", newPID)
	}
	if got, want := exeOf(newPID), lab.Layout.Binary(v2); got != "" && got != want {
		t.Fatalf("the new slot runs %s, want %s", got, want)
	}
	socks := lab.Socks(1)
	if !strings.HasPrefix(socks, xray.SlotAddr("b")+":") {
		t.Fatalf("after the switch the config is at %s, not in slot b", socks)
	}
	lab.WaitHealthy(1)
	lab.Eventually("the config serves from the new slot", func() bool { return xraylab.Reach(lab.Socks(1), "upgraded") })
	if !e1.SawHost("upgraded.lab") {
		t.Fatal("the new slot did not route the config to its exit")
	}
	lab.Eventually("the old slot is drained and stopped", func() bool { return !lab.Sup.Active("a") })
	if lab.Sup.Active("b") != true || lab.Sup.PID("b") != newPID {
		t.Fatal("the new slot's process changed while the old one drained")
	}

	// Both releases are real enough to start: the one the manager has to give up on must have been tried.
	// blocked waits for the upgrade to end blocked and then judges what is left of it: the idle slot was
	// started (a count that did not grow means the upgrade was stopped before the step this case is about),
	// the old release's process was never touched, and the idle slot is stopped again.
	blocked := func(version, run string) {
		t.Helper()
		starts := lab.Sup.Starts("a")
		lab.Allow(xraylab.Release, v2, version)
		lab.Candidate(version, run)
		lab.Eventually("the upgrade to "+version+" is blocked", func() bool {
			u := lab.Heartbeat().GetXrayUpgrade()
			return u != nil && u.GetVersion() == version && u.GetBlocked() && !u.GetOk()
		})
		if lab.Sup.Starts("a") <= starts {
			t.Fatalf("%s: the idle slot was never started (starts %d), so the refusal this case is about was not reached", version, starts)
		}
		if hb := lab.Heartbeat(); hb.GetXrayVersion() != v2 {
			t.Fatalf("a blocked upgrade changed the version to %s", hb.GetXrayVersion())
		}
		if lab.Sup.PID("b") != newPID || !lab.Sup.Active("b") {
			t.Fatal("a blocked upgrade touched the running slot")
		}
		lab.Eventually("the idle slot is stopped again", func() bool { return !lab.Sup.Active("a") })
		if !xraylab.Reach(lab.Socks(1), "after-block-"+strings.ReplaceAll(version, ".", "-")) {
			t.Fatal("the config stopped serving after a blocked upgrade")
		}
	}

	// A release that passes the test and then dies at start: the new slot never greets, and the config is
	// not refused for it (the fragment was judged fit by this very release).
	const v4 = "v26.11.12"
	lab.InstallScript(v4, "if [ \"$1\" = run ] && [ \"$2\" = -test ]; then exec "+lab.Bin+" \"$@\"; fi\necho start refused >&2\nexit 1\n")
	blocked(v4, "run-2")
	if st, _ := lab.State(1); st.Kind != applied || st.Err != "" {
		t.Fatalf("a release that did not start left the config in %+v", st)
	}

	// A release whose `run -test` refuses every config but which runs one: the new slot starts with no
	// config, finds fewer healthy ones than the old slot and is stopped (7.7 step 5). Only the test is
	// refused, so the process that starts is the real binary.
	const v3 = "v26.11.11"
	lab.InstallScript(v3, "if [ \"$1\" = run ] && [ \"$2\" = -test ]; then echo refused >&2; exit 23; fi\nexec "+lab.Bin+" \"$@\"\n")
	blocked(v3, "run-3")
	// What v3 said about the config is the upgrade's result and not the config's state (D106, XLAB-r1-1): on the
	// running release the config is applied with no text, and the blocked upgrade names it in failed_ids.
	if st, _ := lab.State(1); st.Kind != applied || st.Err != "" {
		t.Fatalf("a blocked upgrade on a candidate refusal left the config in %+v, want applied with no text", st)
	}
	if u := lab.Heartbeat().GetXrayUpgrade(); u == nil || len(u.GetFailedIds()) != 1 || !bytes.Equal(u.GetFailedIds()[0], xraylab.ID(1)) {
		t.Fatalf("the blocked upgrade names %v, want the one config the candidate refused", u.GetFailedIds())
	}
}
