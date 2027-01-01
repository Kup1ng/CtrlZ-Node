//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
)

// The G7 cases of T-368 (p4b-proxy 15.4): every process of the Xray binary on a real node is the
// account ctrlz-xray with nothing more, and from where it runs it can open its own slot's files and
// nothing else of the node's.

const xrayDir = "/usr/local/lib/ctrlz/xray/"

// ---- the sampler

// sampler reads /proc over and over and judges every process whose binary is one of Xray's. A
// child of `xray api` lives a few milliseconds, so it does not wait between two passes for long.
type sampler struct {
	uid, gid string
	mu       sync.Mutex
	step     string
	seen     map[string]map[int]bool // step and kind to the processes sampled
	bad      map[string]bool
	quit     chan struct{}
	done     chan struct{}
}

func startSampler(uid, gid uint32) *sampler {
	s := &sampler{uid: strconv.FormatUint(uint64(uid), 10), gid: strconv.FormatUint(uint64(gid), 10),
		seen: map[string]map[int]bool{}, bad: map[string]bool{}, quit: make(chan struct{}), done: make(chan struct{})}
	go func() {
		defer close(s.done)
		for {
			s.pass()
			select {
			case <-s.quit:
				return
			case <-time.After(2 * time.Millisecond):
			}
		}
	}()
	return s
}

func (s *sampler) stop() {
	close(s.quit)
	<-s.done
}

func (s *sampler) enter(step string) {
	s.mu.Lock()
	s.step = step
	s.mu.Unlock()
}

// count is how many processes of a kind were sampled during a step.
func (s *sampler) count(step, kind string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.seen[step+"/"+kind])
}

func (s *sampler) pids(step, kind string) (out []int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for pid := range s.seen[step+"/"+kind] {
		out = append(out, pid)
	}
	return out
}

func (s *sampler) violations() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []string
	for v := range s.bad {
		out = append(out, v)
	}
	slices.Sort(out)
	return out
}

func (s *sampler) pass() {
	d, err := os.Open("/proc")
	if err != nil {
		return
	}
	names, _ := d.Readdirnames(-1)
	_ = d.Close()
	for _, name := range names {
		pid, err := strconv.Atoi(name)
		if err != nil {
			continue
		}
		exe, err := os.Readlink("/proc/" + name + "/exe")
		if err != nil || !strings.HasPrefix(exe, xrayDir) {
			continue
		}
		// A process that ended under our hands is not judged and not counted.
		status, err1 := os.ReadFile("/proc/" + name + "/status")
		cmdline, err2 := os.ReadFile("/proc/" + name + "/cmdline")
		if err1 != nil || err2 != nil || len(cmdline) == 0 {
			continue
		}
		s.judge(pid, processKind(cmdline), string(status))
	}
}

// processKind names what an Xray process is doing, from its arguments. The arguments themselves are
// never printed.
func processKind(cmdline []byte) string {
	args := strings.Split(strings.TrimRight(string(cmdline), "\x00"), "\x00")
	switch {
	case len(args) > 1 && args[1] == "api":
		return "api"
	case slices.Contains(args, "-test"):
		return "test"
	case len(args) > 1 && args[1] == "run":
		return "slot"
	}
	return "other"
}

// judge holds one sample to 7.5: the account's uid and gid in all four places, no group beside its
// own, no capability in any set, and no way to gain one.
func (s *sampler) judge(pid int, kind, status string) {
	fields := map[string][]string{}
	for line := range strings.Lines(status) {
		if k, v, ok := strings.Cut(line, ":"); ok {
			fields[k] = strings.Fields(v)
		}
	}
	var wrong []string
	all := func(key, want string, n int) {
		f := fields[key]
		if len(f) != n || slices.ContainsFunc(f, func(v string) bool { return v != want }) {
			wrong = append(wrong, key+"="+strings.Join(f, ","))
		}
	}
	all("Uid", s.uid, 4)
	all("Gid", s.gid, 4)
	if slices.ContainsFunc(fields["Groups"], func(g string) bool { return g != s.gid }) {
		wrong = append(wrong, "Groups="+strings.Join(fields["Groups"], ","))
	}
	for _, set := range []string{"CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"} {
		all(set, "0000000000000000", 1)
	}
	all("NoNewPrivs", "1", 1)

	s.mu.Lock()
	defer s.mu.Unlock()
	key := s.step + "/" + kind
	if s.seen[key] == nil {
		s.seen[key] = map[int]bool{}
	}
	s.seen[key][pid] = true
	if len(wrong) > 0 {
		s.bad[s.step+" "+kind+" "+strings.Join(wrong, " ")] = true
	}
}

// Mutations this catches: a unit of a slot or of xrayctl run as another account, without its empty
// CapabilityBoundingSet or NoNewPrivileges, or with a supplementary group; the agent or the upgrade
// command running the binary itself (as its own account or as root) instead of through xrayctl.
// The control is one process of the same binary started as root, which the sampler has to report.
func TestUidsSample(t *testing.T) {
	r := newReport(t, uidsPart, "g7procs")
	s := uidsSetup(t)
	s.uidsNode(t)
	uid, gid, _ := accountIDs(t, "ctrlz-xray")
	sm := startSampler(uid, gid)
	defer sm.stop()

	// healthyWithin waits until the node says that every config of cfg is healthy.
	healthyWithin := func(cfg map[string][sha256.Size]byte) bool {
		return eventually(90*time.Second, 500*time.Millisecond, func() bool {
			hb := s.hub.heartbeat()
			return hb != nil && healthy(hb, cfg) == len(cfg)
		})
	}

	// A save: the hub hands the node a config it has not had, which is tested before it is kept.
	sm.enter("save")
	cfg := uidsConfig()
	cfg.XrayConfigs = configSet(nLocations + 1)
	s.hub.configure(cfg)
	r.check(healthyWithin(healthyWanted(cfg)), "the saved config never became healthy")
	r.check(sm.count("save", "test") > 0, "no `run -test` child was sampled during the save")

	// A live change: the same config with another outbound, applied through the API of the running
	// slot. One call is short, so the change is made again if the sampler missed every one.
	sm.enter("live")
	for i := 0; i < 5 && sm.count("live", "api") == 0; i++ {
		cfg = uidsConfig()
		cfg.XrayConfigs = configSet(nLocations + 1)
		cfg.XrayConfigs[nLocations].FragmentJson = []byte(socksFragment(exitFirstPort + 10 + i))
		s.hub.configure(cfg)
		eventually(20*time.Second, 200*time.Millisecond, func() bool { return sm.count("live", "api") > 0 })
		time.Sleep(3 * time.Second)
	}
	r.check(sm.count("live", "api") > 0, "no `xray api` child was sampled during five live changes")
	r.check(healthyWithin(healthyWanted(cfg)), "the changed config never became healthy")

	// The upgrade test: the real command for the release that is allowed and installed, which
	// repeats the tests and offers the release to the agent.
	sm.enter("upgrade")
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	out, err := exec.CommandContext(ctx, nodeBin, "upgrade", "xray", xrayVersion).CombinedOutput()
	r.check(err == nil, "ctrlz-node upgrade xray: %v: %s", err, bytes.TrimSpace(out))
	candidate, err := os.ReadFile(etcDir + "/versions/xray.candidate")
	r.check(err == nil && strings.HasPrefix(string(candidate), xrayVersion+" "), "the upgrade wrote no candidate: %v", err)
	r.check(sm.count("upgrade", "test") > 0, "no `run -test` child was sampled during the upgrade test")

	// A start: the running slot is killed and comes back.
	sm.enter("start")
	unit := slotUnit(activeSlot())
	old := unitPID(unit)
	r.check(old > 0, "%s has no main process", unit)
	before := []int{unitPID(unitXrayA), unitPID(unitXrayB)}
	mustSystemctl(t, "kill", "-s", "KILL", unit)
	started := eventually(60*time.Second, 200*time.Millisecond, func() bool {
		return slices.ContainsFunc(sm.pids("start", "slot"), func(pid int) bool { return !slices.Contains(before, pid) })
	})
	r.check(started, "no new process of the slot was sampled after the kill")
	time.Sleep(3 * time.Second)

	for _, step := range []string{"save", "live", "upgrade", "start"} {
		for _, kind := range []string{"test", "api", "slot"} {
			r.add(step+"_"+kind, sm.count(step, kind))
		}
	}
	bad := sm.violations()
	r.add("violations", len(bad))
	r.check(len(bad) == 0, "processes of the Xray binary with more than ctrlz-xray has:\n%s", strings.Join(bad, "\n"))

	rootReported(t, r, uid, gid)
	r.done()
}

// rootReported is the control of the sampler: one of the same kind, beside one process of the same
// binary that was started as root, has to report it.
func rootReported(t *testing.T, r *report, uid, gid uint32) {
	t.Helper()
	conf := filepath.Join(t.TempDir(), "control.json")
	if err := os.WriteFile(conf, []byte(`{"log":{"loglevel":"none"},"inbounds":[{"listen":"127.0.0.1","port":2996,"protocol":"socks"}],`+
		`"outbounds":[{"protocol":"freedom"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	control := startSampler(uid, gid)
	defer control.stop()
	control.enter("control")
	cmd := exec.Command(xrayBin, "run", "-c", conf)
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = cmd.Process.Kill()
		_ = cmd.Wait()
	}()
	seen := eventually(10*time.Second, 50*time.Millisecond, func() bool {
		return slices.ContainsFunc(control.violations(), func(v string) bool { return strings.Contains(v, "Uid=0,0,0,0") })
	})
	r.add("control_reported", seen)
	r.check(seen, "an Xray process run as root was not reported: the sampler proves nothing")
}

// ---- the files

// openList prints which of the paths on its input can be opened. It is shell and not this binary,
// because a unit's private /tmp hides the test binary inside its mount namespace.
const openList = `echo "who $(id -u) $(grep CapEff /proc/self/status | tr -dc 0-9a-f | tail -c 16)"
while IFS= read -r p; do
  if [ -d "$p" ]; then ls -A -- "$p" >/dev/null 2>&1 && printf 'open %s\n' "$p"
  else head -c 1 -- "$p" >/dev/null 2>&1 && printf 'open %s\n' "$p"
  fi
done
echo end`

// opened tries every path as ctrlz-xray with no capability: inside the mount namespace of pid, or
// outside every one with pid 0. groups is "" for no supplementary group.
func opened(t testing.TB, pid int, groups string, paths []string) []string {
	t.Helper()
	uid, gid, _ := accountIDs(t, "ctrlz-xray")
	args := []string{"setpriv", "--reuid=" + strconv.FormatUint(uint64(uid), 10), "--regid=" + strconv.FormatUint(uint64(gid), 10)}
	if groups == "" {
		args = append(args, "--clear-groups")
	} else {
		args = append(args, "--groups="+groups)
	}
	args = append(args, "--inh-caps=-all", "--bounding-set=-all", "--no-new-privs", "sh", "-c", openList)
	if pid > 0 {
		args = append([]string{"nsenter", "-t", strconv.Itoa(pid), "-m", "--"}, args...)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Stdin = strings.NewReader(strings.Join(paths, "\n") + "\n")
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("trying the paths as ctrlz-xray: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	who := "who " + strconv.FormatUint(uint64(uid), 10) + " 0000000000000000"
	if lines[0] != who || lines[len(lines)-1] != "end" {
		t.Fatalf("the paths were not tried as ctrlz-xray with no capability: %q to %q", lines[0], lines[len(lines)-1])
	}
	var got []string
	for _, l := range lines[1 : len(lines)-1] {
		if p, ok := strings.CutPrefix(l, "open "); ok {
			got = append(got, p)
		}
	}
	slices.Sort(got)
	return got
}

// nodePaths are the files and directories below root that can be asked for at all: a socket or a
// pipe is not opened with a read.
func nodePaths(t testing.TB, root string, dirs bool) (out []string) {
	t.Helper()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && dirs || d.Type().IsRegular() {
			out = append(out, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// Mutations this catches: a slot or xrayctl unit without InaccessiblePaths=/var/lib/ctrlz or
// without the tmpfs over /etc/ctrlz, or with one bind too many (the other slot's file). The
// controls open the same paths where that layer is not.
func TestUidsFiles(t *testing.T) {
	r := newReport(t, uidsPart, "g7files")
	s := uidsSetup(t)
	s.uidsNode(t)

	// The case needs both slots with their files, the old one still draining: a process of the one
	// in charge then has another slot's files beside it that it must not open. A switch while the
	// node started may have left that state already, and a change of the node's addresses would
	// then only wait for the drain to end (p4b-proxy 7.5 step 5), far longer than this case waits.
	// So the state is used as it stands, and made by such a change otherwise.
	slotFiles := func(slot string) []string {
		return []string{etcDir + "/xray/" + slot + ".json", etcDir + "/xray/" + slot + ".version"}
	}
	// A drain ends at its time, or with a fault that no case here makes. The reads below take
	// seconds, so this much of it left holds the state until the last of them.
	const margin = 3 * time.Minute
	slot, until, ok := drainStanding(margin, slotFiles)
	r.add("drain_found", ok)
	if !ok {
		cfg := uidsConfig()
		cfg.FreeAdvertisedIp = ip4(freeIP2)
		s.hub.configure(cfg)
		// A drain with less than the margin left is waited out before the change is made.
		eventually(margin+2*time.Minute, time.Second, func() bool {
			slot, until, ok = drainStanding(margin, slotFiles)
			return ok
		})
	}
	if !ok {
		t.Fatalf("no drain beside the slot in charge after a change of the node's addresses: active %s", activeSlot())
	}
	other := map[string]string{"a": "b", "b": "a"}[slot]

	state := nodePaths(t, stateDir, true)
	etc := nodePaths(t, etcDir, false) // a directory there shows only what was bound into it
	every := slices.Concat(state, etc)
	allow := etcDir + "/versions/xray.allow"
	own := append(slotFiles(slot), allow)
	slices.Sort(own)
	r.add("paths", len(every))
	r.check(len(state) > 10 && len(etc) > 5, "only %d paths below %s and %d files below %s: there is too little to refuse",
		len(state), stateDir, len(etc), etcDir)

	pid := unitPID(slotUnit(slot))
	got := opened(t, pid, "", every)
	r.add("slot_opened", len(got))
	r.check(slices.Equal(got, own), "a process of slot %s opens %v, want its own two files and the allow file", slot, got)

	ctl := unitPID(unitXrayCtl)
	got = opened(t, ctl, "", every)
	r.add("ctl_opened", len(got))
	r.check(slices.Contains(got, allow), "xrayctl cannot read the allow file: %v", got)
	r.check(!slices.ContainsFunc(got, func(p string) bool { return !strings.HasPrefix(p, etcDir+"/versions/") }),
		"xrayctl's namespace opens more than the versions: %v", got)

	// The controls. The other slot's file has the mode of its own: the same account opens it where
	// the namespace is not.
	outside := opened(t, 0, "", slotFiles(other))
	r.add("other_outside", len(outside))
	r.check(len(outside) == 2, "outside the namespace the account does not open the other slot's files either (%v), so the refusal is not the unit's", outside)
	// And /var/lib/ctrlz is closed twice. With the group that its modes let in, it opens outside and
	// still not inside: InaccessiblePaths on its own.
	_, ctrlz := lookupIDs(t, "ctrlz-agent", "ctrlz")
	outside = opened(t, 0, strconv.Itoa(ctrlz), state)
	inside := opened(t, pid, strconv.Itoa(ctrlz), state)
	inCtl := opened(t, ctl, strconv.Itoa(ctrlz), state)
	r.add("state_outside", len(outside))
	r.add("state_inside", len(inside)+len(inCtl))
	r.check(slices.Contains(outside, stateDir), "with the group ctrlz %s is closed outside too: the control says nothing", stateDir)
	r.check(len(inside)+len(inCtl) == 0, "%s is open inside the unit for the group ctrlz: %v %v", stateDir, inside, inCtl)
	// The reads above say something only if the two slots stood through them.
	now, still, ok := drainStanding(0, slotFiles)
	r.check(ok && now == slot && still == until,
		"the drain of slot %s did not stand through the case (slot %s is in charge now, not %s), so a read above may have failed for that alone",
		other, now, slot)
	r.done()
}

// drainStanding reads which slot is in charge and when the drain of the other ends. ok says that
// the other drains with more than margin left, both units run and both slots have their files.
func drainStanding(margin time.Duration, files func(slot string) []string) (slot string, until int64, ok bool) {
	var st struct {
		Slot  string `json:"slot"`
		Drain *struct {
			Slot  string `json:"slot"`
			Until int64  `json:"until"`
		} `json:"drain"`
	}
	b, err := os.ReadFile(filepath.Join(stateDir, "xray", "state.json"))
	if err != nil || json.Unmarshal(b, &st) != nil || st.Drain == nil || st.Drain.Slot == st.Slot ||
		time.Until(time.Unix(0, st.Drain.Until)) <= margin || !active(unitXrayA) || !active(unitXrayB) {
		return st.Slot, 0, false
	}
	for _, p := range slices.Concat(files("a"), files("b")) {
		if _, err := os.Stat(p); err != nil {
			return st.Slot, 0, false
		}
	}
	return st.Slot, st.Drain.Until, true
}
