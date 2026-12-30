//go:build linux && unboundlab

package pkgcheck

// The units' crash, memory and disk settings on a real systemd. The structural check says the
// lines are in the files; only systemd, the Go runtime, the kernel and journald say what they
// do: that a unit with them leaves neither a client address nor a queried name in the journal
// when it panics or when the runtime itself gives up, that the percentage becomes a cgroup
// limit of that size with no swap beside it, that the drop-in apply.sh writes adds to the
// unit's environment and does not replace it, that a process with the dns unit's sandbox can
// add its spool files and can write the state disk and shared memory in no other way, and that
// the dns role still serves with the calls that sandbox refuses.
//
// scripts/unbound-lab.sh runs it, in the lab that already has a running systemd and root
// (hence the shared build tag). It installs throwaway units under /run with names of its
// own, so it touches no unit of a real node.

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

const (
	crashEnv     = "CTRLZ_CRASH_LAB"
	crashStarted = "lab: about to crash"
	crashText    = "lab: a deliberate crash"
	canaryName   = "canary.test"
	canaryAddr   = "203.0.113.77"

	// The two ways a Go service ends on a bug: a panic nobody recovers, and a fatal error of
	// the runtime, which no recover and no traceback level reaches.
	crashByPanic = "panic"
	crashByThrow = "throw"
)

// TestMain is also the program of the throwaway units: started with crashEnv it crashes
// in a goroutine that holds a client address and a queried name.
func TestMain(m *testing.M) {
	if how := os.Getenv(crashEnv); how != "" {
		var name [255]byte
		copy(name[:], "\x06canary\x04test")
		fmt.Println(crashStarted)
		go crashHolding(how, netip.MustParseAddr(canaryAddr), name)
		time.Sleep(time.Minute)
		os.Exit(0)
	}
	if dir := os.Getenv(sandboxEnv); dir != "" {
		sandboxProbe(dir)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

const sandboxEnv = "CTRLZ_SANDBOX_LAB"

// fsIocResvsp64 is FS_IOC_RESVSP64, _IOW('X', 42, struct space_resv): the other door to what
// fallocate does with FALLOC_FL_KEEP_SIZE, open on any regular file and to any user.
const fsIocResvsp64 = 0x4030582a

// spaceResv is struct space_resv of the kernel.
type spaceResv struct {
	Type, Whence int16
	Start, Len   int64
	Sysid        int32
	Pid          uint32
	_            [4]int32
}

// shmProbe is the file the probe makes in shared memory.
const shmProbe = "/dev/shm/ctrlz-lab-probe"

// sandboxProbe tries what a taken-over dns would do to the disk, and the one thing the real
// dns does: an unnamed file in its spool directory, given its name by linkat
// (internal/telemetry). Each attempt prints one line, which the journal keeps.
func sandboxProbe(dir string) {
	say := func(what string, err error) {
		result := "ok"
		if err != nil {
			result = "refused"
		}
		fmt.Printf("probe %s=%s\n", what, result)
	}
	say("spool", func() error {
		fd, err := unix.Open(dir, unix.O_TMPFILE|unix.O_WRONLY|unix.O_CLOEXEC, 0o640)
		if err != nil {
			return err
		}
		defer unix.Close(fd)
		if _, err := unix.Write(fd, make([]byte, 1<<20)); err != nil {
			return err
		}
		return unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), unix.AT_FDCWD, filepath.Join(dir, "sealed"), unix.AT_SYMLINK_FOLLOW)
	}())
	say("mkdir", os.Mkdir(filepath.Join(dir, "made"), 0o700))
	say("fallocate", func() error {
		f, err := os.Create(filepath.Join(dir, "reserved"))
		if err != nil {
			return err
		}
		defer f.Close()
		return unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, 1<<20)
	}())
	say("reserve", func() error {
		path := filepath.Join(dir, "held")
		f, err := os.Create(path)
		if err != nil {
			return err
		}
		defer f.Close()
		// Unlinked first, as an attacker would: no listing shows what is reserved.
		if err := os.Remove(path); err != nil {
			return err
		}
		arg := spaceResv{Len: 1 << 20}
		if _, _, errno := unix.Syscall(unix.SYS_IOCTL, f.Fd(), fsIocResvsp64, uintptr(unsafe.Pointer(&arg))); errno != 0 {
			return errno
		}
		return nil
	}())
	say("shm", os.WriteFile(shmProbe, []byte("x"), 0o600))
	ipc, _ := os.Readlink("/proc/self/ns/ipc")
	fmt.Printf("probe ipc=%s\n", ipc)
	say("iouring", func() error {
		var params [120]byte // struct io_uring_params, all zero
		fd, _, errno := unix.Syscall(unix.SYS_IO_URING_SETUP, 4, uintptr(unsafe.Pointer(&params[0])), 0)
		if errno != 0 {
			return errno
		}
		return unix.Close(int(fd))
	}())
	say("big", os.WriteFile(filepath.Join(dir, "big"), make([]byte, 9<<20), 0o640))
	say("tmp", os.WriteFile("/tmp/ctrlz-probe", []byte("x"), 0o600))
	say("vartmp", os.WriteFile("/var/tmp/ctrlz-probe", []byte("x"), 0o600))
	fmt.Println("probe done")
}

// probeUnit runs this test binary as a unit with the given lines of sandbox and returns what
// it could do. The binary is copied out of /tmp, which the unit may not see, beside the
// directory that stands for the spool.
func probeUnit(t *testing.T, name, sandbox string) map[string]string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	base := "/var/lib/" + strings.TrimSuffix(name, ".service")
	t.Cleanup(func() { _, _ = asRoot(t, "", "rm", "-rf", base) })
	mustRoot(t, "", "install", "-d", "-m", "0755", base)
	mustRoot(t, "", "install", "-d", "-m", "0777", base+"/spool")
	mustRoot(t, "", "install", "-m", "0755", exe, base+"/probe")
	runtimeUnit(t, name, "[Service]\nType=oneshot\nUser=nobody\nNoNewPrivileges=yes\nLimitCORE=0\nProtectSystem=strict\nPrivateTmp=yes\n"+
		"ReadWritePaths="+base+"/spool\nEnvironment="+sandboxEnv+"="+base+"/spool\n"+sandbox+"ExecStart="+base+"/probe\n", "")
	mustRoot(t, "", "systemctl", "start", name)
	for i := 0; i < 50; i++ {
		mustRoot(t, "", "journalctl", "--sync")
		text := mustRoot(t, "", "journalctl", "-u", name, "-o", "cat", "--no-pager")
		if strings.Contains(text, "probe done") {
			got := map[string]string{}
			for _, l := range strings.Split(text, "\n") {
				if k, v, ok := strings.Cut(strings.TrimPrefix(l, "probe "), "="); ok && strings.HasPrefix(l, "probe ") {
					got[k] = v
				}
			}
			return got
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("the journal of %s never showed the probe", name)
	return nil
}

// dnsSandboxOnRealSystemd: mutations caught: a sandbox line that systemd does not take (it
// only warns), InaccessiblePaths that loses to PrivateTmp, a filter that also stops the
// spool's own writer, and each of the limits removed from the unit.
func dnsSandboxOnRealSystemd(t *testing.T, suffix string) {
	t.Helper()
	var sandbox string
	for _, key := range []string{"InaccessiblePaths", "PrivateDevices", "PrivateIPC", "SystemCallFilter", "SystemCallErrorNumber", "SystemCallArchitectures", "LimitFSIZE"} {
		sandbox += unitLines(t, "ctrlz-dns", key)
	}
	// The control: without those lines the same process can, so a refusal below means something.
	t.Cleanup(func() { _, _ = asRoot(t, "", "rm", "-f", shmProbe) })
	control := probeUnit(t, "ctrlz-lab-disk-control"+suffix, "")
	for _, what := range []string{"spool", "mkdir", "fallocate", "reserve", "shm", "big", "tmp", "vartmp"} {
		if control[what] != "ok" {
			t.Fatalf("without the sandbox %s is %q, so this test proves nothing: %v", what, control[what], control)
		}
	}
	mustRoot(t, "", "rm", "-f", shmProbe)
	got := probeUnit(t, "ctrlz-lab-disk"+suffix, sandbox)
	want := map[string]string{"spool": "ok", "mkdir": "refused", "fallocate": "refused", "reserve": "refused", "shm": "refused", "iouring": "refused", "big": "refused", "tmp": "refused", "vartmp": "refused"}
	for what, result := range want {
		if got[what] != result {
			t.Errorf("under the sandbox of ctrlz-dns %s is %q, want %q", what, got[what], result)
		}
	}
	if got["ipc"] == "" || got["ipc"] == control["ipc"] {
		t.Errorf("under the sandbox of ctrlz-dns the IPC namespace is %q, the host's %q: a segment would outlive the process", got["ipc"], control["ipc"])
	}
}

// dnsRoleServesWithoutIoctl runs the dns role's own test of a whole start (the listeners of
// every transport, the agent's socket, an image) as a unit that refuses what the real unit
// refuses of ioctl and io_uring. mkdir is left open: the test makes its own directories.
// Mutation caught: a listener or a library that needs ioctl to start or to answer.
func dnsRoleServesWithoutIoctl(t *testing.T, suffix string) {
	t.Helper()
	const test = "TestRunWithTheAgentSocket"
	filter := strings.Replace(unitLines(t, "ctrlz-dns", "SystemCallFilter"), "mkdir mkdirat ", "", 1)
	if !strings.Contains(filter, " ioctl ") || strings.Contains(filter, "mkdir") {
		t.Fatalf("the filter for the role is %q", filter)
	}
	built := filepath.Join(t.TempDir(), "dnsrole.test")
	if out, err := exec.Command("go", "test", "-c", "-o", built, "../dnsrole").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	name := "ctrlz-lab-role" + suffix
	base := "/var/lib/" + strings.TrimSuffix(name, ".service")
	t.Cleanup(func() { _, _ = asRoot(t, "", "rm", "-rf", base) })
	mustRoot(t, "", "install", "-d", "-m", "0755", base)
	mustRoot(t, "", "install", "-d", "-m", "0777", base+"/tmp")
	mustRoot(t, "", "install", "-m", "0755", built, base+"/probe")
	sandbox := filter
	for _, key := range []string{"PrivateDevices", "PrivateIPC", "SystemCallErrorNumber", "SystemCallArchitectures"} {
		sandbox += unitLines(t, "ctrlz-dns", key)
	}
	runtimeUnit(t, name, "[Service]\nType=oneshot\nUser=nobody\nNoNewPrivileges=yes\nLimitCORE=0\nProtectSystem=strict\n"+
		"ReadWritePaths="+base+"/tmp\nWorkingDirectory="+base+"/tmp\nEnvironment=TMPDIR="+base+"/tmp\n"+sandbox+
		"ExecStart="+base+"/probe -test.run=^"+test+"$ -test.v -test.timeout=60s\n", "")
	out, err := asRoot(t, "", "systemctl", "start", name)
	text := ""
	for i := 0; i < 50; i++ {
		mustRoot(t, "", "journalctl", "--sync")
		text = mustRoot(t, "", "journalctl", "-u", name, "-o", "cat", "--no-pager")
		if strings.Contains(text, "--- PASS: "+test) {
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("the dns role did not serve with ioctl refused: %v %s\n%s", err, out, text)
}

// crashHolding has a client address and a name by value in its frame, and a panic value that
// quotes both.
//
//go:noinline
func crashHolding(how string, src netip.Addr, name [255]byte) {
	if how == crashByThrow {
		// A stack overflow is a fatal error of the runtime; the small limit only makes it quick.
		debug.SetMaxStack(64 << 10)
		crashOverflow(src, name, 0)
	}
	panic(crashText + " for " + string(name[1:7]) + ".test from " + src.String())
}

//go:noinline
func crashOverflow(src netip.Addr, name [255]byte, depth int) byte {
	if depth < 0 {
		return 0
	}
	return crashOverflow(src, name, depth+1) + name[depth%len(name)]
}

func asRoot(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	if os.Geteuid() != 0 {
		args = append([]string{"sudo", "-n"}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func mustRoot(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, err := asRoot(t, stdin, args...)
	if err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return out
}

// runtimeUnit installs name under /run/systemd/system, with an optional drop-in, and
// takes both away when the test ends.
func runtimeUnit(t *testing.T, name, text, dropIn string) {
	t.Helper()
	path := "/run/systemd/system/" + name
	t.Cleanup(func() {
		_, _ = asRoot(t, "", "systemctl", "stop", name)
		_, _ = asRoot(t, "", "systemctl", "reset-failed", name)
		_, _ = asRoot(t, "", "rm", "-rf", path, path+".d")
		_, _ = asRoot(t, "", "systemctl", "daemon-reload")
	})
	mustRoot(t, text, "tee", path)
	if dropIn != "" {
		mustRoot(t, "", "mkdir", "-p", path+".d")
		mustRoot(t, dropIn, "tee", path+".d/10-limits.conf")
	}
	mustRoot(t, "", "systemctl", "daemon-reload")
}

// unitLines are the lines of a real unit file that set key, as they stand.
func unitLines(t *testing.T, unit, key string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(realPackaging, "systemd", unit+".service"))
	if err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, key+"=") {
			out.WriteString(l + "\n")
		}
	}
	if out.Len() == 0 {
		t.Fatalf("%s sets no %s", unit, key)
	}
	return out.String()
}

// crashJournal runs this test binary as a unit with the given lines of settings, has it crash
// in the way how names, and returns what the journal kept. It waits for systemd's own account
// of the exit and, when until is set, for that text too.
func crashJournal(t *testing.T, name, how, settings, until string) string {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	runtimeUnit(t, name, "[Service]\nType=oneshot\nLimitCORE=0\nEnvironment="+crashEnv+"="+how+"\n"+settings+"ExecStart="+exe+"\n", "")
	if out, err := asRoot(t, "", "systemctl", "start", name); err == nil {
		t.Fatalf("%s did not crash\n%s", name, out)
	}
	// journald reads the unit's streams on its own time.
	var text string
	for i := 0; i < 50; i++ {
		mustRoot(t, "", "journalctl", "--sync")
		text = mustRoot(t, "", "journalctl", "-u", name, "-o", "cat", "--no-pager")
		// Status 2 is how a Go program ends on a panic and on a fatal error alike.
		if strings.Contains(text, "status=2") && strings.Contains(text, crashStarted) && strings.Contains(text, until) {
			return text
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatalf("the journal of %s never showed the crash and %q:\n%s", name, until, text)
	return ""
}

// Mutations caught: StandardError=null removed from a unit that sees clients (a panic value,
// and every goroutine of a runtime throw, reach the journal), GOTRACEBACK removed from a Go
// unit, standard output lost, a ceiling systemd does not take (a typing error in the
// percentage is only a warning to it, and the unit starts with none), swap left open beside
// it, and a drop-in that resets Environment=.
func TestUnitsOnRealSystemdLab(t *testing.T) {
	if _, err := os.Stat("/run/systemd/system"); err != nil {
		t.Fatal("no running systemd: this lab cannot judge the units")
	}
	suffix := "-" + strconv.Itoa(os.Getpid()) + ".service"

	// The controls: without the settings the journal does get the address, the name and the
	// frames, so their absence below means something.
	control := crashJournal(t, "ctrlz-lab-panic-control"+suffix, crashByPanic, "", "crashHolding")
	if !strings.Contains(control, "goroutine ") || !strings.Contains(control, canaryName) || !strings.Contains(control, canaryAddr) {
		t.Fatalf("the control kept no frame or no canary, so this test proves nothing:\n%s", control)
	}
	// The traceback setting alone does not quiet a fatal error of the runtime, which is why
	// standard error must go nowhere.
	control = crashJournal(t, "ctrlz-lab-throw-control"+suffix, crashByThrow, unitLines(t, "ctrlz-dns", "Environment"), "crashOverflow")
	if !strings.Contains(control, "stack overflow") || !strings.Contains(control, "goroutine ") {
		t.Fatalf("the control shows no runtime throw with frames, so this test proves nothing:\n%s", control)
	}

	for _, unit := range goUnits(t) {
		short := strings.TrimPrefix(unit, "ctrlz-")
		// The second wall by itself: no frame for a panic.
		text := crashJournal(t, "ctrlz-lab-frames-"+short+suffix, crashByPanic, unitLines(t, unit, "Environment"), crashText)
		if strings.Contains(text, "goroutine ") || strings.Contains(text, "crashHolding") {
			t.Errorf("%s: a panic writes frames to the journal:\n%s", unit, text)
		}
		if unit == "ctrlz-upgrade" {
			continue // root's one-shot: it holds nothing of a client and keeps its standard error
		}
		settings := unitLines(t, unit, "Environment") + unitLines(t, unit, "StandardOutput") + unitLines(t, unit, "StandardError")
		for _, how := range []string{crashByPanic, crashByThrow} {
			text := crashJournal(t, "ctrlz-lab-"+how+"-"+short+suffix, how, settings, "")
			for _, secret := range []string{canaryName, canaryAddr, "goroutine ", "crashHolding", "crashOverflow"} {
				if strings.Contains(text, secret) {
					t.Errorf("%s: a %s writes %q to the journal:\n%s", unit, how, secret, text)
				}
			}
		}
	}

	dnsSandboxOnRealSystemd(t, suffix)
	dnsRoleServesWithoutIoctl(t, suffix)

	name := "ctrlz-lab-memory" + suffix
	runtimeUnit(t, name, "[Service]\nType=exec\n"+unitLines(t, "ctrlz-dns", "Environment")+unitLines(t, "ctrlz-dns", "MemoryMax")+unitLines(t, "ctrlz-dns", "MemorySwapMax")+"ExecStart=/bin/sleep 60\n",
		"[Service]\nEnvironment=GOMEMLIMIT=64MiB\n")
	mustRoot(t, "", "systemctl", "start", name)
	env := mustRoot(t, "", "systemctl", "show", "-p", "Environment", "--value", name)
	for _, want := range []string{quietCrash, "GOMEMLIMIT=64MiB"} {
		if !strings.Contains(env, want) {
			t.Errorf("the environment with the drop-in is %q, without %s", env, want)
		}
	}
	// What the kernel enforces, not what systemd says it was told.
	cgroup := strings.TrimSpace(mustRoot(t, "", "systemctl", "show", "-p", "ControlGroup", "--value", name))
	raw := strings.TrimSpace(mustRoot(t, "", "cat", "/sys/fs/cgroup"+cgroup+"/memory.max"))
	limit, err := strconv.ParseInt(raw, 10, 64)
	if err != nil {
		t.Fatalf("the unit has no memory limit: memory.max is %q", raw)
	}
	want := memTotal(t) * 75 / 100
	if limit < want*99/100 || limit > want*101/100 {
		t.Errorf("memory.max is %d, want 75%% of the host, %d", limit, want)
	}
	if swap := strings.TrimSpace(mustRoot(t, "", "cat", "/sys/fs/cgroup"+cgroup+"/memory.swap.max")); swap != "0" {
		t.Errorf("memory.swap.max is %q, want 0", swap)
	}

	// The two Unbounds hold queried names too (the identified one with no memory
	// ceiling of its own, the free one with one).
	for _, unit := range []string{"ctrlz-unbound", "ctrlz-unbound-free"} {
		name := "ctrlz-lab-swap-" + strings.TrimPrefix(unit, "ctrlz-") + suffix
		limits := unitLines(t, unit, "MemorySwapMax")
		if unit == "ctrlz-unbound-free" {
			limits += unitLines(t, unit, "MemoryMax")
		}
		runtimeUnit(t, name, "[Service]\nType=exec\n"+limits+"ExecStart=/bin/sleep 60\n", "")
		mustRoot(t, "", "systemctl", "start", name)
		cgroup := strings.TrimSpace(mustRoot(t, "", "systemctl", "show", "-p", "ControlGroup", "--value", name))
		if swap := strings.TrimSpace(mustRoot(t, "", "cat", "/sys/fs/cgroup"+cgroup+"/memory.swap.max")); swap != "0" {
			t.Errorf("%s: memory.swap.max is %q, want 0", unit, swap)
		}
	}
}

func memTotal(t *testing.T) int64 {
	t.Helper()
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) == 3 && f[0] == "MemTotal:" {
			kb, err := strconv.ParseInt(f[1], 10, 64)
			if err != nil {
				t.Fatal(err)
			}
			return kb * 1024
		}
	}
	t.Fatal("no MemTotal")
	return 0
}
