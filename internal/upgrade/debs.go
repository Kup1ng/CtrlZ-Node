package upgrade

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// `sudo ctrlz-node upgrade unbound <version>` and `upgrade os <version>` (p6-ops 7.3). The
// steps are those of the node upgrade: the root-owned root.json moves forward through the chain the
// agent collected (4.2 step 4), the root-owned verifier checks the manifest against it and against
// /etc/ctrlz/versions/<kind>, only the listed files are copied into a root-owned directory, the
// copy is checked again, and then apply-debs.sh from the copy installs. Nothing the agent wrote is
// trusted but the signatures.
//
// The two differ after the install. `unbound` replaces the resolver, so it keeps the set it
// installed root-owned, restarts the two processes and, when one does not run the new binary and
// answer within a time, puts the previous set back. `os` upgrades what is installed and older,
// restarts nothing and says whether the host asks for a reboot.

// Production paths of the package upgrades.
const (
	// DefaultVersions holds, one file each, the highest number installed of a kind (the rollback
	// floor of SC 13), root-owned.
	DefaultVersions = "/etc/ctrlz/versions"
	// DefaultKeep is where the root-owned copies of installed sets live.
	DefaultKeep = "/var/lib/ctrlz-upgrade"
	// DefaultServing is the file the agent writes: whether the node is the advertised node of a pair.
	DefaultServing = "/var/lib/ctrlz/serving"
	// DefaultChain is the agent's directory of root envelopes (keys/roots).
	DefaultChain = "/var/lib/ctrlz/keys/roots"
	// DefaultHealth is how long a restarted resolver has to run the new binary and answer.
	DefaultHealth = 120 * time.Second
)

// The two node resolvers: their units and the loopback addresses they answer on (package
// agent/unbound DefaultParams; a test holds the two to each other).
var resolvers = [...]struct{ unit, addr string }{
	{"ctrlz-unbound.service", "127.0.0.10:5300"},
	{"ctrlz-unbound-free.service", "127.0.0.11:5300"},
}

// DebsKind is one of the two package upgrades.
type DebsKind struct {
	// Name is the word of the command, Dir the agent's directory under bundles/ and the record
	// under /etc/ctrlz/versions, Verify the --kind of ctrlz-verify.
	Name, Dir, Verify string
}

var (
	// KindUnbound is `upgrade unbound`.
	KindUnbound = DebsKind{"unbound", "unbound", "unbound"}
	// KindOS is `upgrade os`.
	KindOS = DebsKind{"os", "os_debs", "os_debs"}
)

// DebsEnv is where things are for the package upgrades.
type DebsEnv struct {
	Env
	VersionsDir string
	KeepDir     string
	// ServingFile is the agent's answer to "does this node serve" (ServingFile of package agent).
	ServingFile string
	// Proc is /proc: a resolver's main process is judged stale by what its exe and maps name.
	Proc string
	// Probe asks the resolver at addr for an answer; Health is how long it has, Poll how often it
	// is asked, Sleep waits. A test replaces each.
	Probe func(ctx context.Context, addr string) error
	// Stale says whether process pid runs a binary that was replaced; nil reads Proc.
	Stale  func(pid int) bool
	Health time.Duration
	Poll   time.Duration
	Sleep  func(time.Duration)
	// Now is the clock of the health budget; nil is time.Now.
	Now func() time.Time
}

// DefaultDebs is the production setup.
func DefaultDebs() DebsEnv {
	e := Default()
	e.ChainDir = DefaultChain
	return DebsEnv{Env: e, VersionsDir: DefaultVersions, KeepDir: DefaultKeep, ServingFile: DefaultServing, Proc: "/proc",
		Probe: probeDNS, Health: DefaultHealth, Poll: time.Second, Sleep: time.Sleep}
}

// RunDebs is the subcommand `upgrade unbound|os <version> [--serving]` with the signal handling of
// Run: an interrupt cancels the context, and what a step does on the way out is its own cleanup.
func RunDebs(k DebsKind, args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return DefaultDebs().MainDebs(ctx, k, args)
}

// MainDebs parses the arguments (what follows the kind) and returns the exit code.
func (e DebsEnv) MainDebs(ctx context.Context, k DebsKind, args []string) int {
	serving := false
	var rest []string
	for _, a := range args {
		if a == "--serving" {
			serving = true
			continue
		}
		rest = append(rest, a)
	}
	var v uint64
	if len(rest) == 1 {
		v, _ = strconv.ParseUint(rest[0], 10, 64)
	}
	if len(rest) != 1 || v == 0 || rest[0] != strconv.FormatUint(v, 10) {
		fmt.Fprintf(e.Stderr, "usage: ctrlz-node upgrade %s <version> [--serving]   (the version is a number)\n", k.Name)
		return 2
	}
	if err := e.DoDebs(ctx, k, v, serving); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-node upgrade %s: %v\n", k.Name, err)
		return 1
	}
	return 0
}

// ErrServing is the refusal on a node that is the advertised node of a pair.
var ErrServing = errors.New("this node is the advertised node of a pair: upgrade the fallback first, one node at a time, or pass --serving")

// debsPath matches the files a package bundle may hold.
var debsPath = regexp.MustCompile(`^debs/[A-Za-z0-9][A-Za-z0-9._+~-]*\.deb$`)

// checkDebsLayout holds a verified manifest to the layout of 9.1: the script, a package list, the
// packages, and nothing else. The verifier checked what the manifest says; this checks that the
// manifest says what an install can use, so a signed bundle of another shape is not run.
func checkDebsLayout(m *signv1.Manifest) error {
	script, debs := false, 0
	for _, f := range m.Files {
		switch {
		case f.Path == "apply-debs.sh":
			script = true
		case f.Path == "packages.txt":
		case debsPath.MatchString(f.Path):
			debs++
		default:
			return errors.New("the bundle lists a file a package bundle does not hold")
		}
	}
	if !script || debs == 0 {
		return errors.New("the bundle holds no apply-debs.sh or no packages")
	}
	return nil
}

// DoDebs is one upgrade of kind k to the bundle of version v.
func (e DebsEnv) DoDebs(ctx context.Context, k DebsKind, v uint64, serving bool) error {
	if e.Geteuid() != 0 {
		return ErrNotRoot
	}
	if !serving {
		if b, err := readNoLink(e.ServingFile, 16); err == nil && strings.TrimSpace(string(b)) == "1" {
			return ErrServing
		}
	}
	// `unbound` shares a stage directory and one install record with every other run of itself, so
	// two at once could remove each other's set and leave a failed install with no way back. The lock
	// is taken before the installed number is read, so the second run sees what the first wrote.
	// `os` stages in its own temporary directory and keeps nothing, so it needs none.
	if k == KindUnbound {
		if err := os.MkdirAll(e.KeepDir, 0o700); err != nil {
			return fmt.Errorf("the directory of the kept sets: %w", err)
		}
		unlock, err := lockUpgrade(filepath.Join(e.KeepDir, "unbound.lock"))
		if err != nil {
			if errors.Is(err, errUpgradeRunning) {
				return err
			}
			return fmt.Errorf("the lock of the upgrade: %w", err)
		}
		defer unlock()
	}
	installed, err := e.installedDebs(k)
	if err != nil {
		return err
	}
	if v <= installed {
		return fmt.Errorf("version %d is not above the installed version %d", v, installed)
	}
	src, err := openPlainRoot(e.Bundles, k.Dir, strconv.FormatUint(v, 10))
	if err != nil {
		return errors.New("no downloaded bundle of that version")
	}
	defer src.Close()

	// `unbound` keeps its set root-owned where the next rollback can find it; `os` keeps nothing.
	var stage string
	if k == KindUnbound {
		stage = filepath.Join(e.KeepDir, "unbound", strconv.FormatUint(v, 10))
		if err := os.MkdirAll(filepath.Dir(stage), 0o700); err != nil {
			return fmt.Errorf("the directory of the kept sets: %w", err)
		}
		// A copy left by a run that did not finish is not a set that ran: replaced, never reused.
		if err := os.RemoveAll(stage); err != nil {
			return fmt.Errorf("an old copy of this version: %w", err)
		}
		if err := os.Mkdir(stage, 0o700); err != nil {
			return fmt.Errorf("the directory of the kept set: %w", err)
		}
	} else {
		e.sweepStaleStages()
		if stage, err = os.MkdirTemp(e.StageParent, "ctrlz-upgrade-"); err != nil {
			return fmt.Errorf("staging directory: %w", err)
		}
		if err := os.Chmod(stage, 0o700); err != nil {
			_ = os.RemoveAll(stage)
			return err
		}
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(stage)
		}
	}()

	m, err := e.stageBundle(ctx, src, stage, []string{"--kind", k.Verify, "--installed", strconv.FormatUint(installed, 10), "--above", "--version", strconv.FormatUint(v, 10)})
	if err != nil {
		return err
	}
	if err := checkDebsLayout(m); err != nil {
		return err
	}
	script := filepath.Join(stage, "apply-debs.sh")

	if k == KindOS {
		var out bytes.Buffer
		if err := e.Runner.Run(ctx, io.MultiWriter(e.Stdout, &out), e.Stderr, "sh", script, "os", "--stage", stage); err != nil {
			return errors.New("the install of the packages failed; see the messages above")
		}
		if bytes.Contains(out.Bytes(), []byte("reboot_required")) {
			fmt.Fprintln(e.Stdout, "reboot_required")
		}
		return e.writeNumber(k, v)
	}

	// The set to go back to is found before anything changes: a node with none cannot be given a
	// way back, and it is told so before the resolver is touched, not after.
	prev, err := e.previousSet(installed)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	// From here the host changes, and a way back is promised for every failure after this point. An
	// interrupt (the SSH session dropping is the usual one) must not cancel the way back: a command
	// started on a cancelled context never starts (exec.CommandContext). So the install, the
	// restarts and the rollback run on a context that keeps ctx's values and ignores its end. They are
	// bounded by apt's own lock timeout and by the health budget.
	ctx = context.WithoutCancel(ctx)
	// The script records, just before it asks apt to install, the version it hands to apt for each of
	// the three packages (see apply-debs.sh). A record left by an earlier run is never taken for this
	// one's.
	before := filepath.Join(e.KeepDir, "unbound-before")
	_ = os.Remove(before)
	defer os.Remove(before)
	if err := e.Runner.Run(ctx, e.Stdout, e.Stderr, "sh", script, "unbound", "--stage", stage, "--before", before); err != nil {
		ierr := "the install of the packages failed; see the messages above"
		// No record: the script stopped before it asked apt to install, so nothing changed and nothing is
		// put back. Without this, the rollback would take a host that is newer than the kept set (a
		// security update of its own apt) down to the kept set after a refusal that touched nothing.
		if _, serr := os.Lstat(before); serr != nil {
			return errors.New(ierr)
		}
		// The dry run only shows that the set resolves; apt can still fail in dpkg and leave some of the
		// three packages replaced or half configured. The rollback installs only the packages whose
		// version differs from the record, so it is a no-op (and reports so) when nothing had changed.
		changed, rerr := e.putBack(ctx, script, prev, before)
		switch {
		case rerr != nil:
			return errors.New(ierr + "; putting the previous set back failed too, the resolver needs attention by hand")
		case changed:
			if herr := e.restartBoth(ctx); herr != nil {
				return errors.New(ierr + "; the previous set was put back, but the resolver is still not healthy")
			}
			return errors.New(ierr + "; the previous set was put back")
		}
		return errors.New(ierr)
	}
	if herr := e.restartBoth(ctx); herr != nil {
		// The new package is installed and a resolver does not run it or does not answer: the set that
		// ran before goes back, and the two processes are started on it again. The exit is non-zero
		// in every case, and the installed number does not rise.
		fmt.Fprintf(e.Stderr, "the resolver is not healthy on the new package (%v); putting the previous set back\n", herr)
		if _, rerr := e.putBack(ctx, script, prev, before); rerr != nil {
			return errors.New("the new package is not healthy and the rollback failed too; the resolver needs attention by hand")
		}
		if herr2 := e.restartBoth(ctx); herr2 != nil {
			return errors.New("the new package was taken back, but the resolver is still not healthy")
		}
		return errors.New("the resolver did not run the new package and answer in time; the previous set is back")
	}
	keep = true
	if err := e.writeNumber(k, v); err != nil {
		return err
	}
	e.pruneKept(v, installed)
	return nil
}

// putBack runs the script's rollback onto the kept set prev, for the owned packages
// the run that failed can have changed (the record before says which). changed is false when the script reported
// that there was nothing to install, so nothing needs a restart; any other success counts as a
// change. A package the run changed goes to the kept set's version, which can be older than the one
// the host had before the run (no .deb of that version is kept); the first run of a node has no
// better set to offer.
func (e DebsEnv) putBack(ctx context.Context, script, prev, before string) (changed bool, err error) {
	var out bytes.Buffer
	if err := e.Runner.Run(ctx, io.MultiWriter(e.Stdout, &out), e.Stderr, "sh", script, "rollback", "--stage", prev, "--before", before); err != nil {
		return false, err
	}
	return !bytes.Contains(out.Bytes(), []byte("nothing to install")), nil
}

// installedDebs reads the highest number installed of the kind; none is 0, so a first upgrade
// takes any version (the verifier still holds it to the root).
func (e DebsEnv) installedDebs(k DebsKind) (uint64, error) {
	b, err := readNoLink(filepath.Join(e.VersionsDir, k.Dir), 64)
	if err != nil {
		return 0, errors.New("the installed number does not read")
	}
	if b == nil {
		return 0, nil
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, errors.New("the installed number is not a number")
	}
	return n, nil
}

// writeNumber raises the record, by a rename, only after the install has succeeded.
func (e DebsEnv) writeNumber(k DebsKind, v uint64) error {
	if err := (XrayEnv{}).writeAtomic(filepath.Join(e.VersionsDir, k.Dir), []byte(fmt.Sprintf("%d\n", v)), 0o644); err != nil {
		return fmt.Errorf("writing the installed number: %w", err)
	}
	return nil
}

// previousSet is the directory whose packages a rollback installs: the set the last `upgrade
// unbound` kept, and for the first upgrade of a node the running node bundle's copy, whose debs/
// holds the Unbound it was installed with (apply.sh keeps it, 7.3).
func (e DebsEnv) previousSet(installed uint64) (string, error) {
	if installed > 0 {
		d := filepath.Join(e.KeepDir, "unbound", strconv.FormatUint(installed, 10))
		if fi, err := os.Lstat(d); err == nil && fi.IsDir() {
			return d, nil
		}
	}
	// The running version, not the floor: after a rollback the floor is the build that was left, whose kept
	// copy is gone.
	if n, err := e.Env.Installed(); err == nil {
		d := filepath.Join(e.KeepDir, "node", strconv.FormatUint(n, 10))
		if fi, err := os.Lstat(filepath.Join(d, "debs")); err == nil && fi.IsDir() {
			return d, nil
		}
	}
	return "", errors.New("no kept set of the Unbound that runs now to go back to; nothing was changed")
}

// pruneKept keeps the set just installed and the one that ran before it.
func (e DebsEnv) pruneKept(now, before uint64) {
	dir := filepath.Join(e.KeepDir, "unbound")
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, d := range ents {
		n, err := strconv.ParseUint(d.Name(), 10, 64)
		if err == nil && (n == now || n == before) {
			continue
		}
		_ = os.RemoveAll(filepath.Join(dir, d.Name()))
	}
}

// restartBoth restarts the identified process and, once that is running the installed binary and
// answers on loopback, the free one, as apply.sh does. It does not wait for the agent's stale
// restart, which is limited to one in ten minutes (p4-nodes 7.1).
func (e DebsEnv) restartBoth(ctx context.Context) error {
	for _, r := range resolvers {
		if err := e.Runner.Run(ctx, io.Discard, e.Stderr, "systemctl", "restart", r.unit); err != nil {
			return fmt.Errorf("%s did not restart", r.unit)
		}
		if err := e.waitHealthy(ctx, r.unit, r.addr); err != nil {
			return err
		}
	}
	return nil
}

// waitHealthy waits for the main process of unit to run the binary on disk and answer at addr.
func (e DebsEnv) waitHealthy(ctx context.Context, unit, addr string) error {
	sleep := e.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	poll := e.Poll
	if poll <= 0 {
		poll = time.Second
	}
	health := e.Health
	if health <= 0 {
		health = DefaultHealth
	}
	now := e.Now
	if now == nil {
		now = time.Now
	}
	// The budget is the wall clock: a resolver that is up but silent costs its probe's own timeout on
	// every round, so counting polls alone would stretch 120 s to several minutes. The poll count is
	// kept as a second bound (it can only trip after at least that much sleeping) so a test with a
	// fake sleep ends.
	start := now()
	var last error
	for waited := time.Duration(0); ; waited += poll {
		if err := ctx.Err(); err != nil {
			return err
		}
		last = e.healthyOnce(ctx, unit, addr)
		if last == nil {
			return nil
		}
		if waited >= health || now().Sub(start) >= health {
			return fmt.Errorf("%s: %w", unit, last)
		}
		sleep(poll)
	}
}

func (e DebsEnv) healthyOnce(ctx context.Context, unit, addr string) error {
	var out bytes.Buffer
	if err := e.Runner.Run(ctx, &out, io.Discard, "systemctl", "show", "-p", "MainPID", "--value", unit); err != nil {
		return errors.New("the unit's process cannot be read")
	}
	pid, err := strconv.Atoi(strings.TrimSpace(out.String()))
	if err != nil || pid <= 0 {
		return errors.New("no main process")
	}
	stale := e.Stale
	if stale == nil {
		stale = e.staleProcess
	}
	if stale(pid) {
		return errors.New("the process runs a binary that was replaced")
	}
	if e.Probe == nil {
		return errors.New("no probe")
	}
	if err := e.Probe(ctx, addr); err != nil {
		return errors.New("no answer on loopback")
	}
	return nil
}

// staleRe is a mapped file under a system directory that is gone from disk: the process holds the
// old library, as apply.sh's stale_process judges (p4n-W5c-r6-6).
var staleRe = regexp.MustCompile(` /(usr|lib|lib64|bin|sbin|opt)/.* \(deleted\)$`)

// staleProcess says whether the process runs a deleted binary or maps a deleted system file. A
// process whose files cannot be read is stale: it is not shown to run the new package.
func (e DebsEnv) staleProcess(pid int) bool {
	p := filepath.Join(e.Proc, strconv.Itoa(pid))
	exe, err := os.Readlink(filepath.Join(p, "exe"))
	if err != nil || strings.HasSuffix(exe, " (deleted)") {
		return true
	}
	maps, err := readNoLink(filepath.Join(p, "maps"), 8<<20)
	if err != nil {
		return true
	}
	for _, l := range strings.Split(string(maps), "\n") {
		if staleRe.MatchString(l) {
			return true
		}
	}
	return false
}

// probeDNS asks the resolver at addr for `localhost. A`, which an Unbound answers from its own
// built-in zone with no network, and takes any reply with the right id as an answer.
func probeDNS(ctx context.Context, addr string) error {
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return err
	}
	q := []byte{id[0], id[1], 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0}
	q = append(q, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0, 0, 1, 0, 1)
	d := net.Dialer{Timeout: 2 * time.Second}
	c, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write(q); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := c.Read(buf)
	if err != nil {
		return err
	}
	if n < 12 || buf[0] != id[0] || buf[1] != id[1] || buf[2]&0x80 == 0 {
		return errors.New("not an answer to the query")
	}
	return nil
}
