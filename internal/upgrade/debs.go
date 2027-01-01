package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

// `sudo ctrlz-node upgrade unbound <version>` and `upgrade os <version> [--repair]` (p6-ops 7.3). The
// steps are those of the node upgrade: the root-owned root.json moves forward through the chain the
// agent collected (4.2 step 4), the root-owned verifier checks the manifest against it and against
// /etc/ctrlz/versions/<kind>, only the listed files are copied into a root-owned directory, the
// copy is checked again, and then apply-debs.sh from the copy installs. Nothing the agent wrote is
// trusted but the signatures.
//
// The two differ after the install. `unbound` replaces the resolver, so it keeps the set it
// installed root-owned, restarts the two processes and, when one does not run the new binary and
// resolve within a time (see debs_health.go), puts the previous set back. What it holds the new set
// to is written down until a set is known good, so that a second run after an unfinished one does
// not take its measure from the broken set. `os` upgrades what is installed and older, restarts
// nothing and says whether the host asks for a reboot; when it fails, the script says what is wrong
// and the command ends with a code of its own (debs_os.go). On a host that dpkg holds unfinished it
// changes nothing unless `--repair` is given.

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
	// DefaultUnboundConf is where the agent writes the two resolver configurations.
	DefaultUnboundConf = "/etc/ctrlz/unbound"
	// DefaultHealth is how long a restarted resolver has to run the new binary and resolve.
	DefaultHealth = 120 * time.Second
	// DefaultDpkgLock is the frontend lock that apt and dpkg hold for as long as they run.
	DefaultDpkgLock = "/var/lib/dpkg/lock-frontend"
	// DefaultDpkgWait is how long a run waits for another apt or dpkg to be done, the wait of
	// apply-debs.sh.
	DefaultDpkgWait = 300 * time.Second
)

// debsLock is the one lock file of both kinds, in KeepDir. It has the name that builds before this one
// lock for `unbound`, so a run of an older binary is excluded too.
const debsLock = "unbound.lock"

// resolver is one node resolver: its unit, the loopback address it answers on and the name of its
// configuration (package agent/unbound; a test holds the two to each other).
type resolver struct{ unit, addr, conf string }

var resolvers = [...]resolver{
	{"ctrlz-unbound.service", "127.0.0.10:5300", unbound.ConfIdentified},
	{"ctrlz-unbound-free.service", "127.0.0.11:5300", unbound.ConfFree},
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
	// Probe asks the resolver at addr whether it answers `localhost.` as a working Unbound does; Health is how
	// long it has, Poll how often it is asked, Sleep waits. A test replaces each.
	Probe func(ctx context.Context, addr string) error
	// Root and Name ask the resolver at addr a question that goes through its validator and
	// iterator: `. SOA`, and a name nobody asked before. Outside walks the same way with no
	// resolver, from the root servers given (debs_health.go).
	Root, Name func(ctx context.Context, addr string) error
	Outside    func(ctx context.Context, roots []netip.AddrPort) error
	// ConfDir holds the two configurations the agent renders, RootHints is the hints file of the
	// installed dns-root-data.
	ConfDir, RootHints string
	// Stale says whether process pid runs a binary that was replaced; nil reads Proc.
	Stale  func(pid int) bool
	Health time.Duration
	Poll   time.Duration
	Sleep  func(time.Duration)
	// Now is the clock of the health budget; nil is time.Now.
	Now func() time.Time
	// Flush puts one file or one directory on disk; nil is flushPath. A test replaces it.
	Flush func(path string) error
	// DpkgBusy says whether an apt or dpkg run holds the package lock; nil is never. DpkgWait is
	// how long such a run is waited for, 0 the default.
	DpkgBusy func() (bool, error)
	DpkgWait time.Duration
	// Repair is `--repair` of this run, which only `upgrade os` takes: dpkg first finishes what it
	// left unfinished.
	Repair bool
}

// DefaultDebs is the production setup.
func DefaultDebs() DebsEnv {
	e := Default()
	e.ChainDir = DefaultChain
	return DebsEnv{Env: e, VersionsDir: DefaultVersions, KeepDir: DefaultKeep, ServingFile: DefaultServing, Proc: "/proc",
		Probe: unbound.ProbeLocalhost, Root: unbound.ProbeRootSOA, Name: unbound.ProbeRandomName, Outside: unbound.ProbeOutside,
		ConfDir: DefaultUnboundConf, RootHints: unbound.DefaultParams(unbound.Identified).RootHints,
		Health: DefaultHealth, Poll: time.Second, Sleep: time.Sleep,
		DpkgBusy: func() (bool, error) { return dpkgBusy(DefaultDpkgLock) }}
}

// RunDebs is the subcommand `upgrade unbound|os <version> [--serving]` (`os` also `[--repair]`)
// with the signal handling of Run: an interrupt cancels the context, and what a step does on the way
// out is its own cleanup.
func RunDebs(k DebsKind, args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// A dropped SSH session leaves stdout and stderr as pipes with no reader, and Go kills a process
	// that writes to one of those two: the run would end with its apt still going. Caught, a write
	// only fails. Notify, not Ignore, so the programs started here get the default again.
	pipe := make(chan os.Signal, 1)
	signal.Notify(pipe, syscall.SIGPIPE)
	defer signal.Stop(pipe)
	return DefaultDebs().MainDebs(ctx, k, args)
}

// MainDebs parses the arguments (what follows the kind) and returns the exit code.
func (e DebsEnv) MainDebs(ctx context.Context, k DebsKind, args []string) int {
	serving := false
	var rest []string
	for _, a := range args {
		switch {
		case a == "--serving":
			serving = true
		case a == "--repair" && k == KindOS:
			e.Repair = true
		default:
			rest = append(rest, a)
		}
	}
	var v uint64
	if len(rest) == 1 {
		v, _ = strconv.ParseUint(rest[0], 10, 64)
	}
	if len(rest) != 1 || v == 0 || rest[0] != strconv.FormatUint(v, 10) {
		flags := "[--serving]"
		if k == KindOS {
			flags += " [--repair]"
		}
		fmt.Fprintf(e.Stderr, "usage: ctrlz-node upgrade %s <version> %s   (the version is a number)\n", k.Name, flags)
		return 2
	}
	if err := e.DoDebs(ctx, k, v, serving); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-node upgrade %s: %v\n", k.Name, err)
		var x *OSError
		if errors.As(err, &x) {
			return x.Code
		}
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
	// A run of a kind shares its directory of copies with every other run of it (and `unbound` one
	// install record too), so two at once could remove each other's set and leave a failed install with
	// no way back. The two kinds share dpkg and policy-rc.d as well: an `os` apt that takes the package
	// lock while `unbound` judges its resolvers would keep the put-back out. So there is one lock for
	// both. It is taken before the installed number is read, so the second run sees what the first wrote.
	if err := os.MkdirAll(e.KeepDir, 0o700); err != nil {
		return fmt.Errorf("the directory of the kept sets: %w", err)
	}
	unlock, err := lockUpgrade(filepath.Join(e.KeepDir, debsLock))
	if err != nil {
		if errors.Is(err, errUpgradeRunning) {
			return err
		}
		return fmt.Errorf("the lock of the upgrade: %w", err)
	}
	defer unlock()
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

	// The copy is under KeepDir, root-owned, for both kinds: `unbound` keeps a good set where the
	// next rollback can find it, and `os` keeps a failed one, whose files the command of exit 12 names and
	// which must still be there after a reboot. It is built beside the kept copies and takes its name
	// only once it has verified: that name is what printed commands give to root and what the apt of an
	// unfinished run may still be reading, so nothing the agent wrote ever stands there unverified, and
	// a run whose bundle does not verify leaves the earlier copy as it was.
	stage := filepath.Join(e.KeepDir, k.Name, strconv.FormatUint(v, 10))
	if err := os.MkdirAll(filepath.Dir(stage), 0o700); err != nil {
		return fmt.Errorf("the directory of the kept sets: %w", err)
	}
	// Before the new copy takes its room: on a small disk the leftover of a cut run would otherwise
	// fail every run after it with "no space left".
	sweepCopies(filepath.Dir(stage))
	fresh, err := os.MkdirTemp(filepath.Dir(stage), freshPrefix)
	if err != nil {
		return fmt.Errorf("the directory of the new copy: %w", err)
	}
	// After the swap below nothing is left under this name.
	defer os.RemoveAll(fresh)

	m, err := e.stageBundle(ctx, src, fresh, []string{"--kind", k.Verify, "--installed", strconv.FormatUint(installed, 10), "--above", "--version", strconv.FormatUint(v, 10)})
	if err != nil {
		return err
	}
	if err := checkDebsLayout(m); err != nil {
		return err
	}
	// A rollback installs a kept set because its name is there, without checking it again, so the
	// copy is on disk before it takes that name.
	if err := e.flushTree(fresh); err != nil {
		return fmt.Errorf("the new copy could not be flushed to disk; nothing was changed: %w", err)
	}
	// A run that was killed (the OOM killer, a SIGKILL of this command) lets go of the lock above
	// while its apt goes on, reading the files of its copy. No copy is replaced or removed while an
	// apt or dpkg runs.
	if err := e.awaitDpkg(ctx); err != nil {
		return err
	}
	if err := replaceCopy(fresh, stage); err != nil {
		return fmt.Errorf("the kept copy of this version: %w", err)
	}
	keep := false
	defer func() {
		if !keep {
			_ = os.RemoveAll(stage)
		}
	}()
	// The new name, and on a first run the directories above it, before the host changes.
	for _, dir := range []string{filepath.Dir(stage), e.KeepDir, filepath.Dir(e.KeepDir)} {
		if err := e.flush(dir); err != nil {
			return fmt.Errorf("the name of the new copy could not be flushed to disk; nothing was changed: %w", err)
		}
	}
	if k == KindOS {
		return e.installOS(ctx, v, serving, stage, &keep)
	}
	script := filepath.Join(stage, "apply-debs.sh")

	// The set to go back to is found before anything changes: a node with none cannot be given a
	// way back, and it is told so before the resolver is touched, not after.
	prev, err := e.previousSet(installed)
	if err != nil {
		return err
	}
	// What the new set will be held to is settled, and on disk, before anything changes. forgetBaseline takes
	// the record away again once the resolvers are known to meet it; untouched does so after a run that
	// changed nothing, and only for a record this run made, because an older one still stands for the
	// run that left it.
	was, first, err := e.heldTo(ctx)
	if err != nil {
		return err
	}
	untouched := func() {
		if first {
			e.forgetBaseline()
		}
	}
	// From here the host changes, and a way back is promised for every failure after this point. An
	// interrupt (the SSH session dropping is the usual one) must not cancel the way back: a command
	// started on a cancelled context never starts (exec.CommandContext). So the install, the
	// restarts and the rollback run on a context that keeps ctx's values and ignores its end. They are
	// bounded by apt's own lock timeout and by the health budget. A context that does not end is not
	// enough: the terminal sends its hang-up and Ctrl-C to the whole foreground group, so each command
	// from here on also runs in a session of its own.
	ctx = inOwnSession(context.WithoutCancel(ctx))
	// The script records, just before it asks apt to install, the version it hands to apt for each of
	// the three packages (see apply-debs.sh). A record left by an earlier run is never taken for this
	// one's.
	before := filepath.Join(e.KeepDir, handedName)
	_ = os.Remove(before)
	defer os.Remove(before)
	err = e.Runner.Run(ctx, e.Stdout, e.Stderr, "sh", script, "unbound", "--stage", stage, "--before", before)
	// Whatever the script's verdict: what an earlier unfinished run handed to apt is this run's to take back too.
	e.noteHanded(&was, before)
	if err != nil {
		ierr := "the install of the packages failed; see the messages above"
		// No record: the script stopped before it asked apt to install, so nothing changed and nothing is
		// put back. Without this, the rollback would take a host that is newer than the kept set (a
		// security update of its own apt) down to the kept set after a refusal that touched nothing.
		if _, serr := os.Lstat(before); serr != nil {
			untouched()
			return errors.New(ierr)
		}
		// The dry run only shows that the set resolves; apt can still fail in dpkg and leave some of the
		// three packages replaced or half configured. The rollback installs only the packages whose
		// version differs from the record, so it is a no-op (and reports so) when nothing had changed.
		changed, rerr := e.putBack(ctx, script, prev, before, &was)
		switch {
		case rerr != nil:
			return errors.New(ierr + "; putting the previous set back failed too, the resolver needs attention by hand")
		case changed:
			if herr := e.restartBoth(ctx, was, true); herr != nil {
				fmt.Fprintf(e.Stderr, "after putting the previous set back: %v\n", herr)
				fmt.Fprintf(e.Stderr, "note: %s\n", e.recordHint())
				return errors.New(ierr + "; the previous set was put back, but the resolver is still not healthy")
			}
			e.forgetBaseline()
			return errors.New(ierr + "; the previous set was put back")
		}
		untouched()
		return errors.New(ierr)
	}
	if herr := e.restartBoth(ctx, was, false); herr != nil {
		// No record after a script that succeeded: it had nothing to install. Then only what an
		// unfinished run before this one handed to apt is there to take back, and the script is told
		// which versions those are. With none (a first run, a put-back that succeeded since, a run
		// killed before it asked apt) nothing is put back: a rollback without a record takes a host that
		// is newer than the kept set (its own apt's security update) down to it.
		if _, serr := os.Lstat(before); serr != nil {
			if !was.Handed.anyVersion() {
				untouched()
				fmt.Fprintf(e.Stderr, "the resolver is not healthy: %v\n", herr)
				return errors.New("the resolver is not healthy; this run installed nothing, so nothing was put back")
			}
			if werr := (XrayEnv{}).writeAtomic(before, was.Handed.lines(), 0o600); werr != nil {
				return fmt.Errorf("the resolver is not healthy, and what to take back could not be written; nothing was put back: %w", werr)
			}
		}
		// The new package is installed and a resolver does not run it or does not answer: the set that
		// ran before goes back, and the two processes are started on it again. The exit is non-zero
		// in every case, and the installed number does not rise.
		fmt.Fprintf(e.Stderr, "the resolver is not healthy on the new package (%v); putting the previous set back\n", herr)
		if _, rerr := e.putBack(ctx, script, prev, before, &was); rerr != nil {
			return errors.New("the new package is not healthy and the rollback failed too; the resolver needs attention by hand")
		}
		if herr2 := e.restartBoth(ctx, was, true); herr2 != nil {
			fmt.Fprintf(e.Stderr, "after putting the previous set back: %v\n", herr2)
			fmt.Fprintf(e.Stderr, "note: %s\n", e.recordHint())
			return errors.New("the new package was taken back, but the resolver is still not healthy")
		}
		e.forgetBaseline()
		return errors.New("the resolver did not run the new package and resolve in time; the previous set is back")
	}
	keep = true
	e.forgetBaseline()
	if err := e.writeNumber(k, v); err != nil {
		return err
	}
	e.pruneKept(v, installed)
	return nil
}

// awaitDpkg waits until no apt or dpkg holds the package lock, and fails, having changed nothing,
// when one still does after DpkgWait.
func (e DebsEnv) awaitDpkg(ctx context.Context) error {
	wait := e.DpkgWait
	if wait <= 0 {
		wait = DefaultDpkgWait
	}
	start := e.now()
	for waited := time.Duration(0); ; waited += e.poll() {
		if err := ctx.Err(); err != nil || e.DpkgBusy == nil {
			return err
		}
		busy, err := e.DpkgBusy()
		switch {
		case err != nil:
			return fmt.Errorf("the package lock could not be tested: %w", err)
		case !busy:
			return nil
		case waited >= wait || e.now().Sub(start) >= wait:
			return fmt.Errorf("another apt or dpkg run holds the package lock (waited %s): nothing was changed, try again when it is done", wait)
		}
		if waited == 0 {
			fmt.Fprintln(e.Stderr, "waiting for another apt or dpkg run to finish")
		}
		e.sleep(e.poll())
	}
}

func (e DebsEnv) flush(path string) error {
	if e.Flush != nil {
		return e.Flush(path)
	}
	return flushPath(path)
}

// flushTree flushes every file and directory of a copy, its root included. The copy is root's own
// and was just built, so nothing in it is a link.
func (e DebsEnv) flushTree(root string) error {
	return filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		return e.flush(p)
	})
}

// The two names a copy has beside the numbered ones: the one being built, and the earlier copy of a
// version while the new one takes its name. No printed command and no apt is ever given either.
const (
	freshPrefix = ".new-"
	asidePrefix = ".old-"
)

// sweepCopies removes what a run that was cut left in dir. An earlier copy that was moved aside and
// whose name nothing took goes back to it, since printed commands name its files. It runs under the
// kind's lock. A leftover that cannot be removed only takes disk.
func sweepCopies(dir string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, d := range ents {
		p := filepath.Join(dir, d.Name())
		if version, ok := strings.CutPrefix(d.Name(), asidePrefix); ok {
			dst := filepath.Join(dir, version)
			if _, err := os.Lstat(dst); errors.Is(err, fs.ErrNotExist) && os.Rename(p, dst) == nil {
				continue
			}
			_ = os.RemoveAll(p)
		} else if strings.HasPrefix(d.Name(), freshPrefix) {
			_ = os.RemoveAll(p)
		}
	}
}

// replaceCopy gives the verified copy in fresh the name dst. An earlier copy of the version is moved
// aside first and removed after, so no half-removed or half-filled directory stands under dst.
func replaceCopy(fresh, dst string) error {
	old := filepath.Join(filepath.Dir(dst), asidePrefix+filepath.Base(dst))
	if err := os.Rename(dst, old); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(fresh, dst); err != nil {
		_ = os.Rename(old, dst)
		return err
	}
	_ = os.RemoveAll(old)
	return nil
}

// putBack runs the script's rollback onto the kept set prev, for the owned packages
// the run that failed can have changed (the file at record says which). changed is false when the script reported
// that there was nothing to install, so nothing needs a restart; any other success counts as a
// change. A package the run changed goes to the kept set's version, which can be older than the one
// the host had before the run (no .deb of that version is kept); the first run of a node has no
// better set to offer. A script that succeeded ends the runs' claim on what they handed to apt.
func (e DebsEnv) putBack(ctx context.Context, script, prev, record string, was *before) (changed bool, err error) {
	var out bytes.Buffer
	if err := e.Runner.Run(ctx, io.MultiWriter(&out, bestEffort{e.Stdout}), e.Stderr, "sh", script, "rollback", "--stage", prev, "--before", record); err != nil {
		return false, err
	}
	e.forgetHanded(was, record)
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

// restartBoth restarts the identified process and then the free one, and holds each to running the
// installed binary and resolving what was. It does not wait for the agent's stale restart, which is
// limited to one in ten minutes (p4-nodes 7.1).
//
// Forward (back false) it stops at the first that fails, so a new set that is bad for the identified
// process never reaches the free one, as apply.sh does. On the way back both are restarted whatever
// the first verdict is: the agent may already have moved either onto the broken files, and one left
// there answers SERVFAIL until its next stale restart.
func (e DebsEnv) restartBoth(ctx context.Context, was before, back bool) error {
	var errs []error
	for i, r := range resolvers {
		err := e.restart(ctx, r.unit)
		if err == nil {
			err = e.waitHealthy(ctx, i, was)
		}
		if err != nil {
			errs = append(errs, err)
			if !back {
				break
			}
		}
	}
	return errors.Join(errs...)
}

func (e DebsEnv) restart(ctx context.Context, unit string) error {
	if err := e.Runner.Run(ctx, io.Discard, e.Stderr, "systemctl", "restart", unit); err != nil {
		return fmt.Errorf("%s did not restart", unit)
	}
	return nil
}

// waitHealthy waits for the main process of resolver n to run the binary on disk, to answer as
// Probe demands (a reply alone is not health, see unbound.ProbeLocalhost) and to resolve what was.
//
// A question that needs the network is the package's failure only if the outside answers. The walk
// that finds that out is later than the last failed question, so a line that came back in between
// would pass for a line that was good all along. The unit is therefore restarted once more, which
// also drops what the process learned of unreachable servers, and asked again for a short while.
func (e DebsEnv) waitHealthy(ctx context.Context, n int, was before) error {
	r := resolvers[n]
	health := e.Health
	if health <= 0 {
		health = DefaultHealth
	}
	err := e.await(ctx, r, was.Could[n], health)
	if e.excused(ctx, r, was, err) {
		return nil
	}
	var u *unresolved
	if errors.As(err, &u) && u.needsLine {
		if rerr := e.restart(ctx, r.unit); rerr != nil {
			return rerr
		}
		if err = e.await(ctx, r, was.Could[n], min(health, recheckHealth)); e.excused(ctx, r, was, err) {
			return nil
		}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", r.unit, err)
	}
	return nil
}

// await asks until the resolver is healthy or budget is over, and gives what was wrong at the last
// look.
func (e DebsEnv) await(ctx context.Context, r resolver, could ability, budget time.Duration) error {
	poll := e.poll()
	// The budget is the wall clock: a resolver that is up but silent costs its probe's own timeout on
	// every round, so counting polls alone would stretch 120 s to several minutes. The poll count is
	// kept as a second bound (it can only trip after at least that much sleeping) so a test with a
	// fake sleep ends.
	start := e.now()
	for waited := time.Duration(0); ; waited += poll {
		if err := ctx.Err(); err != nil {
			return err
		}
		last := e.healthyOnce(ctx, r, could)
		if last == nil || waited >= budget || e.now().Sub(start) >= budget {
			return last
		}
		e.sleep(poll)
	}
}

// excused says whether the failure is one a cut line explains: a question that needs the network,
// while the same walk without a resolver gets nowhere either. It says so to the operator.
func (e DebsEnv) excused(ctx context.Context, r resolver, was before, err error) bool {
	var u *unresolved
	if !errors.As(err, &u) || !u.needsLine || e.Outside != nil && e.Outside(ctx, was.Roots) == nil {
		return false
	}
	fmt.Fprintf(e.Stderr, "note: %s does not resolve %s and nothing outside answers either, so that is not held against the package\n", r.unit, u.what)
	return true
}

func (e DebsEnv) now() time.Time {
	if e.Now != nil {
		return e.Now()
	}
	return time.Now()
}

func (e DebsEnv) sleep(d time.Duration) {
	if e.Sleep != nil {
		e.Sleep(d)
		return
	}
	time.Sleep(d)
}

func (e DebsEnv) poll() time.Duration {
	if e.Poll > 0 {
		return e.Poll
	}
	return time.Second
}

func (e DebsEnv) healthyOnce(ctx context.Context, r resolver, could ability) error {
	var out bytes.Buffer
	if err := e.Runner.Run(ctx, &out, io.Discard, "systemctl", "show", "-p", "MainPID", "--value", r.unit); err != nil {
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
	if err := e.Probe(ctx, r.addr); err != nil {
		return fmt.Errorf("no good answer on loopback: %w", err)
	}
	return e.resolves(ctx, r, could)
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
