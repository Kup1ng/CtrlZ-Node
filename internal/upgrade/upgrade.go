// Package upgrade is `sudo ctrlz-node upgrade <version>`: the root one-shot that
// installs a node bundle the agent has downloaded (p4-nodes 7.1).
//
// The agent only downloads a bundle by FetchBundle into /var/lib/ctrlz/bundles and
// verifies it; it has no install right of any kind (R16). So nothing the agent
// wrote is trusted here:
//
//  1. The manifest is copied into a root-owned directory and verified there by the
//     root-owned ctrlz-verify, against the root-owned root.json and the highest
//     version installed (/etc/ctrlz/versions/node), never the agent's keys/. A
//     version that is not above the installed one is refused, and so is a manifest
//     for another version than the one asked for.
//  2. Only the files that manifest lists are copied, each at most its listed size
//     and only if it is a regular file, so a symlink, a device or a file that grows
//     cannot make root read or write anything else. Files the manifest does not list
//     are never copied.
//  3. ctrlz-verify checks the whole copy again, and apply.sh from the copy installs
//     it, as 4.2 step 2 does for a first install.
//
// Merge C wires Run into the ctrlz-node binary as the subcommand `upgrade`.
package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
	"github.com/Kup1ng/CtrlZ-Node/internal/verify"
)

// Production paths (p4-nodes 7.1, 7.2).
const (
	DefaultBundles = "/var/lib/ctrlz/bundles"
	DefaultVersion = "/etc/ctrlz/versions/node"
	DefaultRoot    = "/etc/ctrlz/root.json"
	DefaultVerify  = "/usr/local/sbin/ctrlz-verify"
	DefaultStage   = "/var/lib"
	// maxTotal bounds one bundle copy; ctrlz-verify refuses a manifest above it too.
	maxTotal = verify.MaxBundleTotal
)

// Runner runs a command with the given streams. A test replaces it.
type Runner interface {
	Run(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error
}

// ExecRunner runs real commands, with no shell and a fixed PATH.
type ExecRunner struct{}

// killDelay is how long a command gets to finish its own cleanup after the TERM that
// a cancelled context sends it, before it is killed.
const killDelay = 10 * time.Minute

// readOnlyWaitDelay is how long the pipes of a killed read-only command are waited for.
const readOnlyWaitDelay = 5 * time.Second

type readOnlyKey struct{}

// readOnly marks a command that changes nothing and so has nothing to clean up: it is killed
// when its context ends. TERM would not do for a child that runs as the agent's user, which
// the agent can stop: a stopped process keeps the TERM pending, and this run would hold the
// node's upgrade lock for killDelay.
func readOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, readOnlyKey{}, true)
}

type ownSessionKey struct{}

// inOwnSession marks commands that a hang-up or Ctrl-C of the operator's terminal must not reach:
// the kernel signals the whole foreground group, and this process surviving does not save its
// children. Such a command and all it starts have no controlling terminal.
func inOwnSession(ctx context.Context) context.Context {
	return context.WithValue(ctx, ownSessionKey{}, true)
}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
	c := exec.CommandContext(ctx, name, args...)
	// A cancelled context (the operator pressed Ctrl-C or the SSH session dropped) asks
	// the command to stop with TERM, and does not kill it: apply.sh restarts the units it
	// stopped from its exit trap, and a SIGKILL would skip that (p4n-W5c-r6-2).
	c.Cancel = func() error { return c.Process.Signal(syscall.SIGTERM) }
	c.WaitDelay = killDelay
	if ctx.Value(readOnlyKey{}) != nil {
		c.Cancel = func() error { return c.Process.Kill() }
		c.WaitDelay = readOnlyWaitDelay
	}
	c.Stdout, c.Stderr = stdout, stderr
	c.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C"}
	if ctx.Value(ownSessionKey{}) != nil {
		ownSession(c)
	}
	return c.Run()
}

// Env is where things are; Default fills the production paths.
type Env struct {
	// Bundles is the agent's download directory; the bundle is Bundles/node/<version>.
	Bundles string
	// VersionFile, RootJSON and Verify are root-owned.
	VersionFile, RootJSON, Verify string
	// RunningFile and FailedFile are node.running and node.failed (versions.go); empty derives them from
	// VersionFile, which is what production does and what the older tests rely on.
	RunningFile, FailedFile string
	// LockFile serialises the root runs that change the node bundle: the unit, `upgrade` and `rollback`.
	// Empty takes no lock, which only a test wants.
	LockFile string
	// ResultFile is result.json, which the unit writes for the agent and `ctrlz-node upgrade` writes when it
	// succeeds; InflightFile is the unit's note of a run that is not over (inflight.go). Empty writes none.
	ResultFile, InflightFile string
	// StageParent is a root-owned directory in which the staging directory is made.
	StageParent string
	// ChainDir is the agent's keys/roots. Before a manifest is verified, the root-owned root.json is
	// moved forward through the envelopes in it by `ctrlz-verify root` (p6-ops 4.2 step 4). Empty
	// leaves the step out.
	ChainDir string
	// CheckPolicy is the installed node binary. A staged build is asked whether it can read
	// the node's policy before it is installed (policy.go); empty leaves the question out.
	CheckPolicy string
	Runner      Runner
	Geteuid     func() int
	Stdout      io.Writer
	Stderr      io.Writer

	// writeNote replaces the write of the note of a run. Only a test sets it: the failure that matters
	// (the rename happened and the sync of the directory did not) cannot be made on a real disk.
	writeNote func(path string, b []byte) error
}

// Default is the production environment.
func Default() Env {
	return Env{
		Bundles: DefaultBundles, VersionFile: DefaultVersion, RootJSON: DefaultRoot, Verify: DefaultVerify,
		StageParent: DefaultStage, ChainDir: DefaultChain, CheckPolicy: DefaultNodeBin, Runner: ExecRunner{}, Geteuid: os.Geteuid, Stdout: os.Stdout, Stderr: os.Stderr,
		LockFile: DefaultKeep + "/node.lock", ResultFile: DefaultResult, InflightFile: DefaultInflight,
	}
}

// Run is the subcommand: ctrlz-node upgrade <version>. It returns the exit code.
func Run(args []string) int { return Default().MainSignals(args) }

// MainSignals is Main with HUP, INT and TERM turned into a cancelled context instead of
// the default death of the process. The upgrade copies a whole bundle into a staging
// directory and runs apply.sh, whose exit trap restarts the units it stopped: an
// operator's Ctrl-C or a dropped SSH session must end the run through that path, with
// the staging directory removed, and not leave 2 GiB in /var/lib behind (p4n-W5c-r6-2).
func (e Env) MainSignals(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return e.Main(ctx, args)
}

// Main parses the arguments and runs Do.
func (e Env) Main(ctx context.Context, args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(e.Stderr, "usage: ctrlz-node upgrade <version>")
		return 2
	}
	v, err := strconv.ParseUint(args[0], 10, 64)
	if err != nil || v == 0 || args[0] != strconv.FormatUint(v, 10) {
		fmt.Fprintln(e.Stderr, "ctrlz-node upgrade: the version is a number")
		return 2
	}
	if err := e.Do(ctx, v); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-node upgrade: %v\n", err)
		return 1
	}
	return 0
}

// ErrNotRoot is returned when the one-shot is not run by root: it would then
// change nothing, and a half-run that looks like a success is worse than a refusal.
var ErrNotRoot = errors.New("must run as root")

// errApply marks the failure of apply.sh itself, as opposed to a bundle that did not verify: the first
// leaves the host possibly half changed, the second changed nothing. The unit reports them apart.
var errApply = errors.New("the install of the bundle failed; see the messages above")

// errNoBundle is the refusal when the agent has not downloaded the version.
var errNoBundle = errors.New("no downloaded bundle of that version")

// Do is `ctrlz-node upgrade <version>` by hand: the same install as the unit's, except that node.failed
// does not stop it (an operator who asks for a version has looked at it), and that it takes the
// version out of that file when it succeeds.
func (e Env) Do(ctx context.Context, v uint64) error {
	if e.Geteuid() != 0 {
		return ErrNotRoot
	}
	// The lock first: the unit or a rollback may be finishing, and the running version and the floor
	// that this run holds the bundle to are what they leave. Read before the lock, a floor that has
	// just risen would be missed and an older signed bundle would be installed over a newer one.
	unlock, err := e.lockNode(ctx, false)
	if err != nil {
		return err
	}
	defer unlock()
	running, err := e.Installed()
	if err != nil {
		return err
	}
	floor, err := e.Floor()
	if err != nil {
		return err
	}
	if v <= running {
		return fmt.Errorf("version %d is not above the installed version %d", v, running)
	}
	if err := e.install(ctx, v, floor); err != nil {
		return err
	}
	e.clearFailed(v)
	// This run ended well and supersedes whatever an earlier run of the unit left: a result that says
	// this version was rolled back or failed would keep the agent, and so the rollout, stopped on a
	// version that now runs, and a note of a cut run would be resumed over this install.
	e.writeResult(Result{Target: v, State: StateOK, At: time.Now().Unix()})
	e.clearInflight()
	return nil
}

// install stages, verifies and installs the downloaded bundle of version v. floor is the highest version
// ever installed: the verifier holds the manifest to it, and demands a version strictly above it only
// when v is above it, because after a rollback the version that was rolled back from equals the floor
// and may be asked for again (the floor itself is verified without --above).
func (e Env) install(ctx context.Context, v, floor uint64) error {
	e.sweepStaleStages()
	stage, err := os.MkdirTemp(e.StageParent, "ctrlz-upgrade-")
	if err != nil {
		return fmt.Errorf("staging directory: %w", err)
	}
	defer os.RemoveAll(stage)
	if err := os.Chmod(stage, 0o700); err != nil {
		return err
	}

	src, err := openPlainRoot(e.Bundles, "node", strconv.FormatUint(v, 10))
	if err != nil {
		return errNoBundle
	}
	defer src.Close()

	flags := []string{"--installed", strconv.FormatUint(floor, 10)}
	if v > floor {
		flags = append(flags, "--above")
	}
	flags = append(flags, "--version", strconv.FormatUint(v, 10))
	if _, err := e.stageBundle(ctx, src, stage, flags); err != nil {
		return err
	}
	// Before apply.sh: nothing of the host has changed yet, and the old build still serves.
	if err := e.checkPolicy(ctx, stage); err != nil {
		return err
	}
	apply := filepath.Join(stage, "packaging", "install", "apply.sh")
	if err := e.Runner.Run(ctx, e.Stdout, e.Stderr, "sh", apply, "upgrade", "--stage", stage, "--version", strconv.FormatUint(v, 10)); err != nil {
		return errApply
	}
	return nil
}

// stageBundle is steps 1 to 3 up to the install, for any kind of bundle: the manifest is copied
// first and verified by the root-owned verifier (flags add what the caller checks: the installed
// number, the version or tag asked for, the kind), then only the listed files are copied, each at
// most its listed size, and the whole copy is verified again. src is the agent's directory and
// nothing in it is trusted; stage is root's.
func (e Env) stageBundle(ctx context.Context, src *os.Root, stage string, flags []string) (*signv1.Manifest, error) {
	// 0. The root the manifest is verified against first moves forward through the chain of
	// rotations the agent collected: a bundle signed after one is refused by an older root.
	if err := e.advanceRoot(ctx); err != nil {
		return nil, err
	}

	// 1. The manifest first, verified before any other byte is taken.
	manPath := filepath.Join(stage, bundle.ManifestFile)
	if err := copyBounded(src, bundle.ManifestFile, manPath, 8<<20); err != nil {
		return nil, fmt.Errorf("the manifest: %w", err)
	}
	verifyArgs := append([]string{"--root", e.RootJSON, "--manifest", manPath}, flags...)
	var list strings.Builder
	if err := e.Runner.Run(ctx, &list, e.Stderr, e.Verify, append([]string{"list"}, verifyArgs...)...); err != nil {
		return nil, errors.New("the manifest did not verify; nothing was installed")
	}

	// 2. Only the listed files, each at most its listed size. The sizes come from
	// the manifest the verifier just accepted; the verifier prints the paths, and
	// the sizes are read from the staged manifest here with the same shared code.
	m, err := loadManifest(manPath)
	if err != nil {
		return nil, err
	}
	sizes := map[string]uint64{}
	for _, f := range m.Files {
		sizes[f.Path] = f.Size
	}
	var total uint64
	for _, p := range strings.Split(strings.TrimSpace(list.String()), "\n") {
		size, ok := sizes[p]
		if !ok {
			return nil, errors.New("the verifier listed a path that the manifest does not hold")
		}
		if total += size; total > maxTotal {
			return nil, errors.New("the bundle is over the size cap")
		}
		dst := filepath.Join(stage, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return nil, err
		}
		if err := copyBounded(src, p, dst, size); err != nil {
			return nil, fmt.Errorf("copying a bundle file: %w", err)
		}
	}

	// 3. The whole copy, again, by the root-owned verifier; then the install.
	if err := e.Runner.Run(ctx, io.Discard, e.Stderr, e.Verify, append([]string{"check"}, append(verifyArgs, "--dir", stage)...)...); err != nil {
		return nil, errors.New("the bundle did not verify; nothing was installed")
	}
	return m, nil
}

// advanceRoot is step 4 of p6-ops 4.2: `ctrlz-verify root` on the root-owned root.json with the
// agent's chain directory, which nothing in is trusted but the signatures. A chain that was
// refused from some envelope on is not a reason to stop: the root moved as far as it was good, and
// the manifest check that follows decides with the root it has. Any other failure is one: with no
// answer about the root, a bundle is not verified against a root that may be behind.
func (e Env) advanceRoot(ctx context.Context) error {
	if e.ChainDir == "" {
		return nil
	}
	err := e.Runner.Run(ctx, io.Discard, e.Stderr, e.Verify, "root", "--root", e.RootJSON, "--chain", e.ChainDir)
	if err == nil {
		return nil
	}
	var x interface{ ExitCode() int }
	if errors.As(err, &x) && x.ExitCode() == verify.ExitChain {
		fmt.Fprintln(e.Stderr, "the root chain the agent collected was refused from some envelope on; the root stays where it got to")
		return nil
	}
	return errors.New("the root could not be moved forward; nothing was installed")
}

func loadManifest(manPath string) (*signv1.Manifest, error) {
	env, err := bundle.ReadEnvelope(manPath)
	if err != nil {
		return nil, err
	}
	m := &signv1.Manifest{}
	// The payload was verified by the verifier a moment ago, against this same
	// staged file, which root alone can write.
	if err := proto.Unmarshal(env.Payload, m); err != nil {
		return nil, errors.New("the staged manifest does not decode")
	}
	if err := manifest.CheckManifest(m); err != nil {
		return nil, err
	}
	return m, nil
}

// copyBounded copies the regular file rel of src to dst (mode 0600, root), reading
// at most max bytes.
// A symlink, a directory or any other type is refused, and a file longer than max
// is refused instead of truncated.
func copyBounded(src *os.Root, rel, dst string, max uint64) error {
	if err := manifest.CheckPath(rel); err != nil {
		return err
	}
	// Open first, then look at the handle: a type check made on the path before the
	// open could be raced by the agent, which owns this directory.
	in, err := openRegular(src, rel)
	if err != nil {
		return errors.New("the file is missing or cannot be opened")
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return errors.New("the file cannot be inspected")
	}
	if !fi.Mode().IsRegular() {
		return errors.New("the file is not a regular file")
	}
	if fi.Size() < 0 || uint64(fi.Size()) > max {
		return errors.New("the file is over its size")
	}
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	n, err := io.Copy(out, io.LimitReader(in, int64(max)+1))
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if uint64(n) > max {
		return errors.New("the file is over its size")
	}
	return nil
}

// RunXray is the subcommand `upgrade xray <version>` (7.7 step 3), with the same signal handling as
// Run: an interrupt cancels the context and the staging directory is removed on the way out.
func RunXray(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	return DefaultXray().MainXray(ctx, args)
}
