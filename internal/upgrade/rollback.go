package upgrade

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"syscall"

	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// The rollback of a node build (p7-admin-ops 10.3 step 4). It installs the kept copy of the bundle that
// ran before, from root's own directory and never from the agent's, and it is the same code for the
// unit (a new build that failed its watch) and for `sudo ctrlz-node rollback` (a build that runs and
// serves badly).

var (
	errNoKept         = errors.New("there is no kept copy of the version that ran before")
	errKept           = errors.New("a kept copy is not what root installed")
	errRollbackClosed = errors.New("the manifest of the build in use does not allow going back to the version before it")
	errRollbackApply  = errors.New("the rollback did not complete; see the messages above")
)

func rollbackWord(err error) string {
	switch {
	case errors.Is(err, errNoKept):
		return ErrNoKeptCopy
	case errors.Is(err, errKept):
		return ErrKeptCopy
	case errors.Is(err, errRollbackClosed):
		return ErrRollbackClosed
	}
	return ErrRollbackFailed
}

func (u UnitEnv) keptDir(v uint64) string {
	return filepath.Join(u.KeepDir, "node", strconv.FormatUint(v, 10))
}

// rollbackTo takes the node from version from, which runs, to version to, whose copy was kept.
// bySelf lists from in node.failed: a unit failed by itself on it, or an operator judged it bad, and
// the agent must not ask for it again while the same target stands.
//
// Order, so that a refusal changes nothing: both copies are checked, the manifest of the build that is
// being left must allow the target (its min_version, SC 13), and only then does anything change. The
// script that runs is the one of the build being left, from its own kept copy: it is the build that
// knows the `rollback` mode, whatever the older one did. It is given the old copy as its stage, and it
// installs binaries, units and files from there; it installs no package and never touches root.json,
// keys/ or the floor, and it writes node.running alone.
func (u UnitEnv) rollbackTo(ctx context.Context, from, to uint64, bySelf bool) error {
	fromDir, toDir := u.keptDir(from), u.keptDir(to)
	if fi, err := os.Lstat(toDir); err != nil || !fi.IsDir() {
		return errNoKept
	}
	if fi, err := os.Lstat(fromDir); err != nil || !fi.IsDir() {
		return errNoKept
	}
	for _, c := range []struct {
		dir string
		v   uint64
	}{{toDir, to}, {fromDir, from}} {
		if err := u.Runner.Run(ctx, io.Discard, u.Stderr, u.Verify, "kept", "--dir", c.dir, "--version", strconv.FormatUint(c.v, 10)); err != nil {
			return errKept
		}
	}
	m, err := loadManifest(filepath.Join(fromDir, "manifest.json"))
	if err != nil {
		return errKept
	}
	if err := manifest.CheckRollbackTarget(m, to); err != nil {
		return errRollbackClosed
	}
	if bySelf {
		// A node.failed that cannot be written does not hold the rollback back: the build is not serving,
		// and the agent's own block on this target (result.json) holds until the target is cleared.
		if err := u.markFailed(from); err != nil {
			fmt.Fprintf(u.Stderr, "ctrlz-upgrade: node.failed was not written: %v\n", err)
		}
	}
	apply := filepath.Join(fromDir, "packaging", "install", "apply.sh")
	if err := u.Runner.Run(ctx, u.Stdout, u.Stderr, "sh", apply, "rollback", "--stage", toDir,
		"--version", strconv.FormatUint(to, 10), "--leaving", strconv.FormatUint(from, 10)); err != nil {
		return errRollbackApply
	}
	return nil
}

// previousKept is the highest kept version below running: the copy of what ran before.
func (u UnitEnv) previousKept(running uint64) (uint64, bool) {
	ents, err := os.ReadDir(filepath.Join(u.KeepDir, "node"))
	if err != nil {
		return 0, false
	}
	var vs []uint64
	for _, d := range ents {
		if n, err := strconv.ParseUint(d.Name(), 10, 64); err == nil && d.IsDir() && n < running && d.Name() == strconv.FormatUint(n, 10) {
			vs = append(vs, n)
		}
	}
	if len(vs) == 0 {
		return 0, false
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i] > vs[j] })
	return vs[0], true
}

// Rollback is `sudo ctrlz-node rollback`: step 4 by hand.
func (u UnitEnv) Rollback(ctx context.Context) error {
	if u.Geteuid() != 0 {
		return ErrNotRoot
	}
	unlock, err := u.lockNode(ctx, false)
	if err != nil {
		return err
	}
	defer unlock()
	running, err := u.Installed()
	if err != nil {
		return err
	}
	to, ok := u.previousKept(running)
	if !ok {
		return errNoKept
	}
	// Past this point the host changes and the way back was promised: an interrupt does not cancel it.
	if err := u.rollbackTo(context.WithoutCancel(ctx), running, to, true); err != nil {
		return fmt.Errorf("%w (%s)", err, rollbackWord(err))
	}
	// The agent reads this to report ROLLED_BACK, and to stop asking for the version it was told to
	// install while the target stands.
	u.writeResult(Result{Target: running, State: StateRolledBack, Error: ErrManual, At: u.now().Unix()})
	// A note of a cut run is settled by this: the operator has looked at the node.
	u.clearInflight()
	fmt.Fprintf(u.Stdout, "ctrlz-node rollback: version %d runs again; version %d is on the list of failed versions, and `ctrlz-node upgrade %d` installs it again\n", to, running, running)
	return nil
}

// RunRollback is the subcommand `ctrlz-node rollback`.
func RunRollback(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGHUP, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	u := DefaultUnit()
	if len(args) != 0 {
		fmt.Fprintln(u.Stderr, "usage: ctrlz-node rollback")
		return 2
	}
	if err := u.Rollback(ctx); err != nil {
		fmt.Fprintf(u.Stderr, "ctrlz-node rollback: %v\n", err)
		return 1
	}
	return 0
}
