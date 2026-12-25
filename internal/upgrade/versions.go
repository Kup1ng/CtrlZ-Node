package upgrade

import (
	"errors"
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
)

// The two numbers root keeps for the node bundle (p7-admin-ops 10.3).
//
//   - The floor, /etc/ctrlz/versions/node: the highest version ever installed. ctrlz-verify refuses a
//     manifest below it (SC 13), and a rollback never lowers it, so a build that was rolled back
//     cannot be replaced by an older signed bundle that a later root would still accept.
//   - The running version, /etc/ctrlz/versions/node.running: what the node runs now. apply.sh writes
//     both on an install or an upgrade and only this one on a rollback. Where it is absent (a node
//     installed before P7, or one that never rolled back) it equals the floor.
//
// "Installed" for the agent, for P6's installed_version and for the refusal of a version that is
// not above it is the running one, so after a rollback the failed version can be asked for again.

// The record files beside the floor.
const (
	runningSuffix = ".running"
	failedSuffix  = ".failed"
	// maxFailed bounds node.failed. The file is root's own and short-lived in practice (a version
	// leaves it when `ctrlz-node upgrade` installs it), so a cap only stops a run of failures that
	// would otherwise grow it for ever; the oldest entries go first.
	maxFailed = 64
)

func (e Env) runningFile() string {
	if e.RunningFile != "" {
		return e.RunningFile
	}
	return e.VersionFile + runningSuffix
}

func (e Env) failedFile() string {
	if e.FailedFile != "" {
		return e.FailedFile
	}
	return e.VersionFile + failedSuffix
}

func readNumberFile(path string) (n uint64, present bool, err error) {
	b, err := readNoLink(path, 64)
	if err != nil {
		return 0, false, err
	}
	if b == nil {
		return 0, false, nil
	}
	n, err = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	if err != nil {
		return 0, true, errors.New("a version file is not a number")
	}
	return n, true, nil
}

// Floor reads the highest installed version. A host with none has no install to upgrade.
func (e Env) Floor() (uint64, error) {
	n, ok, err := readNumberFile(e.VersionFile)
	if err != nil {
		if strings.Contains(err.Error(), "not a number") {
			return 0, errors.New("the installed version file is not a number")
		}
		return 0, errors.New("no installed version found; this host was not installed by node.sh")
	}
	if !ok {
		return 0, errors.New("no installed version found; this host was not installed by node.sh")
	}
	return n, nil
}

// Installed reads the version the node runs: node.running, else the floor.
func (e Env) Installed() (uint64, error) {
	floor, err := e.Floor()
	if err != nil {
		return 0, err
	}
	n, ok, err := readNumberFile(e.runningFile())
	if err != nil {
		return 0, errors.New("the running version file does not read")
	}
	if !ok {
		return floor, nil
	}
	return n, nil
}

// failedList reads node.failed: one decimal number a line, versions the root unit rolled back after
// a unit of the node failed by itself on them. A line that is not a number is dropped.
func (e Env) failedList() ([]uint64, error) {
	b, err := readNoLink(e.failedFile(), 8<<10)
	if err != nil {
		return nil, errors.New("node.failed does not read")
	}
	var out []uint64
	for _, l := range strings.Split(string(b), "\n") {
		if n, err := strconv.ParseUint(strings.TrimSpace(l), 10, 64); err == nil {
			out = append(out, n)
		}
	}
	return out, nil
}

func (e Env) isFailed(v uint64) bool {
	l, err := e.failedList()
	if err != nil {
		// A file that cannot be read is not a licence to install what it may list: the request is
		// refused until an operator looks.
		return true
	}
	for _, n := range l {
		if n == v {
			return true
		}
	}
	return false
}

func (e Env) writeFailed(l []uint64) error {
	sort.Slice(l, func(i, j int) bool { return l[i] < l[j] })
	if len(l) > maxFailed {
		l = l[len(l)-maxFailed:]
	}
	var b strings.Builder
	for _, n := range l {
		fmt.Fprintf(&b, "%d\n", n)
	}
	return (XrayEnv{}).writeAtomic(e.failedFile(), []byte(b.String()), 0o644)
}

// markFailed adds v to node.failed.
func (e Env) markFailed(v uint64) error {
	l, err := e.failedList()
	if err != nil {
		return err
	}
	for _, n := range l {
		if n == v {
			return nil
		}
	}
	return e.writeFailed(append(l, v))
}

// clearFailed takes v out of node.failed, which `ctrlz-node upgrade` does when it installs the
// version by hand: the operator has looked at it.
func (e Env) clearFailed(v uint64) {
	l, err := e.failedList()
	if err != nil {
		return
	}
	var keep []uint64
	for _, n := range l {
		if n != v {
			keep = append(keep, n)
		}
	}
	if len(keep) == len(l) {
		return
	}
	if len(keep) == 0 {
		_ = os.Remove(e.failedFile())
		return
	}
	_ = e.writeFailed(keep)
}
