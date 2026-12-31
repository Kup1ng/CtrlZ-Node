package upgrade

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
)

// The `os` class after the set has verified (p6-ops 7.3). apply-debs.sh tells one failure from
// another, says what is wrong and exits with a code; this half passes the code on, keeps the files
// of the set, and says how to run the upgrade again, with `--repair` where dpkg was left unfinished.
// The script is the one `ctrlz os upgrade` runs on the panel host, so what it says is said once.
//
// Neither this file nor the script restarts a service, needrestart only lists, and the set holds none
// of the three Unbound packages. A package's own maintainer script may still restart its own service,
// which is why the nodes of a pair are upgraded one at a time.

// The exit codes of `ctrlz-node upgrade os`, those of apply-debs.sh. Any other failure is 1.
const (
	ExitOSInterrupted = 10 // dpkg holds a package unfinished; no package of the set was installed
	ExitOSHeld        = 11 // a package the set would upgrade is held; no package of the set was installed
	ExitOSMissing     = 12 // the set needs a package the host does not have; no package of the set was installed
	ExitOSNewer       = 13 // the host is newer than the set in a package it depends on; no package of the set was installed
	ExitOSScript      = 14 // a maintainer script failed; the set is not installed
	ExitOSInstall     = 15 // the upgrade did not finish for another reason, or a repair had nothing to hand to apt
)

// OSError is a failure of `upgrade os` that has an exit code of its own.
type OSError struct {
	Code int
	text string
}

func (e *OSError) Error() string { return e.text }

// osFailure is what the command reports after the script failed with err. upgrade is the command of
// this upgrade without --repair, and repair says whether this run had it.
func osFailure(err error, upgrade string, repair bool) error {
	withRepair := upgrade + " --repair"
	again := upgrade
	if repair {
		again = withRepair
	}
	code := 0
	var x interface{ ExitCode() int }
	if errors.As(err, &x) {
		code = x.ExitCode()
	}
	var text string
	switch code {
	case ExitOSInterrupted:
		text = "dpkg was interrupted before this run; nothing was installed. Run the commands above, if there are any, then: " + withRepair
		if repair {
			text = "the repair could not finish with this set, and no package of it was installed. Do what is said above, then: " + withRepair
		}
	case ExitOSHeld:
		text = "a package of the set is held; no package of the set was installed. Run the command above, then: " + again
	case ExitOSMissing:
		text = "the set needs a package this host does not have; no package of the set was installed. After the commands above, if there are any, run: " + again
	case ExitOSNewer:
		text = "this host is newer than the set in a package the set depends on; no package of the set was installed. Take a set built after the host's updates"
	case ExitOSScript:
		text = "a maintainer script failed; the set is not recorded as installed. Fix what the script reports, then: " + withRepair
	case ExitOSInstall:
		// Also the repair that found nothing to hand to apt, so it does not say that apt ran.
		text = "the upgrade did not finish; the host may be partly changed and the set is not recorded as installed. Do what is said above, then: " + withRepair
	default:
		return errors.New("the install of the packages failed; see the messages above")
	}
	return &OSError{Code: code, text: text}
}

// installOS runs the script on the verified copy in stage. keep is set when the copy must stay: the
// commands the script prints name its files.
func (e DebsEnv) installOS(ctx context.Context, v uint64, serving bool, stage string, keep *bool) error {
	// The copy is verified and may stand where an earlier run's commands point: it stays unless the
	// set installs.
	*keep = true
	args := []string{filepath.Join(stage, "apply-debs.sh"), "os", "--stage", stage}
	upgrade := "sudo ctrlz-node upgrade os " + strconv.FormatUint(v, 10)
	if serving {
		upgrade += " --serving"
	}
	if e.Repair {
		args = append(args, "--repair")
	}
	// The copies of earlier sets that failed are superseded by this one, which has verified.
	pruneOthers(filepath.Dir(stage), filepath.Base(stage))
	if err := ctx.Err(); err != nil {
		return err
	}
	// From here the host changes. As for `unbound`, a dropped SSH session does not end the run: a
	// command on a cancelled context would be sent TERM, and the script itself ignores the signals
	// while apt runs.
	ctx = context.WithoutCancel(ctx)
	var out bytes.Buffer
	if err := e.Runner.Run(ctx, io.MultiWriter(&out, bestEffort{e.Stdout}), e.Stderr, "sh", args...); err != nil {
		return osFailure(err, upgrade, e.Repair)
	}
	*keep = false
	if bytes.Contains(out.Bytes(), []byte("reboot_required")) {
		fmt.Fprintln(e.Stdout, "reboot_required")
	}
	return e.writeNumber(KindOS, v)
}

// bestEffort drops what cannot be written. The script's output passes through this process, and a
// terminal that is gone must not make a run that installed the set read as failed.
type bestEffort struct{ w io.Writer }

func (b bestEffort) Write(p []byte) (int, error) {
	_, _ = b.w.Write(p)
	return len(p), nil
}

// pruneOthers removes every entry of dir but name. A copy that cannot be removed only takes disk.
func pruneOthers(dir, name string) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	for _, d := range ents {
		if d.Name() != name {
			_ = os.RemoveAll(filepath.Join(dir, d.Name()))
		}
	}
}
