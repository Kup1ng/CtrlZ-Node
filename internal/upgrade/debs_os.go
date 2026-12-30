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
// another, prints the commands that repair the host and exits with a code; this half passes the code
// on, keeps the files those commands name, and says how to run the upgrade again. The script is the
// one `ctrlz os upgrade` runs on the panel host, so what it says is said once.
//
// Nothing here or in the script stops or restarts a service: the set holds none of the three
// Unbound packages and needrestart only lists, so the node goes on answering DNS whatever happens.

// The exit codes of `ctrlz-node upgrade os`, those of apply-debs.sh. Any other failure is 1.
const (
	ExitOSInterrupted = 10 // dpkg was left interrupted by something earlier; nothing was installed
	ExitOSHeld        = 11 // a package the set would upgrade is held; nothing was changed
	ExitOSMissing     = 12 // the set needs a package the host does not have; nothing was changed
	ExitOSNewer       = 13 // the host is newer than the set in a package it depends on; nothing was changed
	ExitOSScript      = 14 // a maintainer script failed; the host is partly upgraded
	ExitOSInstall     = 15 // the install did not finish for another reason
)

// OSError is a failure of `upgrade os` that has an exit code of its own.
type OSError struct {
	Code int
	text string
}

func (e *OSError) Error() string { return e.text }

// osFailure is what the command reports after the script failed with err. again is the command that
// runs the same upgrade once more.
func osFailure(err error, again string) error {
	code := 0
	var x interface{ ExitCode() int }
	if errors.As(err, &x) {
		code = x.ExitCode()
	}
	var text string
	switch code {
	case ExitOSInterrupted:
		text = "dpkg was interrupted before this run; nothing was installed. Run the commands above, then: " + again
	case ExitOSHeld:
		text = "a package of the set is held; nothing was changed. Run the command above, then: " + again
	case ExitOSMissing:
		text = "the set needs a package this host does not have; nothing was changed. After the commands above, if there are any, run: " + again
	case ExitOSNewer:
		text = "this host is newer than the set in a package the set depends on; nothing was changed. Take a set built after the host's updates"
	case ExitOSScript:
		text = "a maintainer script failed; the host is partly upgraded and the set is not recorded as installed. Repair it as said above, then: " + again
	case ExitOSInstall:
		text = "apt did not finish; the host may be partly upgraded and the set is not recorded as installed. Repair it as said above, then: " + again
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
	if err := e.Runner.Run(ctx, io.MultiWriter(&out, bestEffort{e.Stdout}), e.Stderr, "sh", filepath.Join(stage, "apply-debs.sh"), "os", "--stage", stage); err != nil {
		again := "sudo ctrlz-node upgrade os " + strconv.FormatUint(v, 10)
		if serving {
			again += " --serving"
		}
		return osFailure(err, again)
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
