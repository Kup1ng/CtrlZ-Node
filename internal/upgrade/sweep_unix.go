//go:build unix

package upgrade

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// staleStageAge is how old a staging directory must be before a later run removes it. A real run
// copies one bundle and takes seconds to minutes, so an hour never touches a live one.
const staleStageAge = time.Hour

// sweepStaleStages removes ctrlz-upgrade-* directories that an earlier run of this command left in
// the staging parent. The deferred RemoveAll runs on a panic or an interrupt but not on a SIGKILL
// or a power loss, and each stage holds a whole bundle (up to 256 MiB for the Xray binary and more
// for a node bundle), so repeated killed attempts would fill a small disk. Only a plain directory
// owned by the user running this command, named as os.MkdirTemp names it and older than
// staleStageAge, is removed; errors are ignored because a failed sweep must not stop an upgrade.
func (e Env) sweepStaleStages() {
	ents, err := os.ReadDir(e.StageParent)
	if err != nil {
		return
	}
	self := uint32(os.Geteuid())
	for _, d := range ents {
		suffix, ok := strings.CutPrefix(d.Name(), "ctrlz-upgrade-")
		if !ok || suffix == "" || strings.Trim(suffix, "0123456789") != "" {
			continue
		}
		p := filepath.Join(e.StageParent, d.Name())
		fi, err := os.Lstat(p)
		if err != nil || !fi.IsDir() || time.Since(fi.ModTime()) < staleStageAge {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Uid != self {
			continue
		}
		_ = os.RemoveAll(p)
	}
}
