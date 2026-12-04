package upgrade

import (
	"errors"
	"os"
	"path/filepath"

	"github.com/Kup1ng/CtrlZ-Node/internal/verify"
)

// openPlainRoot opens base/below... as a root with no link followed on the way. The directories
// under /var/lib/ctrlz/bundles belong to the agent, and os.OpenRoot resolves a link in its own
// path, so a link put in place of bundles/xray/<tag> would make root read a directory the agent
// chose. Every component from base down is Lstat-ed and must be a plain directory, and the handle
// must be the directory the last Lstat saw, which closes a swap between the two calls. The open
// cannot block on a FIFO swapped in for the directory either (verify.OpenHeldDir). What is read
// there is still verified against signatures; this keeps root from walking where the agent
// points.
func openPlainRoot(base string, below ...string) (*os.Root, error) {
	path := base
	var last os.FileInfo
	for i := -1; i < len(below); i++ {
		if i >= 0 {
			path = filepath.Join(path, below[i])
		}
		fi, err := os.Lstat(path)
		if err != nil || fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, errors.New("not a plain directory")
		}
		last = fi
	}
	return verify.OpenHeldDir(path, last)
}
