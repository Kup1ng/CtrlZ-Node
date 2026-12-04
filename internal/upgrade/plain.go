package upgrade

import (
	"os"

	"github.com/Kup1ng/CtrlZ-Node/internal/verify"
)

// openPlainRoot opens base/below... as a root with no link followed below base. The directories
// under /var/lib/ctrlz/bundles belong to the agent, and os.OpenRoot resolves a link in its own
// path, so a link put in place of bundles/xray/<tag> would make root read a directory the agent
// chose. The walk holds a descriptor from step to step (verify.OpenPlainDir), so a swap between
// two steps cannot be raced. What is read there is still verified against signatures; this keeps
// root from walking where the agent points.
func openPlainRoot(base string, below ...string) (*os.Root, error) {
	return verify.OpenPlainDir(base, below...)
}
