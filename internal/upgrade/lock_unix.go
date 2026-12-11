//go:build unix

package upgrade

import (
	"errors"
	"os"
	"syscall"
)

// errUpgradeRunning is the refusal when another `ctrlz-node upgrade unbound` holds the lock.
var errUpgradeRunning = errors.New("another upgrade of the Unbound packages is running on this node; wait for it to finish")

// lockUpgrade takes an exclusive, non-blocking flock on path (created 0600 when missing) and
// returns what releases it. Two runs share the kept-set directory and the install record, so a
// second one would remove the first one's staged copy and its record, and a failed install of the
// first would then have no way back. The kernel drops the lock when the process dies, so a crashed
// run cannot leave it held. The file lives in the root-owned keep directory, which the agent cannot
// write.
func lockUpgrade(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, errUpgradeRunning
		}
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
