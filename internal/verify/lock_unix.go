//go:build unix

package verify

import (
	"os"
	"syscall"
)

// lockRoot takes an exclusive flock on path (created 0600 when missing) and returns what
// releases it. flock is dropped by the kernel when the process dies, so a crashed run cannot
// leave the lock held. The lock file lives beside root.json in /etc/ctrlz, which the agent
// cannot write, so it cannot hold the lock to stop root.
func lockRoot(path string) (func(), error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, err
	}
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return func() { _ = f.Close() }, nil
}
