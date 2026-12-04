//go:build linux

package spooler

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// openFlags: dns faces the internet and wrote these files, so the agent opens none of them
// in a way that a planted link or a FIFO could turn into a read of something else or a hang.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func fsSize(dir string) (free, total uint64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	bs := uint64(st.Bsize)
	return st.Bavail * bs, st.Blocks * bs, nil
}
