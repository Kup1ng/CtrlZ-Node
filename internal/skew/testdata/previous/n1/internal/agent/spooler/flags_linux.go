//go:build linux

package spooler

import (
	"syscall"

	"golang.org/x/sys/unix"
)

const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

func fsSize(dir string) (free, total uint64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	bs := uint64(st.Bsize)
	return st.Bavail * bs, st.Blocks * bs, nil
}
