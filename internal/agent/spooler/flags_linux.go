//go:build linux

package spooler

import (
	"io/fs"
	"syscall"

	"golang.org/x/sys/unix"
)

// openFlags: dns faces the internet and wrote these files, so the agent opens none of them
// in a way that a planted link or a FIFO could turn into a read of something else or a hang.
const openFlags = syscall.O_NOFOLLOW | syscall.O_NONBLOCK

// allocated is the bytes of the blocks a file holds.
func allocated(fi fs.FileInfo) int64 {
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		return int64(st.Blocks) * 512
	}
	return 0
}

// held is what a file really takes of the disk, which for a sparse file is far less than its
// length, and its inode number when it has more than one name (0 otherwise), so that the
// caller can count such a file once.
func held(fi fs.FileInfo) (bytes int64, ino uint64) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fi.Size(), 0
	}
	if st.Nlink > 1 {
		ino = st.Ino
	}
	return int64(st.Blocks) * 512, ino
}

func fsRoom(dir string) (Room, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return Room{}, err
	}
	bs := uint64(st.Bsize)
	return Room{Free: st.Bavail * bs, Total: st.Blocks * bs, FreeFiles: st.Ffree, Files: st.Files}, nil
}
