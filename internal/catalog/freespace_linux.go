//go:build linux

package catalog

import "golang.org/x/sys/unix"

// FreeBytes is the space a process that is not root can still use on the disk dir is on.
func FreeBytes(dir string) (uint64, error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, err
	}
	return uint64(st.Bavail) * uint64(st.Bsize), nil
}
