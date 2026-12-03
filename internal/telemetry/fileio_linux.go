//go:build linux

package telemetry

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// writeSpoolFile writes data as the file dir/name so that the name exists only when the
// file is whole (p5-analytics 4.4): the file is opened unnamed with O_TMPFILE in its own
// directory, written, set to mode 0640 (the unit's umask is 0077, and the agent, in the
// group, must read it) and given its name by linkat of /proc/self/fd/<n>. A dns that is
// killed at any step leaves nothing behind, so the agent never sees half a file. It is not
// fsynced: a power cut may lose seconds of statistics and must not slow DNS.
//
// A filesystem without O_TMPFILE gets the same effect from a hidden temporary name that is
// renamed (the agent ignores names that do not parse).
func writeSpoolFile(dir, name string, data []byte) error {
	fd, err := unix.Open(dir, unix.O_TMPFILE|unix.O_WRONLY|unix.O_CLOEXEC, 0o640)
	if err != nil {
		if errors.Is(err, unix.EOPNOTSUPP) || errors.Is(err, unix.EISDIR) || errors.Is(err, unix.EINVAL) {
			return writeViaRename(dir, name, data)
		}
		return fmt.Errorf("telemetry: open spool directory: %w", err)
	}
	defer unix.Close(fd)
	if err := unix.Fchmod(fd, 0o640); err != nil {
		return fmt.Errorf("telemetry: chmod spool file: %w", err)
	}
	for off := 0; off < len(data); {
		n, err := unix.Write(fd, data[off:])
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			return fmt.Errorf("telemetry: write spool file: %w", err)
		}
		off += n
	}
	if err := unix.Linkat(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", fd), unix.AT_FDCWD, filepath.Join(dir, name), unix.AT_SYMLINK_FOLLOW); err != nil {
		return fmt.Errorf("telemetry: name spool file: %w", err)
	}
	return nil
}

func writeViaRename(dir, name string, data []byte) error {
	tmp := filepath.Join(dir, "."+name+".tmp")
	if err := os.WriteFile(tmp, data, 0o640); err != nil {
		// A cut-short write (a full disk) leaves a hidden file that no cap counts; the agent
		// also sweeps such files after a few minutes, for a dns that was killed here.
		_ = os.Remove(tmp)
		return fmt.Errorf("telemetry: write spool file: %w", err)
	}
	if err := os.Chmod(tmp, 0o640); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("telemetry: chmod spool file: %w", err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("telemetry: name spool file: %w", err)
	}
	return nil
}

// diskFree is the free and the total bytes of the filesystem that holds dir.
func diskFree(dir string) (free, total uint64, err error) {
	var st unix.Statfs_t
	if err := unix.Statfs(dir, &st); err != nil {
		return 0, 0, err
	}
	bs := uint64(st.Bsize)
	return st.Bavail * bs, st.Blocks * bs, nil
}
