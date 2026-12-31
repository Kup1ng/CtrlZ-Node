//go:build unix

package verify

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// errLinked is what a link met on the way to a file is refused with.
var errLinked = errors.New("a link is not followed")

// openChainFile opens name inside src for reading without blocking and without
// following a link. The chain directory belongs to the agent, so a check made
// before the open says nothing about what is opened: the agent may swap the file
// for a FIFO in between, and a blocking open of a FIFO waits for a writer that
// never comes, which would hang the root upgrade. O_NONBLOCK makes the open
// return and the caller inspects the handle it holds. O_NOFOLLOW alone is not
// enough on an os.Root (a link that points inside the root is followed), so the
// name is Lstat-ed afterwards and must be the very file the handle holds, which
// also closes a swap between the open and the check. The same steps as
// internal/upgrade's openRegular, kept here because upgrade imports this package.
func openChainFile(src *os.Root, name string) (*os.File, error) {
	f, err := src.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, errLinked
	}
	li, err := src.Lstat(name)
	if err != nil || li.Mode()&os.ModeSymlink != 0 || !os.SameFile(li, fi) {
		_ = f.Close()
		return nil, errLinked
	}
	return f, nil
}

// errNotPlain is what a path with a link, a FIFO or a file in place of a directory is refused with.
var errNotPlain = errors.New("not a plain directory")

// openDirFlags is how every directory of a walk is opened. O_NOFOLLOW refuses a link and
// O_DIRECTORY a file or FIFO, and O_NONBLOCK keeps a FIFO from blocking before either check
// can answer.
const openDirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_NONBLOCK | unix.O_CLOEXEC

// openDirAt is openat(2) for one directory, retried on EINTR. dirfd is unix.AT_FDCWD for a path.
func openDirAt(dirfd int, name string) (int, error) {
	for {
		fd, err := unix.Openat(dirfd, name, openDirFlags, 0)
		if err != unix.EINTR {
			return fd, err
		}
	}
}

// OpenPlainDir opens base/below... as an os.Root and follows no link below base. The
// directories under /var/lib/ctrlz belong to the agent, which can swap any of them for a link
// or a FIFO at any moment, so a walk that checks a path and then opens it can be raced: a
// link put in place of an intermediate directory after its check is followed by every later
// step. This walk holds a file descriptor instead. base is opened once (its own last
// component is not followed either) and each name of below is then opened with openat(2) from
// the descriptor held for its parent, O_NOFOLLOW|O_DIRECTORY|O_NONBLOCK, so there is no path
// to swap between steps and a FIFO returns at once. The links above base are the caller's:
// they are root-owned, so an operator may keep /var/lib on another disk. A directory that is
// missing is os.ErrNotExist (a node whose root never rotated has no chain), anything that is
// not a plain directory is errNotPlain. The Root is made from the held descriptor through
// /proc/self/fd (the node runs on Linux only), so no second lookup of the path happens.
func OpenPlainDir(base string, below ...string) (*os.Root, error) {
	fd, err := openDirAt(unix.AT_FDCWD, base)
	if err != nil {
		return nil, plainErr(err)
	}
	for _, name := range below {
		if name == "" || name == "." || name == ".." || strings.ContainsRune(name, filepath.Separator) {
			_ = unix.Close(fd)
			return nil, errNotPlain
		}
		next, err := openDirAt(fd, name)
		_ = unix.Close(fd)
		if err != nil {
			return nil, plainErr(err)
		}
		fd = next
	}
	defer unix.Close(fd)
	return os.OpenRoot("/proc/self/fd/" + strconv.Itoa(fd))
}

// plainErr keeps a missing directory distinguishable and turns what a link, a FIFO or a file
// gives (ELOOP or ENOTDIR) into errNotPlain. No path is put into the error text.
func plainErr(err error) error {
	switch err {
	case unix.ELOOP, unix.ENOTDIR:
		return errNotPlain
	}
	return &os.PathError{Op: "open", Path: "dir", Err: err}
}

// openChainDir opens the agent's chain directory (keys/roots under the agent's state
// directory) with no link followed below the state directory and no way to block. A link put
// in place of keys or of keys/roots would make root list a directory the agent chose, and a
// FIFO would hang the root-owned upgrade. The last two components are the agent's and are
// walked by OpenPlainDir; everything above is root-owned and may be a link (p6-ops 4.2). What
// is read there is still verified by signature.
func openChainDir(dir string) (*os.Root, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	keys, roots := filepath.Split(abs)
	base, keysName := filepath.Split(filepath.Clean(keys))
	if roots == "" || keysName == "" {
		return OpenPlainDir(abs)
	}
	return OpenPlainDir(filepath.Clean(base), keysName, roots)
}
