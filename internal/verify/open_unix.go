//go:build unix

package verify

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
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

// OpenHeldDir opens path as an os.Root, where want is what an Lstat of path just showed.
// os.OpenRoot opens with a plain open(2), so a FIFO swapped in for the directory after the
// Lstat would block the call until a writer comes, and a link would be followed. The directory
// is opened here with O_DIRECTORY|O_NOFOLLOW|O_NONBLOCK instead, which returns at once for
// both, checked to be the very directory the Lstat saw, and the Root is made from that held
// handle through /proc/self/fd, so no second lookup of the path can be raced. The node runs
// on Linux only, where /proc is there.
func OpenHeldDir(path string, want os.FileInfo) (*os.Root, error) {
	fd, err := syscall.Open(path, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), "dir")
	defer f.Close()
	held, err := f.Stat()
	if err != nil || !held.IsDir() || !os.SameFile(want, held) {
		return nil, errors.New("the directory changed while it was opened")
	}
	return os.OpenRoot("/proc/self/fd/" + strconv.Itoa(fd))
}

// openChainDir opens the agent's chain directory with no link followed anywhere on its
// path and no way to block. The path runs through the agent's /var/lib/ctrlz/keys, so a
// link put in place of keys or of keys/roots would make root list a directory the agent
// chose, and a FIFO would hang the root-owned upgrade. Every component from / down is
// Lstat-ed and must be a plain directory (a missing one is os.ErrNotExist: a node whose
// root never rotated has no chain), then OpenHeldDir opens the last. What is read there is
// still verified by signature; this keeps root from walking where the agent points it.
func openChainDir(dir string) (*os.Root, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	path := string(filepath.Separator)
	var last os.FileInfo
	// Abs cleans the path, so splitting at the separator gives its components.
	comps := strings.Split(abs, string(filepath.Separator))
	for i := -1; i < len(comps); i++ {
		if i >= 0 {
			if comps[i] == "" {
				continue
			}
			path = filepath.Join(path, comps[i])
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, errNotPlain
		}
		last = fi
	}
	return OpenHeldDir(path, last)
}
