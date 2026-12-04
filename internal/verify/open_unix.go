//go:build unix

package verify

import (
	"errors"
	"os"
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
