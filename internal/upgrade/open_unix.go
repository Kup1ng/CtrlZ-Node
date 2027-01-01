//go:build unix

package upgrade

import (
	"errors"
	"os"
	"strings"
	"syscall"
)

// errLinked is what a link met on the way to a file is refused with. It must not wrap
// os.ErrNotExist: readNoLink reads that as "no wanted file", which a link is not.
var errLinked = errors.New("a link is not followed")

// openRegular opens rel for reading without ever blocking and without following a
// link. The bundle directory belongs to the agent, so a check made before
// the open (Lstat) says nothing about what is opened: the agent may swap the file
// for a FIFO in between, and a blocking open of a FIFO waits for a writer that never
// comes, which would hang the root upgrade. O_NONBLOCK makes that open return, and
// the caller then inspects the handle it holds.
//
// O_NOFOLLOW alone is not enough on an os.Root: when the final component is a link that points
// to somewhere still inside the root, the root follows it (only a link that escapes is refused).
// So after the open every component of rel is Lstat-ed below the root and none may be a link,
// and the last one must be the very file the handle holds, which also closes a swap between the
// open and the check.
func openRegular(src *os.Root, rel string) (*os.File, error) {
	f, err := src.OpenFile(rel, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, errLinked
	}
	parts := strings.Split(rel, "/")
	for i := range parts {
		li, err := src.Lstat(strings.Join(parts[:i+1], "/"))
		if err != nil || li.Mode()&os.ModeSymlink != 0 || (i == len(parts)-1 && !os.SameFile(li, fi)) {
			_ = f.Close()
			return nil, errLinked
		}
	}
	return f, nil
}

// flushPath puts a file's data, or a directory's entries, on disk. A read-only handle is enough for
// fsync on Linux, and it is the same call for both.
func flushPath(path string) error { return syncDir(path) }

// syncDir makes a rename or an unlink in dir durable. Without it a power cut can bring back the old
// name or lose the new one although the file's own data was synced.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
