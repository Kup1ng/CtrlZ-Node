//go:build !unix

package catalog

import (
	"io/fs"
	"os"
)

// The node runs on Linux only; this keeps the package building and testing on a development
// host, where there is no O_NOFOLLOW, so a link is refused by name. A link or a special file is
// reported as a name that is not there, as ELOOP is on Linux.
func openRegular(path string) (*os.File, error) {
	st, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !st.Mode().IsRegular() {
		return nil, &fs.PathError{Op: "open", Path: path, Err: fs.ErrNotExist}
	}
	return os.Open(path)
}
