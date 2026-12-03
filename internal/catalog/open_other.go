//go:build !unix

package catalog

import (
	"errors"
	"os"
)

// The node runs on Linux only; this keeps the package building and testing on a development
// host, where there is no O_NOFOLLOW, so a link is refused by name.
func openRegular(path string) (*os.File, error) {
	if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() {
		return nil, errors.New("catalog: not a regular file")
	}
	return os.Open(path)
}
