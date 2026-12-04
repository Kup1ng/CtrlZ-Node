//go:build unix

package catalog

import (
	"os"
	"syscall"
)

// openRegular opens path for reading without following a final link and without ever
// blocking: a FIFO swapped into the directory would otherwise hang the open of a set. The
// caller inspects the descriptor it holds.
func openRegular(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}
