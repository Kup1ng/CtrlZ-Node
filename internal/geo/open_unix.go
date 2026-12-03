//go:build unix

package geo

import (
	"os"
	"syscall"
)

// openRegular opens path for reading without following a final link and without ever blocking.
// The directory belongs to the agent, but a check on the path says nothing about what an open
// then reaches: a FIFO swapped in between would make a blocking open wait for a writer that
// never comes and hang the agent's geoip handler. O_NONBLOCK makes that open return, and the
// caller inspects the descriptor it holds, never the name.
func openRegular(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
}
