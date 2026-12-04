//go:build linux

package catalog

import (
	"os"

	"golang.org/x/sys/unix"
)

// mapDescriptor maps f read-only. A table is up to hundreds of megabytes and the node holds two
// versions for a minute at each swap, so a file is mapped and not read: its pages are the page
// cache, shared with the agent's own judging open and dropped under memory pressure.
//
// The one risk of a mapping is a file that shrinks under it (SIGBUS). The directory has one
// writer, the agent, which only ever creates a file under a temporary name and renames it, and
// removes whole files: a name is never rewritten in place, and a removed file stays mapped until
// the last mapping of it is closed.
func mapDescriptor(f *os.File, size int) (mapping, error) {
	b, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ, unix.MAP_PRIVATE)
	if err != nil {
		return mapping{}, err
	}
	return mapping{data: b, unmap: func() error { return unix.Munmap(b) }}, nil
}
