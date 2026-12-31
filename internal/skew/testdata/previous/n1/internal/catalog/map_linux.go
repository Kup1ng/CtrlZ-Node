//go:build linux

package catalog

import (
	"os"

	"golang.org/x/sys/unix"
)

func mapDescriptor(f *os.File, size int) (mapping, error) {
	b, err := unix.Mmap(int(f.Fd()), 0, size, unix.PROT_READ, unix.MAP_PRIVATE)
	if err != nil {
		return mapping{}, err
	}
	return mapping{data: b, unmap: func() error { return unix.Munmap(b) }}, nil
}
