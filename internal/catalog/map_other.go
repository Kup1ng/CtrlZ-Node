//go:build !linux

package catalog

import (
	"io"
	"os"
)

// mapDescriptor reads f into memory: a development host has no mmap of the kind the node
// uses, and only tests run there.
func mapDescriptor(f *os.File, size int) (mapping, error) {
	b := make([]byte, size)
	if _, err := io.ReadFull(f, b); err != nil {
		return mapping{}, err
	}
	return mapping{data: b, unmap: func() error { return nil }}, nil
}
