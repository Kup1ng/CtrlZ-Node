//go:build !linux

package catalog

import (
	"io"
	"os"
)

func mapDescriptor(f *os.File, size int) (mapping, error) {
	b := make([]byte, size)
	if _, err := io.ReadFull(f, b); err != nil {
		return mapping{}, err
	}
	return mapping{data: b, unmap: func() error { return nil }}, nil
}
