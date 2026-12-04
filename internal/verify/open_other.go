//go:build !unix

package verify

import (
	"errors"
	"os"
)

// The node runs on Linux only; this keeps the package building on a development host.
func openChainFile(src *os.Root, name string) (*os.File, error) { return src.Open(name) }

// OpenHeldDir is os.OpenRoot with the directory checked against what an Lstat saw.
func OpenHeldDir(path string, want os.FileInfo) (*os.Root, error) {
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, err
	}
	if held, err := root.Stat("."); err != nil || !os.SameFile(want, held) {
		_ = root.Close()
		return nil, errors.New("the directory changed while it was opened")
	}
	return root, nil
}

func openChainDir(dir string) (*os.Root, error) { return os.OpenRoot(dir) }
