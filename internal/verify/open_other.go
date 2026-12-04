//go:build !unix

package verify

import (
	"errors"
	"os"
	"path/filepath"
)

// The node runs on Linux only; this keeps the package building on a development host.
func openChainFile(src *os.Root, name string) (*os.File, error) { return src.Open(name) }

// OpenPlainDir is the development-host stand-in: an Lstat walk, with no protection against a race.
func OpenPlainDir(base string, below ...string) (*os.Root, error) {
	path := base
	for i := -1; i < len(below); i++ {
		if i >= 0 {
			path = filepath.Join(path, below[i])
		}
		fi, err := os.Lstat(path)
		if err != nil {
			return nil, err
		}
		if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
			return nil, errors.New("not a plain directory")
		}
	}
	return os.OpenRoot(path)
}

func openChainDir(dir string) (*os.Root, error) { return os.OpenRoot(dir) }
