package xray

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"time"
)

// Everything the manager reaches outside its own memory is a value it is built from (Options),
// with three exceptions that only a test replaces, so that the walk (walk_test.go) can run a
// manager on one goroutine with a set clock: its files, its waits and its probe goroutines.

// fileStore is where the manager keeps its files. The walk keeps them in memory and refuses a
// write with the older content kept, as a full disk does.
type fileStore interface {
	// write replaces the file as a whole: a crash or a full disk leaves the old one.
	write(path string, data []byte, mode fs.FileMode) error
	read(path string) ([]byte, error)
	remove(path string)
	// list is the names in a directory, none for one that is not there.
	list(dir string) []string
	// modTime is the zero time for a file that is not there.
	modTime(path string) time.Time
}

type osFiles struct{}

func (osFiles) write(path string, data []byte, mode fs.FileMode) error {
	return writeFile(path, data, mode)
}

// read takes only a regular file of a sane size: what is read back is decoded in memory.
func (osFiles) read(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() > maxStateFile {
		return nil, errors.New("xray: a state file is not a regular file of a sane size")
	}
	return io.ReadAll(f)
}

func (osFiles) remove(path string) { _ = os.Remove(path) }

func (osFiles) list(dir string) []string {
	es, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	names := make([]string, len(es))
	for i, e := range es {
		names[i] = e.Name()
	}
	return names
}

func (osFiles) modTime(path string) time.Time {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}
