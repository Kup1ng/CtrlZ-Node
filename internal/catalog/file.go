package catalog

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"
)

// mapping is one table file held in memory: mapped on Linux, read on a development host. The
// data aliases the mapping, so it is valid until close.
type mapping struct {
	data  []byte
	unmap func() error
}

func (m *mapping) close() error {
	if m.unmap == nil {
		return nil
	}
	f := m.unmap
	m.unmap, m.data = nil, nil
	return f()
}

// maxTable is the largest file taken: the table cap of gtable (2 GiB) and the node's own bound
// on a single mapping. The reference already holds each size to wire.MaxTableBlob.
const maxTable = 2 << 30

// openFault classifies a failed open. A name that is not there, or is a link (O_NOFOLLOW says
// ELOOP), is a file that is missing: the caller may drop the name and fetch it. Anything else
// (no descriptors left, no permission, no memory) says nothing about the file, so it is an I/O
// fault: the file is kept, and the pass is tried again later instead of downloading a good table
// again.
func openFault(err error, want [32]byte) *Error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ELOOP) {
		return &Error{Code: CodeMissing, File: want}
	}
	return &Error{Code: CodeIO, File: want}
}

// mapFile opens path without following a link, checks that it is a regular file of exactly size
// bytes and maps it, hashing it against want first when verify is set. Every check is on the
// descriptor that is mapped, never on the name, so a swap of the name between check and use
// changes nothing.
func mapFile(path string, size uint64, verify bool, want [32]byte, open func(string) (*os.File, error)) (mapping, error) {
	if open == nil {
		open = openRegular
	}
	f, err := open(path)
	if err != nil {
		return mapping{}, openFault(err, want)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return mapping{}, &Error{Code: CodeIO, File: want}
	}
	if !st.Mode().IsRegular() {
		return mapping{}, &Error{Code: CodeMissing, File: want}
	}
	if size < 1 || size > maxTable || st.Size() != int64(size) {
		return mapping{}, &Error{Code: CodeSize, File: want}
	}
	if verify {
		// The hash is read through the descriptor, not over the mapping: a bad sector under a
		// mapping is a SIGBUS that kills the agent at every start, while a read says EIO, and the
		// file is then taken for what it is, a file that does not hash, removed and fetched again.
		h, n, herr := hashOf(f)
		if herr != nil || uint64(n) != size || h != want {
			return mapping{}, &Error{Code: CodeHash, File: want}
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return mapping{}, &Error{Code: CodeIO, File: want}
		}
	}
	m, err := mapDescriptor(f, int(size))
	if err != nil {
		return mapping{}, &Error{Code: CodeIO, File: want}
	}
	return m, nil
}
