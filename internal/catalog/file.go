package catalog

import "io"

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

// mapFile opens path without following a link, checks that it is a regular file of exactly size
// bytes and maps it, hashing it against want first when verify is set. Every check is on the
// descriptor that is mapped, never on the name, so a swap of the name between check and use
// changes nothing.
func mapFile(path string, size uint64, verify bool, want [32]byte) (mapping, error) {
	f, err := openRegular(path)
	if err != nil {
		return mapping{}, &Error{Code: CodeMissing, File: want}
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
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
			return mapping{}, &Error{Code: CodeMissing, File: want}
		}
	}
	m, err := mapDescriptor(f, int(size))
	if err != nil {
		return mapping{}, &Error{Code: CodeMissing, File: want}
	}
	return m, nil
}
