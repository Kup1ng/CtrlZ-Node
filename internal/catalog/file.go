package catalog

import (
	"crypto/sha256"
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
	m, err := mapDescriptor(f, int(size))
	if err != nil {
		return mapping{}, &Error{Code: CodeMissing, File: want}
	}
	if verify && sha256.Sum256(m.data) != want {
		_ = m.close()
		return mapping{}, &Error{Code: CodeHash, File: want}
	}
	return m, nil
}
