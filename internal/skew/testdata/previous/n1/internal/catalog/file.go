package catalog

import (
	"errors"
	"io"
	"io/fs"
	"os"
	"syscall"
)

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

const maxTable = 2 << 30

func openFault(err error, want [32]byte) *Error {
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, syscall.ELOOP) {
		return &Error{Code: CodeMissing, File: want}
	}
	return &Error{Code: CodeIO, File: want}
}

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
