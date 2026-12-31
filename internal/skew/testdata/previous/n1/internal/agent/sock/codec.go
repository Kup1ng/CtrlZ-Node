package sock

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

const (
	MaxFrame = 1 << 20

	MaxPartBytes = 512 << 10
	MaxPartItems = 5000
	MaxListBytes = 64 << 20
)

var ErrFrame = errors.New("sock: frame size")

type Codec[M any] struct {
	Check func(*M) error

	IsList func(*M) bool
}

func (c Codec[M]) Write(w io.Writer, m *M) error {
	_, err := c.WriteSized(w, m)
	return err
}

func (c Codec[M]) WriteSized(w io.Writer, m *M) (int, error) {
	if c.Check == nil {
		return 0, errors.New("sock: a codec needs a Check")
	}
	if err := c.Check(m); err != nil {
		return 0, err
	}
	b, err := json.Marshal(m)
	if err != nil {
		return 0, fmt.Errorf("sock: marshal: %w", err)
	}
	max := MaxFrame
	if c.IsList != nil && c.IsList(m) {
		max = MaxPartBytes
	}
	if len(b) > max {
		return 0, ErrFrame
	}
	var h [4]byte
	binary.BigEndian.PutUint32(h[:], uint32(len(b)))

	if _, err := w.Write(append(h[:], b...)); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (c Codec[M]) Read(r io.Reader) (*M, error) {
	m, _, err := c.ReadSized(r)
	return m, err
}

func (c Codec[M]) ReadSized(r io.Reader) (*M, int, error) {
	if c.Check == nil {
		return nil, 0, errors.New("sock: a codec needs a Check")
	}
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, 0, err
	}
	n := binary.BigEndian.Uint32(h[:])
	if n == 0 || int64(n) > MaxFrame {
		return nil, 0, ErrFrame
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, 0, err
	}
	m := new(M)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(m); err != nil {
		return nil, 0, decodeErr(err)
	}
	if err := noTrailing(dec); err != nil {
		return nil, 0, err
	}
	if c.IsList != nil && c.IsList(m) && int(n) > MaxPartBytes {
		return nil, 0, ErrFrame
	}
	if err := c.Check(m); err != nil {
		return nil, 0, err
	}
	return m, int(n), nil
}

func decodeErr(err error) error {
	kind := "field or value"
	var syn *json.SyntaxError
	var typ *json.UnmarshalTypeError
	switch {
	case errors.As(err, &syn):
		kind = "syntax"
	case errors.As(err, &typ):
		kind = "type"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
		kind = "short body"
	}
	return errors.New("sock: decode failed: " + kind)
}

func noTrailing(dec *json.Decoder) error {
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("sock: bytes after the message")
	}
	return nil
}

func SplitList[T any](items []T) ([][]T, error) {

	const envelope = 256
	var parts [][]T
	var cur []T
	curBytes, total := envelope, 0
	for _, it := range items {
		b, err := json.Marshal(it)
		if err != nil {
			return nil, fmt.Errorf("sock: marshal item: %w", err)
		}
		sz := len(b) + 1
		if sz+envelope > MaxPartBytes {
			return nil, ErrFrame
		}
		total += sz
		if total > MaxListBytes {
			return nil, errors.New("sock: list over its cap")
		}
		if len(cur) == MaxPartItems || curBytes+sz > MaxPartBytes {
			parts = append(parts, cur)
			cur, curBytes = nil, envelope
		}
		cur = append(cur, it)
		curBytes += sz
	}
	return append(parts, cur), nil
}

type ListAssembler[T any] struct {
	items []T
	bytes int64
}

func (a *ListAssembler[T]) Add(part []T, encoded int, last bool) ([]T, bool, error) {
	if len(part) > MaxPartItems || encoded > MaxPartBytes {
		a.reset()
		return nil, false, ErrFrame
	}
	a.bytes += int64(encoded)
	if a.bytes > MaxListBytes {
		a.reset()
		return nil, false, errors.New("sock: list over its cap")
	}
	a.items = append(a.items, part...)
	if !last {
		return nil, false, nil
	}
	out := a.items
	a.reset()
	return out, true, nil
}

func (a *ListAssembler[T]) Reset() { a.reset() }

func (a *ListAssembler[T]) reset() { a.items, a.bytes = nil, 0 }
