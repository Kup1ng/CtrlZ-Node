package gtable

import (
	"container/heap"
	"io"
	"math"

	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

const chunk = 1 << 16

type sink struct {
	w   io.Writer
	buf []byte
	err error
}

func newSink(w io.Writer) *sink { return &sink{w: w, buf: make([]byte, 0, chunk)} }

func (s *sink) room(n int) {
	if len(s.buf)+n > cap(s.buf) {
		s.flush()
	}
}

func (s *sink) flush() {
	if s.err == nil && len(s.buf) > 0 {
		_, s.err = s.w.Write(s.buf)
	}
	s.buf = s.buf[:0]
}

func (s *sink) u32(v uint32) {
	s.room(4)
	s.buf = le.AppendUint32(s.buf, v)
}

func (s *sink) u64(v uint64) {
	s.room(8)
	s.buf = le.AppendUint64(s.buf, v)
}

func (s *sink) u8(v byte) {
	s.room(1)
	s.buf = append(s.buf, v)
}

func (s *sink) zeros(n int) {
	for ; n > 0; n-- {
		s.u8(0)
	}
}

func (s *sink) raw(b []byte) {
	for len(b) > 0 {
		s.room(1)
		n := min(len(b), cap(s.buf)-len(s.buf))
		s.buf = append(s.buf, b[:n]...)
		b = b[n:]
	}
}

func (s *sink) header(k Kind, maxLabels, bits, count, total int, version uint64, key [16]byte) {
	var h [HeaderLen]byte
	putHeader(h[:], k, maxLabels, bits, count, total, version, key)
	s.raw(h[:])
}

func WriteKeys(w io.Writer, kind Kind, version uint64, key [16]byte, maxLabels int, keys []uint64) error {
	if kind != KindFilter && kind != KindNoRedirect {
		return reason.New(reason.BadEnum, "", 8, "kind %d is not written from keys", kind)
	}
	if maxLabels < 0 || maxLabels > 127 || (len(keys) > 0 && maxLabels == 0) {
		return reason.New(reason.BadEnum, "", 9, "max_labels %d", maxLabels)
	}
	for i := 1; i < len(keys); i++ {
		if keys[i] <= keys[i-1] {
			return reason.New(reason.Unsorted, "entries", uint64(i), "keys are not strictly ascending")
		}
	}
	if uint64(len(keys)) > math.MaxUint32 {
		return reason.New(reason.SizeCap, "", 0, "%d entries", len(keys))
	}
	bits, bodyStart, total := geometry(kind, len(keys))
	if total > MaxSize {
		return reason.New(reason.SizeCap, "", 0, "table of %d bytes", total)
	}
	s := newSink(w)
	s.header(kind, maxLabels, bits, len(keys), total, version, key)

	idx := 0
	for bk := 0; bk <= 1<<uint(bits); bk++ {
		for idx < len(keys) && bucketOf(keys[idx], bits) < bk {
			idx++
		}
		s.u32(uint32(idx))
	}
	s.zeros(bodyStart - HeaderLen - 4*((1<<uint(bits))+1))
	for _, k := range keys {
		s.u64(k)
	}
	s.flush()
	return s.err
}

func bucketOf(key uint64, bits int) int {
	if bits == 0 {
		return 0
	}
	return int(key >> (64 - uint(bits)))
}

type CategoryInput struct {
	Filter *Table

	Mask uint32

	Keys      []uint64
	MaxLabels int

	SvcCat uint8
}

type cursor struct {
	in   *CategoryInput
	i    int
	key  uint64
	mask uint32
	svc  uint8
}

func (c *cursor) count() int {
	if c.in.Filter != nil {
		return c.in.Filter.Count()
	}
	return len(c.in.Keys)
}

func (c *cursor) load() bool {
	if c.i >= c.count() {
		return false
	}
	if c.in.Filter != nil {
		c.key, _ = c.in.Filter.KeyAt(c.i)
		c.mask, c.svc = c.in.Mask, 0
	} else {
		c.key = c.in.Keys[c.i]
		c.mask, c.svc = 0, c.in.SvcCat
	}
	return true
}

type cursorHeap []*cursor

func (h cursorHeap) Len() int           { return len(h) }
func (h cursorHeap) Less(i, j int) bool { return h[i].key < h[j].key }
func (h cursorHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *cursorHeap) Push(x any)        { *h = append(*h, x.(*cursor)) }
func (h *cursorHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	*h = old[:n-1]
	return x
}

func merge(inputs []CategoryInput, yield func(key uint64, mask uint32, svc uint8)) {
	h := make(cursorHeap, 0, len(inputs))
	for i := range inputs {
		c := &cursor{in: &inputs[i]}
		if c.load() {
			h = append(h, c)
		}
	}
	heap.Init(&h)
	for len(h) > 0 {
		k := h[0].key
		var mask uint32
		var svc uint8
		for len(h) > 0 && h[0].key == k {
			c := h[0]
			mask |= c.mask
			if c.svc != 0 && (svc == 0 || c.svc < svc) {
				svc = c.svc
			}
			c.i++
			if c.load() {
				heap.Fix(&h, 0)
			} else {
				heap.Pop(&h)
			}
		}
		yield(k, mask, svc)
	}
}

func WriteCategories(w io.Writer, version uint64, key [16]byte, inputs []CategoryInput) error {
	maxLabels, upper := 0, 0
	for i := range inputs {
		in := &inputs[i]
		switch {
		case in.Filter != nil && len(in.Keys) == 0:
			if in.Filter.Kind() != KindFilter {
				return reason.New(reason.BadEnum, "", 8, "category input %d is a table of kind %d", i, in.Filter.Kind())
			}
			if in.Filter.CatalogVersion() != version || in.Filter.Key() != key {

				return reason.New(reason.BadSection, "", 0, "category input %d was built for another catalog version or key", i)
			}
			maxLabels = max(maxLabels, in.Filter.MaxLabels())
			upper += in.Filter.Count()
		case in.Filter == nil:
			if in.SvcCat < 101 || in.SvcCat > 112 {
				return reason.New(reason.BadEnum, "entries", 0, "service category %d", in.SvcCat)
			}
			if len(in.Keys) > 0 && (in.MaxLabels < 1 || in.MaxLabels > 127) {
				return reason.New(reason.BadEnum, "", 9, "max_labels %d", in.MaxLabels)
			}
			for j := 1; j < len(in.Keys); j++ {
				if in.Keys[j] <= in.Keys[j-1] {
					return reason.New(reason.Unsorted, "entries", uint64(j), "service keys of input %d are not strictly ascending", i)
				}
			}
			if len(in.Keys) > 0 {
				maxLabels = max(maxLabels, in.MaxLabels)
			}
			upper += len(in.Keys)
		default:
			return reason.New(reason.BadSection, "", 0, "category input %d sets both a table and keys", i)
		}
	}

	maxBits := bitsFor(upper)
	off := make([]uint32, (1<<uint(maxBits))+1)
	count := 0
	merge(inputs, func(k uint64, _ uint32, _ uint8) {
		off[bucketOf(k, maxBits)+1]++
		count++
	})
	for i := 1; i < len(off); i++ {
		off[i] += off[i-1]
	}
	bits, bodyStart, total := geometry(KindCategory, count)
	if total > MaxSize {
		return reason.New(reason.SizeCap, "", 0, "table of %d bytes", total)
	}
	s := newSink(w)
	s.header(KindCategory, maxLabels, bits, count, total, version, key)
	for i := 0; i <= 1<<uint(bits); i++ {
		s.u32(off[i<<uint(maxBits-bits)])
	}
	s.zeros(bodyStart - HeaderLen - 4*((1<<uint(bits))+1))
	merge(inputs, func(k uint64, mask uint32, svc uint8) {
		s.u64(k)
		s.u32(mask)
		s.u8(svc)
		s.zeros(3)
	})
	s.flush()
	return s.err
}
