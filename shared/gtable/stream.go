package gtable

import (
	"container/heap"
	"io"
	"math"

	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// The streaming writers exist because Builder holds a record for every name it is given:
// New Domains alone is tens of millions of entries, and the worker has a few hundred MiB
// (p6-catalog 0 finding 4, 6.4). They take keys that are already hashed and sorted, hold
// at most the offsets array, and write exactly the bytes Builder.Build writes for the same
// input (the tests compare them on random inputs). Neither reads a name, so neither can
// check that a key is a hash of a name of at most maxLabels labels: that stays the
// caller's, as it is for a Table that Open accepts.

// chunk is how many bytes the writers hand to the destination at once.
const chunk = 1 << 16

// sink buffers little-endian values for an io.Writer and keeps the first error, so the
// callers below read as straight-line code.
type sink struct {
	w   io.Writer
	buf []byte
	err error
}

func newSink(w io.Writer) *sink { return &sink{w: w, buf: make([]byte, 0, chunk)} }

// room flushes when n more bytes would not fit.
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

// header writes the 64 header bytes.
func (s *sink) header(k Kind, maxLabels, bits, count, total int, version uint64, key [16]byte) {
	var h [HeaderLen]byte
	putHeader(h[:], k, maxLabels, bits, count, total, version, key)
	s.raw(h[:])
}

// WriteKeys writes a table of kind KindFilter or KindNoRedirect from keys that are
// already hashed: ascending, no key twice, each the SuffixKey or ExactKey of a name hashed
// with key. maxLabels is the label count of the deepest name behind the keys. Memory is
// the caller's slice; nothing else grows with it. The bytes are those of Builder.Build for
// the same names.
//
// Nothing is written when the input is refused.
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
	// offsets[i] is the first entry of bucket i and offsets[2^bits] the count: the same
	// walk as Build, produced one value at a time because the keys are sorted.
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

// CategoryInput is one source of a category table: the keys of a built filter table that
// all get Mask, or service keys that all get SvcCat. Exactly one of Filter and Keys is
// set.
type CategoryInput struct {
	// Filter is an opened table of kind KindFilter. Its keys come out of it in order, so a
	// table on disk is merged without being read into memory.
	Filter *Table
	// Mask is the native filter category bitmask each key of Filter adds.
	Mask uint32
	// Keys are service keys: ascending, no key twice. MaxLabels is the deepest name behind
	// them.
	Keys      []uint64
	MaxLabels int
	// SvcCat is the service category, 101 to 112, each key of Keys gets.
	SvcCat uint8
}

// cursor walks one input in key order.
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

// load puts the entry at c.i in key, or reports that the input is over.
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

// merge calls yield for each distinct key of the inputs in ascending order with the mask
// OR-ed over the inputs that hold it and the lowest service category among them, the
// merge Builder does for KindCategory.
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

// WriteCategories writes a KindCategory table that merges the inputs: a key's mask is the
// OR of the masks of the filter tables that hold it, and its service category the lowest
// one among the service inputs that hold it, as Builder.Build merges entries. It reads
// the inputs twice. The first pass counts the entries and the bucket offsets, the second
// writes, so what it holds is the offsets array and nothing that grows with the entries.
// The bytes are those of Builder.Build for the same names.
//
// Nothing is written when the input is refused.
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
				// A filter table of another version or key holds keys of other hashes: merged,
				// they would be names that no lookup of this catalog finds.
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
	// The entry count is not known before the merge, but it is at most upper, so the offsets
	// of upper's bucket bits are an upper bound the count folds down from: the offsets of
	// fewer bits are every (2^d)-th of the offsets of more bits.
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
