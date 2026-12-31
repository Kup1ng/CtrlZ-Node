package spool

import (
	"fmt"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// walk reads the top level of a plaintext without decoding any item: every field must be a
// length-delimited one whose number is in maxItem (the largest size of an item of that field,
// 0 for a number that is not allowed), no item may be longer than that, and there may be at
// most MaxItems items in all. So a hostile plaintext of two million empty items, or of one
// field the contract does not have, is refused by this loop and never reaches a decoder, and
// what a later decode allocates is one item. It returns the number of items of each field.
//
// The plaintext is already bounded by MaxPlaintext, so this loop is at most 4 MiB of tags.
func walk(plain []byte, maxItem map[protowire.Number]int) (map[protowire.Number]int, error) {
	counts := make(map[protowire.Number]int, len(maxItem))
	total := 0
	for b := plain; len(b) > 0; {
		num, typ, n := protowire.ConsumeTag(b)
		if n < 0 {
			return nil, fmt.Errorf("%w: a bad tag", ErrShape)
		}
		limit := maxItem[num]
		if limit == 0 || typ != protowire.BytesType {
			return nil, fmt.Errorf("%w: field %d of wire type %d", ErrShape, num, typ)
		}
		v, m := protowire.ConsumeBytes(b[n:])
		if m < 0 {
			return nil, fmt.Errorf("%w: a field runs past the end", ErrShape)
		}
		if len(v) > limit {
			return nil, fmt.Errorf("%w: an item of %d bytes, at most %d", ErrShape, len(v), limit)
		}
		if total++; total > MaxItems {
			return nil, fmt.Errorf("%w: more than %d items", ErrShape, MaxItems)
		}
		counts[num]++
		b = b[n+m:]
	}
	return counts, nil
}

// next returns the next item of an already walked plaintext and the number of its field,
// and the rest. The walk checked every tag, so a failure here cannot happen to a plaintext
// that passed it; a caller that gets one stops.
func next(plain []byte) (item []byte, num protowire.Number, rest []byte, ok bool) {
	num, _, n := protowire.ConsumeTag(plain)
	if n < 0 {
		return nil, 0, nil, false
	}
	v, m := protowire.ConsumeBytes(plain[n:])
	if m < 0 {
		return nil, 0, nil, false
	}
	return v, num, plain[n+m:], true
}

// marshalRows is LogRows with each row held to max bytes, written by hand so the rows are
// never copied into one message first.
func marshalRows(rows []*telemetryv1.LogRow, max int) ([]byte, error) {
	var out []byte
	opts := proto.MarshalOptions{Deterministic: true}
	for i, r := range rows {
		if r == nil {
			return nil, fmt.Errorf("%w: row %d is nil", ErrTooLarge, i)
		}
		b, err := opts.Marshal(r)
		if err != nil {
			return nil, err
		}
		if len(b) > max {
			return nil, fmt.Errorf("%w: row %d is %d bytes, at most %d", ErrTooLarge, i, len(b), max)
		}
		out = protowire.AppendTag(out, 1, protowire.BytesType)
		out = protowire.AppendBytes(out, b)
	}
	return out, nil
}

// checkItemSizes holds the items a Sealer writes to the size the walk accepts, so the file
// it writes is one the hub opens.
func checkItemSizes(rows *telemetryv1.CounterRows) error {
	for _, c := range rows.Counters {
		if n := proto.Size(c); n > MaxCounterItemBytes {
			return fmt.Errorf("%w: a counter of %d bytes", ErrTooLarge, n)
		}
	}
	for _, c := range rows.Categories {
		if n := proto.Size(c); n > MaxCounterItemBytes {
			return fmt.Errorf("%w: a category counter of %d bytes", ErrTooLarge, n)
		}
	}
	return nil
}

// Logs is an opened log batch: its plaintext, and a cursor over it that decodes one row at
// a time into one message. Row is valid until the next call of Next.
type Logs struct {
	plain []byte
	count int
	row   telemetryv1.LogRow
	err   error
}

// OpenLogs opens a LogBatch. The header (batch_id, count) is part of what the ciphertext is
// bound to, and the count must also be what the plaintext holds, so a node cannot understate
// the rows its budget was charged for. wire.ValidateLogBatch is the caller's business, as
// the hub runs it before anything else.
func (o *Opener) OpenLogs(b *telemetryv1.LogBatch) (*Logs, error) {
	if b == nil || b.Count == 0 || b.Count > MaxItems || len(b.Sealed) > wire.MaxSealedLogBatch {
		return nil, fmt.Errorf("%w: the log batch header", ErrShape)
	}
	plain, err := o.open(InfoLogs, logAAD(b.BatchId, b.Count), b.EphemeralPub, b.Sealed)
	if err != nil {
		return nil, err
	}
	counts, err := walk(plain, map[protowire.Number]int{1: MaxLogRowBytes})
	if err != nil {
		return nil, err
	}
	if counts[1] != int(b.Count) {
		return nil, fmt.Errorf("%w: the batch says %d rows and holds %d", ErrShape, b.Count, counts[1])
	}
	// One pass that decodes every row, as OpenCounters does, so that Next cannot fail part-way:
	// a batch that does not open is dropped whole, and a caller that has been given the first
	// rows of a batch whose last row is malformed has charged for rows that must not count.
	// It reuses one row message, so it costs time and no memory.
	var row telemetryv1.LogRow
	for rest := plain; len(rest) > 0; {
		item, _, r, ok := next(rest)
		if !ok || proto.Unmarshal(item, &row) != nil {
			return nil, fmt.Errorf("%w: a row does not decode", ErrShape)
		}
		rest = r
	}
	return &Logs{plain: plain, count: counts[1]}, nil
}

// Count is the number of rows in the batch.
func (l *Logs) Count() int { return l.count }

// Next decodes the next row. It returns false at the end and when a row does not decode, and
// Err tells the two apart.
func (l *Logs) Next() bool {
	if l.err != nil || len(l.plain) == 0 {
		return false
	}
	item, _, rest, ok := next(l.plain)
	if !ok || proto.Unmarshal(item, &l.row) != nil {
		l.err = fmt.Errorf("%w: a row does not decode", ErrShape)
		return false
	}
	l.plain = rest
	return true
}

// Row is the current row. The message is reused by the next call of Next.
func (l *Logs) Row() *telemetryv1.LogRow { return &l.row }

// Err is the error that stopped Next, or nil at the end of the batch.
func (l *Logs) Err() error { return l.err }

// Counters is an opened counters batch.
type Counters struct {
	plain []byte
	items int
	c     telemetryv1.Counter
	g     telemetryv1.CategoryCounter
	isG   bool
	err   error
}

// OpenCounters opens a sealed CountersBatch and judges all of it before it yields an item:
// the walk of the top level, then one pass that decodes every item into one reused message
// and runs it through wire.CounterRowsCheck (the rules of wire.ValidateCounterRows: bounded
// fields, counts that cannot wrap a sum, no two items with one key). The check holds the
// set of keys and nothing else, so an opened batch costs its plaintext, one item and the
// keys. Next then yields the items in a second pass.
func (o *Opener) OpenCounters(b *telemetryv1.CountersBatch) (*Counters, error) {
	if b == nil || len(b.Sealed) == 0 || len(b.Sealed) > wire.MaxSealedCounters {
		return nil, fmt.Errorf("%w: the counters batch header", ErrShape)
	}
	if b.Window != wire.CounterWindowShort && b.Window != wire.CounterWindowLong {
		return nil, fmt.Errorf("%w: window %d", ErrShape, b.Window)
	}
	plain, err := o.open(InfoCounters, counterAAD(b.BatchId, b.BucketStart, b.Window), b.EphemeralPub, b.Sealed)
	if err != nil {
		return nil, err
	}
	counts, err := walk(plain, map[protowire.Number]int{1: MaxCounterItemBytes, 2: MaxCounterItemBytes})
	if err != nil {
		return nil, err
	}
	check, err := wire.NewCounterRowsCheck(b.Window)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrShape, err)
	}
	var c telemetryv1.Counter
	var g telemetryv1.CategoryCounter
	for rest := plain; len(rest) > 0; {
		item, num, r, ok := next(rest)
		if !ok {
			return nil, fmt.Errorf("%w: an item does not read", ErrShape)
		}
		rest = r
		if num == 1 {
			if err := proto.Unmarshal(item, &c); err != nil {
				return nil, fmt.Errorf("%w: a counter does not decode", ErrShape)
			}
			err = check.Counter(&c)
		} else {
			if err := proto.Unmarshal(item, &g); err != nil {
				return nil, fmt.Errorf("%w: a category counter does not decode", ErrShape)
			}
			err = check.Category(&g)
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrShape, err)
		}
	}
	return &Counters{plain: plain, items: counts[1] + counts[2]}, nil
}

// Items is the number of items in the batch.
func (c *Counters) Items() int { return c.items }

// Next moves to the next item. Counter or Category, whichever the item is, is then non-nil.
func (c *Counters) Next() bool {
	if c.err != nil || len(c.plain) == 0 {
		return false
	}
	item, num, rest, ok := next(c.plain)
	if !ok {
		c.err = fmt.Errorf("%w: an item does not read", ErrShape)
		return false
	}
	c.isG = num == 2
	var err error
	if c.isG {
		err = proto.Unmarshal(item, &c.g)
	} else {
		err = proto.Unmarshal(item, &c.c)
	}
	if err != nil {
		c.err = fmt.Errorf("%w: an item does not decode", ErrShape)
		return false
	}
	c.plain = rest
	return true
}

// Counter is the current item when it is a Counter, else nil. It is reused by Next.
func (c *Counters) Counter() *telemetryv1.Counter {
	if c.isG {
		return nil
	}
	return &c.c
}

// Category is the current item when it is a CategoryCounter, else nil. It is reused by Next.
func (c *Counters) Category() *telemetryv1.CategoryCounter {
	if !c.isG {
		return nil
	}
	return &c.g
}

// Err is the error that stopped Next, or nil at the end of the batch.
func (c *Counters) Err() error { return c.err }
