package spool

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"runtime"
	"testing"

	"github.com/klauspost/compress/zstd"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

func keys(t *testing.T) (priv, pub []byte) {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k.Bytes(), k.PublicKey().Bytes()
}

func pair(t *testing.T) (*Sealer, *Opener) {
	t.Helper()
	priv, pub := keys(t)
	s, err := NewSealer(pub)
	if err != nil {
		t.Fatal(err)
	}
	o, err := NewOpener(priv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close(); o.Close() })
	return s, o
}

func id(b byte) []byte { return bytes.Repeat([]byte{b}, 16) }

func logRow(i int) *telemetryv1.LogRow {
	return &telemetryv1.LogRow{Ts: int64(1_800_000_000 + i), EndpointId: id(1), QnameWire: []byte("\x01a\x07example\x00"),
		Qtype: 1, Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: commonv1.Action_ACTION_BLOCK,
		DecisionStage: commonv1.Stage_STAGE_RULE, DecisionRef: []byte("default")}
}

func rows(n int) []*telemetryv1.LogRow {
	out := make([]*telemetryv1.LogRow, n)
	for i := range out {
		out[i] = logRow(i)
	}
	return out
}

func counterRows() *telemetryv1.CounterRows {
	return &telemetryv1.CounterRows{
		Counters: []*telemetryv1.Counter{
			{EndpointId: id(1), ClientId: id(2), ProfileId: id(3), Protocol: commonv1.Protocol_PROTOCOL_DOT, Action: commonv1.Action_ACTION_BLOCK, Count: 5},
			{EndpointId: id(1), Protocol: commonv1.Protocol_PROTOCOL_UDP, Refusal: telemetryv1.RefusalReason_REFUSAL_REASON_NOT_AUTHORIZED, Count: 2},
		},
		Categories: []*telemetryv1.CategoryCounter{
			{EndpointId: id(1), ProfileId: id(3), Action: commonv1.Action_ACTION_BYPASS, TrafficCat: 7, Count: 4},
		},
	}
}

func TestLogsRoundTrip(t *testing.T) {
	s, o := pair(t)
	in := rows(3)
	b, err := s.SealLogs(42, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.ValidateLogBatch(b); err != nil {
		t.Fatalf("the batch a Sealer writes must pass the hub's door: %v", err)
	}
	l, err := o.OpenLogs(b)
	if err != nil {
		t.Fatal(err)
	}
	if l.Count() != 3 {
		t.Fatalf("count %d", l.Count())
	}
	var first *telemetryv1.LogRow
	n := 0
	for l.Next() {
		if n == 0 {
			first = l.Row()
		} else if l.Row() != first {
			t.Fatal("rows are not decoded into one reused message")
		}
		if !proto.Equal(l.Row(), in[n]) {
			t.Fatalf("row %d differs: %v", n, l.Row())
		}
		n++
	}
	if l.Err() != nil || n != 3 {
		t.Fatalf("read %d rows, err %v", n, l.Err())
	}
}

func TestCountersRoundTrip(t *testing.T) {
	s, o := pair(t)
	in := counterRows()
	b, err := s.SealCounters(7, 1_800_000_000, 300, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.ValidateCountersBatch(b, 1_800_000_000+10); err != nil {
		t.Fatalf("the batch a Sealer writes must pass the hub's door: %v", err)
	}
	c, err := o.OpenCounters(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.Items() != 3 {
		t.Fatalf("items %d", c.Items())
	}
	got := &telemetryv1.CounterRows{}
	for c.Next() {
		if x := c.Counter(); x != nil {
			got.Counters = append(got.Counters, proto.Clone(x).(*telemetryv1.Counter))
		} else {
			got.Categories = append(got.Categories, proto.Clone(c.Category()).(*telemetryv1.CategoryCounter))
		}
	}
	if c.Err() != nil || !proto.Equal(got, in) {
		t.Fatalf("round trip: err %v, got %v", c.Err(), got)
	}
}

func TestRefusalsOfOpen(t *testing.T) {
	s, o := pair(t)
	b, _ := s.SealLogs(42, rows(2))
	otherPriv, _ := keys(t)
	other, err := NewOpener(otherPriv)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(other.Close)

	clone := func() *telemetryv1.LogBatch { return proto.Clone(b).(*telemetryv1.LogBatch) }
	mut := map[string]func(*telemetryv1.LogBatch){
		"batch id":             func(x *telemetryv1.LogBatch) { x.BatchId++ },
		"count (wrong AAD)":    func(x *telemetryv1.LogBatch) { x.Count = 3 },
		"count zero":           func(x *telemetryv1.LogBatch) { x.Count = 0 },
		"count over the cap":   func(x *telemetryv1.LogBatch) { x.Count = MaxItems + 1 },
		"truncated":            func(x *telemetryv1.LogBatch) { x.Sealed = x.Sealed[:len(x.Sealed)-1] },
		"truncated to nothing": func(x *telemetryv1.LogBatch) { x.Sealed = nil },
		"flipped bit":          func(x *telemetryv1.LogBatch) { x.Sealed[len(x.Sealed)/2] ^= 1 },
		"short enc":            func(x *telemetryv1.LogBatch) { x.EphemeralPub = x.EphemeralPub[:31] },
		"another enc": func(x *telemetryv1.LogBatch) {
			x.EphemeralPub = append([]byte(nil), id(9)...)
			x.EphemeralPub = append(x.EphemeralPub, id(9)...)
		},
	}
	for name, f := range mut {
		x := clone()
		f(x)
		if _, err := o.OpenLogs(x); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	if _, err := other.OpenLogs(b); !errors.Is(err, ErrOpen) {
		t.Errorf("wrong key: %v", err)
	}
	if _, err := o.OpenLogs(nil); err == nil {
		t.Error("nil opened")
	}
	// A sealed field over the cap is refused before any work.
	big := clone()
	big.Sealed = make([]byte, wire.MaxSealedLogBatch+1)
	if _, err := o.OpenLogs(big); !errors.Is(err, ErrShape) {
		t.Errorf("sealed over the cap: %v", err)
	}
	// The wrong purpose: a frame sealed for counters does not open as logs, with the same key.
	z := s.enc.EncodeAll([]byte{}, nil)
	enc, sealed, err := s.sealFrame(InfoCounters, logAAD(1, 1), z)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.OpenLogs(&telemetryv1.LogBatch{BatchId: 1, Count: 1, EphemeralPub: enc, Sealed: sealed}); !errors.Is(err, ErrOpen) {
		t.Errorf("wrong info: %v", err)
	}
}

func TestCountersAreBoundToTheirHeader(t *testing.T) {
	s, o := pair(t)
	b, err := s.SealCounters(7, 1_800_000_000, 300, counterRows())
	if err != nil {
		t.Fatal(err)
	}
	for name, f := range map[string]func(*telemetryv1.CountersBatch){
		"batch id": func(x *telemetryv1.CountersBatch) { x.BatchId++ },
		"bucket":   func(x *telemetryv1.CountersBatch) { x.BucketStart += 300 },
		"window":   func(x *telemetryv1.CountersBatch) { x.Window = 1800 },
	} {
		x := proto.Clone(b).(*telemetryv1.CountersBatch)
		f(x)
		if _, err := o.OpenCounters(x); !errors.Is(err, ErrOpen) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, f := range map[string]func(*telemetryv1.CountersBatch){
		"window 0":     func(x *telemetryv1.CountersBatch) { x.Window = 0 },
		"no sealed":    func(x *telemetryv1.CountersBatch) { x.Sealed = nil },
		"over the cap": func(x *telemetryv1.CountersBatch) { x.Sealed = make([]byte, wire.MaxSealedCounters+1) },
	} {
		x := proto.Clone(b).(*telemetryv1.CountersBatch)
		f(x)
		if _, err := o.OpenCounters(x); !errors.Is(err, ErrShape) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := o.OpenCounters(nil); err == nil {
		t.Error("nil opened")
	}
}

// sealPlain seals a plaintext the Sealer's own entry points would not write, as a hostile
// node that holds the public key can.
func sealLogsPlain(t *testing.T, s *Sealer, o *Opener, plain []byte, count uint32) error {
	t.Helper()
	enc, sealed, err := s.seal(InfoLogs, logAAD(1, count), plain)
	if err != nil {
		t.Fatal(err)
	}
	_, err = o.OpenLogs(&telemetryv1.LogBatch{BatchId: 1, Count: count, EphemeralPub: enc, Sealed: sealed})
	return err
}

// rowOfSize is a LogRow that decodes and is exactly n bytes, so the bound of the walk is tested
// with a row it could take and not with zero bytes, which are no message at all.
func rowOfSize(t *testing.T, n int) []byte {
	t.Helper()
	for pad := 0; pad <= n; pad++ {
		b, err := proto.Marshal(&telemetryv1.LogRow{QnameWire: make([]byte, pad)})
		if err != nil {
			t.Fatal(err)
		}
		if len(b) == n {
			return b
		}
		if len(b) > n {
			break
		}
	}
	t.Fatalf("no row of %d bytes", n)
	return nil
}

// badRow is a row whose proto3 string source_country (field 17) is not UTF-8.
func badRow() []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, 17, protowire.BytesType), []byte{0xff, 0xfe})
}

func field(num protowire.Number, v []byte) []byte {
	return protowire.AppendBytes(protowire.AppendTag(nil, num, protowire.BytesType), v)
}

func TestTheWalkRefusals(t *testing.T) {
	s, o := pair(t)
	row, _ := proto.Marshal(logRow(0))
	cases := []struct {
		name  string
		plain []byte
		count uint32
		want  error
	}{
		{"one good row", field(1, row), 1, nil},
		{"a field other than rows", append(field(1, row), field(2, row)...), 1, ErrShape},
		{"rows as a varint", protowire.AppendVarint(protowire.AppendTag(nil, 1, protowire.VarintType), 1), 1, ErrShape},
		{"a row of 2048 bytes", field(1, rowOfSize(t, MaxLogRowBytes)), 1, nil},
		{"a row of 2049 bytes", field(1, rowOfSize(t, MaxLogRowBytes+1)), 1, ErrShape},
		// A row that passes the walk (field 1, under 2048 bytes, the count is right) and does
		// not decode: the batch must not open, so no row of it is ever yielded.
		{"a last row with invalid UTF-8", append(append(field(1, row), field(1, row)...), field(1, badRow())...), 3, ErrShape},
		{"a first row with a bad varint", append(field(1, []byte{0x08, 0x80}), field(1, row)...), 2, ErrShape},
		{"a count above the rows", field(1, row), 2, ErrShape},
		{"a count below the rows", append(field(1, row), field(1, row)...), 1, ErrShape},
		{"a length that runs past the end", append(protowire.AppendTag(nil, 1, protowire.BytesType), 0x7f), 1, ErrShape},
		{"a bad tag", []byte{0x80}, 1, ErrShape},
		{"field number 0", []byte{0x02, 0x00}, 1, ErrShape}, // tag 0x02: field 0, length-delimited
	}
	for _, c := range cases {
		err := sealLogsPlain(t, s, o, c.plain, c.count)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	// 20,000 rows pass the walk and a 20,001st does not, even when each is empty and the header
	// says 20,000, so it is the walk's own bound that refuses it.
	empty := field(1, nil)
	if err := sealLogsPlain(t, s, o, bytes.Repeat(empty, MaxItems), MaxItems); err != nil {
		t.Errorf("20,000 empty rows: %v", err)
	}
	if err := sealLogsPlain(t, s, o, bytes.Repeat(empty, MaxItems+1), MaxItems); !errors.Is(err, ErrShape) {
		t.Errorf("20,001 empty rows: %v", err)
	}
	// Two million empty rows in 4 MB of plaintext: refused by the walk, not by a decoder.
	if err := sealLogsPlain(t, s, o, bytes.Repeat(empty, 2_000_000), MaxItems); !errors.Is(err, ErrShape) {
		t.Errorf("2,000,000 empty rows: %v", err)
	}
}

func TestAZstdBombIsRefused(t *testing.T) {
	s, o := pair(t)
	for _, n := range []int{MaxPlaintext + 1, 32 << 20} {
		enc, sealed, err := s.seal(InfoLogs, logAAD(1, 1), make([]byte, n))
		if err != nil {
			t.Fatal(err)
		}
		if len(sealed) > 1<<16 {
			t.Fatalf("the bomb is %d bytes: it is not one", len(sealed))
		}
		if _, err := o.OpenLogs(&telemetryv1.LogBatch{BatchId: 1, Count: 1, EphemeralPub: enc, Sealed: sealed}); !errors.Is(err, ErrFrame) {
			t.Errorf("%d bytes of plaintext: %v", n, err)
		}
	}
}

func TestACorruptFrameIsRefused(t *testing.T) {
	s, o := pair(t)
	good := s.enc.EncodeAll(field(1, nil), nil)
	for name, z := range map[string][]byte{
		"not a frame":    []byte("this is not zstd"),
		"empty":          nil,
		"truncated":      good[:len(good)-2],
		"a bad checksum": append(append([]byte(nil), good[:len(good)-1]...), good[len(good)-1]^0xff),
	} {
		enc, sealed, err := s.sealFrame(InfoLogs, logAAD(1, 1), z)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := o.OpenLogs(&telemetryv1.LogBatch{BatchId: 1, Count: 1, EphemeralPub: enc, Sealed: sealed}); err == nil {
			t.Errorf("%s: opened", name)
		}
	}
	// A frame whose window is past the opener's bound is refused by the library before a
	// history is allocated.
	w, _ := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(64<<20))
	defer w.Close()
	enc, sealed, _ := s.sealFrame(InfoLogs, logAAD(1, 1), w.EncodeAll(append(bytes.Repeat([]byte{7}, 1<<20), field(1, nil)...), nil))
	if _, err := o.OpenLogs(&telemetryv1.LogBatch{BatchId: 1, Count: 1, EphemeralPub: enc, Sealed: sealed}); err == nil {
		t.Error("a frame with a 64 MiB window opened")
	}
}

func TestSealerBounds(t *testing.T) {
	s, _ := pair(t)
	if _, err := s.SealLogs(1, nil); !errors.Is(err, ErrTooLarge) {
		t.Errorf("no rows: %v", err)
	}
	if _, err := s.SealLogs(1, rows(MaxItems+1)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("rows over the cap: %v", err)
	}
	fat := logRow(0)
	fat.QnameWire = make([]byte, MaxLogRowBytes)
	if _, err := s.SealLogs(1, []*telemetryv1.LogRow{fat}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a row over its size: %v", err)
	}
	if _, err := s.SealLogs(1, []*telemetryv1.LogRow{nil}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a nil row: %v", err)
	}
	// Repetitive rows whose plaintext is over MaxPlaintext and whose sealed form is far under its
	// cap: the Opener would refuse them, so the Sealer must not write them.
	var rep []*telemetryv1.LogRow
	for i := 0; i < 3000; i++ {
		r := logRow(0)
		r.CnameChain = [][]byte{bytes.Repeat([]byte{'a'}, 1900)}
		rep = append(rep, r)
	}
	if _, err := s.SealLogs(1, rep); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a plaintext over MaxPlaintext: %v", err)
	}
	// Incompressible rows past the sealed cap: 1,200 rows of 1,900 random bytes.
	var big []*telemetryv1.LogRow
	for i := 0; i < 1200; i++ {
		r := logRow(i)
		r.CnameChain = [][]byte{make([]byte, 1900)}
		rand.Read(r.CnameChain[0])
		big = append(big, r)
	}
	if _, err := s.SealLogs(1, big); !errors.Is(err, ErrTooLarge) {
		t.Errorf("a sealed batch over its cap: %v", err)
	}
	for name, f := range map[string]func(*telemetryv1.CounterRows){
		"a duplicate key": func(r *telemetryv1.CounterRows) { r.Counters = append(r.Counters, r.Counters[0]) },
		"a zero count":    func(r *telemetryv1.CounterRows) { r.Counters[0].Count = 0 },
	} {
		r := counterRows()
		f(r)
		if _, err := s.SealCounters(1, 1_800_000_000, 300, r); !errors.Is(err, ErrShape) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.SealCounters(1, 1_800_000_100, 300, counterRows()); !errors.Is(err, ErrShape) {
		t.Errorf("a bucket off the window: %v", err)
	}
	if _, err := s.SealCounters(1, 1_800_000_000, 600, counterRows()); !errors.Is(err, ErrShape) {
		t.Errorf("a window of 600: %v", err)
	}
	if _, err := s.SealCounters(1, 1_800_000_000, 300, &telemetryv1.CounterRows{}); !errors.Is(err, ErrTooLarge) {
		t.Errorf("no items: %v", err)
	}
}

// What a hostile node does with the counters walk: items over 128 bytes, a field that is not
// an item, a key twice, an item that the rules of wire refuse. Each stops the batch.
func TestCountersWalkAndRules(t *testing.T) {
	s, o := pair(t)
	open := func(plain []byte) error {
		enc, sealed, err := s.seal(InfoCounters, counterAAD(1, 1_800_000_000, 300), plain)
		if err != nil {
			t.Fatal(err)
		}
		_, err = o.OpenCounters(&telemetryv1.CountersBatch{BatchId: 1, BucketStart: 1_800_000_000, Window: 300, EphemeralPub: enc, Sealed: sealed})
		return err
	}
	good, _ := proto.Marshal(&telemetryv1.Counter{EndpointId: id(1), Protocol: commonv1.Protocol_PROTOCOL_UDP, Action: commonv1.Action_ACTION_BLOCK, Count: 1})
	noAction, _ := proto.Marshal(&telemetryv1.Counter{EndpointId: id(1), Protocol: commonv1.Protocol_PROTOCOL_UDP, Count: 1})
	cat, _ := proto.Marshal(&telemetryv1.CategoryCounter{EndpointId: id(1), Action: commonv1.Action_ACTION_BLOCK, TrafficCat: 3, Count: 1})
	for name, c := range map[string]struct {
		plain []byte
		ok    bool
	}{
		"a counter and a category":                  {append(field(1, good), field(2, cat)...), true},
		"an item over 128 bytes":                    {field(1, make([]byte, MaxCounterItemBytes+1)), false},
		"a field 3":                                 {field(3, good), false},
		"the same counter twice":                    {append(field(1, good), field(1, good)...), false},
		"a counter with neither action nor refusal": {field(1, noAction), false},
		"an item that does not decode":              {field(1, []byte{0x08}), false},
		"20,001 items":                              {bytes.Repeat(field(1, nil), MaxItems+1), false},
	} {
		err := open(c.plain)
		if c.ok != (err == nil) {
			t.Errorf("%s: %v", name, err)
		}
		if !c.ok && err != nil && !errors.Is(err, ErrShape) {
			t.Errorf("%s: %v is not ErrShape", name, err)
		}
	}
}

func TestNoGoroutineIsStarted(t *testing.T) {
	runtime.GC()
	before := runtime.NumGoroutine()
	s, o := pair(t)
	for i := 0; i < 20; i++ {
		b, err := s.SealLogs(uint64(i), rows(5))
		if err != nil {
			t.Fatal(err)
		}
		l, err := o.OpenLogs(b)
		if err != nil {
			t.Fatal(err)
		}
		for l.Next() {
		}
		cb, err := s.SealCounters(uint64(i), 1_800_000_000, 300, counterRows())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := o.OpenCounters(cb); err != nil {
			t.Fatal(err)
		}
	}
	if after := runtime.NumGoroutine(); after > before {
		t.Errorf("goroutines %d before, %d after: the package must start none", before, after)
	}
}

func TestKeysAreChecked(t *testing.T) {
	if _, err := NewSealer(make([]byte, 31)); !errors.Is(err, ErrKey) {
		t.Error("a short public key")
	}
	if _, err := NewOpener(make([]byte, 33)); !errors.Is(err, ErrKey) {
		t.Error("a long private key")
	}
	priv, pub := keys(t)
	got, err := PublicKey(priv)
	if err != nil || !bytes.Equal(got, pub) {
		t.Errorf("PublicKey: %x, %v", got, err)
	}
	if _, err := PublicKey(nil); !errors.Is(err, ErrKey) {
		t.Error("PublicKey of nothing")
	}
}

// Each batch uses a fresh ephemeral key, so two batches of the same rows differ.
func TestBatchesDiffer(t *testing.T) {
	s, _ := pair(t)
	a, _ := s.SealLogs(1, rows(1))
	b, _ := s.SealLogs(1, rows(1))
	if bytes.Equal(a.EphemeralPub, b.EphemeralPub) || bytes.Equal(a.Sealed, b.Sealed) {
		t.Error("two seals of one batch are identical")
	}
}
