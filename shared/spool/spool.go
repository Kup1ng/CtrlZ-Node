// Package spool seals the telemetry a node writes to its disk and opens it at the hub
// (p5-analytics 3.2 item 8, 4.4, 5.2). A spool file is a LogBatch or a CountersBatch whose
// payload is sealed to the hub's spool key, so a seized node holds no query history and no
// per-Endpoint category in clear (R16).
//
// The scheme is HPKE (RFC 9180) with DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and
// AES-256-GCM, single context. The plaintext is the zstd frame of a marshalled LogRows or
// CounterRows. The associated data binds the ciphertext to the header it travels in: the
// batch id and the count of a log batch, the batch id, the bucket and the window of a
// counters batch, all big endian. So a file renamed, or a header edited, does not open.
//
// What the opener refuses before it decodes anything is in walk.go. The package starts no
// goroutine and keeps no package state: the zstd encoder and decoder belong to the Sealer
// and the Opener the caller holds, with one-way concurrency, so a batch is decoded in the
// caller's goroutine and never allocates past MaxPlaintext.
package spool

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/klauspost/compress/zstd"
	"google.golang.org/protobuf/proto"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// Limits of a sealed batch (D31, p5-analytics 3.2 item 8).
const (
	// InfoLogs and InfoCounters are the HPKE info strings: a log batch does not open as a
	// counters batch even under the same key.
	InfoLogs     = "ctrlz-logbatch-v1"
	InfoCounters = "ctrlz-counters-v1"

	// MaxLogRowBytes bounds one encoded LogRow in the plaintext, and MaxCounterItemBytes one
	// Counter or CategoryCounter. The walk refuses a longer one before it decodes it.
	MaxLogRowBytes      = 2048
	MaxCounterItemBytes = 128
	// MaxItems bounds the rows of a log batch and the items of a counters batch.
	MaxItems = 20_000
	// MaxPlaintext bounds the decompressed plaintext, so a zstd bomb costs the hub 4 MiB at
	// most. 20,000 rows of the largest size would be 40 MB, but a node cuts a batch at 1 MiB
	// of encoded rows (4.4), and so no honest batch comes near this.
	MaxPlaintext = 4 << 20

	keyBytes = 32 // X25519
	// zstdWindow is the window the Sealer writes with. It is far below MaxPlaintext, and the
	// Opener refuses a frame that asks for more.
	zstdWindow = 1 << 20
)

// The failures of Open, for errors.Is. The text of one never holds a byte of the batch.
var (
	// ErrOpen is a ciphertext that does not open: the wrong key, the wrong header (AAD), the
	// wrong info, or damaged bytes.
	ErrOpen = errors.New("spool: the batch does not open")
	// ErrFrame is a zstd frame that is damaged or whose output would pass MaxPlaintext.
	ErrFrame = errors.New("spool: the compressed frame is bad or too large")
	// ErrShape is a plaintext the walk refuses: a field other than the repeated ones, a row
	// or item over its size, too many of them, a count that differs from the header, a
	// counter item that does not decode or fails the rules of wire.CounterRowsCheck.
	ErrShape = errors.New("spool: the plaintext has a shape the contract does not allow")
	// ErrKey is a key of the wrong length or kind.
	ErrKey = errors.New("spool: not an X25519 key")
	// ErrTooLarge is what a Sealer returns for a batch past the bounds it would seal.
	ErrTooLarge = errors.New("spool: the batch is over its bounds")
)

func kdf() hpke.KDF   { return hpke.HKDFSHA256() }
func aead() hpke.AEAD { return hpke.AES256GCM() }

func logAAD(batchID uint64, count uint32) []byte {
	b := make([]byte, 0, 12)
	b = binary.BigEndian.AppendUint64(b, batchID)
	return binary.BigEndian.AppendUint32(b, count)
}

func counterAAD(batchID uint64, bucketStart int64, window uint32) []byte {
	b := make([]byte, 0, 20)
	b = binary.BigEndian.AppendUint64(b, batchID)
	b = binary.BigEndian.AppendUint64(b, uint64(bucketStart))
	return binary.BigEndian.AppendUint32(b, window)
}

// Sealer seals batches to one hub public key. It holds a zstd encoder, so one Sealer is for
// one caller at a time in practice (a second call waits for the first), and Close releases
// the encoder.
type Sealer struct {
	pk  hpke.PublicKey
	enc *zstd.Encoder
}

// NewSealer takes the raw 32-byte X25519 public key of NodeConfig.spool_public_key.
func NewSealer(spoolPublicKey []byte) (*Sealer, error) {
	if len(spoolPublicKey) != keyBytes {
		return nil, ErrKey
	}
	pub, err := ecdh.X25519().NewPublicKey(spoolPublicKey)
	if err != nil {
		return nil, ErrKey
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, ErrKey
	}
	// Concurrency 1 keeps EncodeAll in the caller's goroutine. The window is small and fixed so
	// the frame the Opener will accept is the frame this writes.
	enc, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1), zstd.WithWindowSize(zstdWindow))
	if err != nil {
		return nil, err
	}
	return &Sealer{pk: pk, enc: enc}, nil
}

// Close releases the encoder.
func (s *Sealer) Close() error { return s.enc.Close() }

// seal compresses plain, then seals it under info and aad. It is the one place a batch gets
// its bytes, and the tests call it to build the batches an honest node never writes.
func (s *Sealer) seal(info string, aad, plain []byte) (enc, sealed []byte, err error) {
	return s.sealFrame(info, aad, s.enc.EncodeAll(plain, nil))
}

// sealFrame seals bytes that are already a zstd frame, or that a test wants the opener to
// take for one.
func (s *Sealer) sealFrame(info string, aad, z []byte) (enc, sealed []byte, err error) {
	enc, snd, err := hpke.NewSender(s.pk, kdf(), aead(), []byte(info))
	if err != nil {
		return nil, nil, fmt.Errorf("spool: %w", err)
	}
	sealed, err = snd.Seal(aad, z)
	if err != nil {
		return nil, nil, fmt.Errorf("spool: %w", err)
	}
	return enc, sealed, nil
}

// SealLogs seals rows into a LogBatch with the given batch id. A row over MaxLogRowBytes,
// more than MaxItems rows, no rows, a plaintext over MaxPlaintext, or a sealed result over
// wire.MaxSealedLogBatch is ErrTooLarge. Nothing here judges a row's content: the node's recorder built it, and the hub
// judges it with wire.ValidateLogRow after it opens the batch.
func (s *Sealer) SealLogs(batchID uint64, rows []*telemetryv1.LogRow) (*telemetryv1.LogBatch, error) {
	if len(rows) == 0 || len(rows) > MaxItems {
		return nil, fmt.Errorf("%w: %d rows", ErrTooLarge, len(rows))
	}
	plain, err := marshalRows(rows, MaxLogRowBytes)
	if err != nil {
		return nil, err
	}
	// The Opener refuses a plaintext over MaxPlaintext, and 20,000 rows of 2,048 bytes are
	// 40 MB that repetitive rows compress far below the sealed cap. Without this check a
	// batch would be sealed, acked as durable and then dropped whole at open time.
	if len(plain) > MaxPlaintext {
		return nil, fmt.Errorf("%w: %d bytes of plaintext, at most %d", ErrTooLarge, len(plain), MaxPlaintext)
	}
	count := uint32(len(rows))
	enc, sealed, err := s.seal(InfoLogs, logAAD(batchID, count), plain)
	if err != nil {
		return nil, err
	}
	if len(sealed) > wire.MaxSealedLogBatch {
		return nil, fmt.Errorf("%w: sealed batch of %d bytes", ErrTooLarge, len(sealed))
	}
	return &telemetryv1.LogBatch{BatchId: batchID, Count: count, EphemeralPub: enc, Sealed: sealed}, nil
}

// SealCounters seals rows into a CountersBatch for one window. window is 300 or 1800 and
// bucket_start a multiple of it; the items are checked as wire.ValidateCounterRows does, so a
// node never writes a file its hub would refuse.
func (s *Sealer) SealCounters(batchID uint64, bucketStart int64, window uint32, rows *telemetryv1.CounterRows) (*telemetryv1.CountersBatch, error) {
	if rows == nil || len(rows.Counters)+len(rows.Categories) == 0 {
		return nil, fmt.Errorf("%w: no items", ErrTooLarge)
	}
	if err := wire.ValidateCounterRows(rows, window); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrShape, err)
	}
	if bucketStart < 0 || bucketStart%int64(window) != 0 {
		return nil, fmt.Errorf("%w: bucket_start %d is not a multiple of %d", ErrShape, bucketStart, window)
	}
	plain, err := proto.MarshalOptions{Deterministic: true}.Marshal(rows)
	if err != nil {
		return nil, err
	}
	if err := checkItemSizes(rows); err != nil {
		return nil, err
	}
	enc, sealed, err := s.seal(InfoCounters, counterAAD(batchID, bucketStart, window), plain)
	if err != nil {
		return nil, err
	}
	if len(sealed) > wire.MaxSealedCounters {
		return nil, fmt.Errorf("%w: sealed batch of %d bytes", ErrTooLarge, len(sealed))
	}
	return &telemetryv1.CountersBatch{BatchId: batchID, BucketStart: bucketStart, EphemeralPub: enc, Sealed: sealed, Window: window}, nil
}

// Opener opens batches sealed to one hub key. Like the Sealer it holds a zstd decoder.
type Opener struct {
	sk  hpke.PrivateKey
	dec *zstd.Decoder
}

// NewOpener takes the raw 32-byte X25519 private key.
func NewOpener(spoolPrivateKey []byte) (*Opener, error) {
	if len(spoolPrivateKey) != keyBytes {
		return nil, ErrKey
	}
	priv, err := ecdh.X25519().NewPrivateKey(spoolPrivateKey)
	if err != nil {
		return nil, ErrKey
	}
	sk, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, ErrKey
	}
	// Concurrency 1 decodes in the caller's goroutine. The memory bound is the size of the
	// output, and the window bound keeps a frame from asking for a history the batch cannot
	// have: together they are the 4 MiB of MaxPlaintext.
	dec, err := zstd.NewReader(nil, zstd.WithDecoderConcurrency(1), zstd.WithDecoderMaxMemory(MaxPlaintext), zstd.WithDecoderMaxWindow(MaxPlaintext))
	if err != nil {
		return nil, err
	}
	return &Opener{sk: sk, dec: dec}, nil
}

// PublicKey returns the raw public key of a raw private key, the value the hub puts in
// NodeConfig.spool_public_key.
func PublicKey(spoolPrivateKey []byte) ([]byte, error) {
	if len(spoolPrivateKey) != keyBytes {
		return nil, ErrKey
	}
	priv, err := ecdh.X25519().NewPrivateKey(spoolPrivateKey)
	if err != nil {
		return nil, ErrKey
	}
	return priv.PublicKey().Bytes(), nil
}

// Close releases the decoder.
func (o *Opener) Close() { o.dec.Close() }

// open decrypts, decompresses and returns the plaintext.
func (o *Opener) open(info string, aad, encKey, sealed []byte) ([]byte, error) {
	rcv, err := hpke.NewRecipient(encKey, o.sk, kdf(), aead(), []byte(info))
	if err != nil {
		return nil, ErrOpen
	}
	z, err := rcv.Open(aad, sealed)
	if err != nil {
		return nil, ErrOpen
	}
	plain, err := o.dec.DecodeAll(z, nil)
	if err != nil || len(plain) > MaxPlaintext {
		return nil, ErrFrame
	}
	return plain, nil
}
