package wire

import (
	"crypto/sha256"
	"fmt"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

type Reason = reason.Code

const (
	ReasonBadMagic           = reason.BadMagic
	ReasonUnsupportedMajor   = reason.UnsupportedMajor
	ReasonLengthMismatch     = reason.LengthMismatch
	ReasonBadDirectory       = reason.BadDirectory
	ReasonMissingSection     = reason.MissingSection
	ReasonBadSection         = reason.BadSection
	ReasonIndexRange         = reason.IndexRange
	ReasonUnsorted           = reason.Unsorted
	ReasonBadEnum            = reason.BadEnum
	ReasonBadName            = reason.BadName
	ReasonHashMismatch       = reason.HashMismatch
	ReasonSizeCap            = reason.SizeCap
	ReasonPanic              = reason.Panic
	ReasonUnsupportedSection = reason.UnsupportedSection
)

const (
	MaxEntrySize     = 16 << 20
	MaxProfileBlob   = 64 << 20
	MaxBlockPageBlob = 2 << 20

	MaxTableBlob = 512 << 20

	MaxCatalogRewrites = 2000

	MaxCatalogTables = 1024
	MaxCatalogRef    = 2 << 20
	MaxEnvelope      = 4 << 20
)

func ZeroHash() [32]byte { return [32]byte{} }

func EntryHash(prev [32]byte, stored []byte) [32]byte {
	h := sha256.New()
	h.Write(prev[:])
	h.Write(stored)
	var out [32]byte
	h.Sum(out[:0])
	return out
}

func MarshalEntry(e *policyv1.ConfigEntry) ([]byte, error) {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(e)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxEntrySize {
		return nil, reason.New(reason.SizeCap, "entry", 0, "%d bytes", len(b))
	}
	return b, nil
}

func DecodeEntry(b []byte) (e *policyv1.ConfigEntry, err error) {
	defer func() {
		if r := recover(); r != nil {
			e, err = nil, reason.New(reason.Panic, "entry", 0, "decoder panic")
		}
	}()
	if len(b) > MaxEntrySize {
		return nil, reason.New(reason.SizeCap, "entry", 0, "%d bytes exceeds %d", len(b), MaxEntrySize)
	}
	e = &policyv1.ConfigEntry{}
	if err := proto.Unmarshal(b, e); err != nil {
		return nil, reason.New(reason.BadSection, "entry", 0, "not a ConfigEntry: %v", err)
	}
	if err := ValidateEntry(e); err != nil {
		return nil, err
	}
	return e, nil
}

func bad(c reason.Code, where, format string, args ...any) error {
	return reason.New(c, where, 0, "%s", fmt.Sprintf(format, args...))
}

func lenIs(where, field string, b []byte, n int) error {
	if len(b) != n {
		return bad(reason.BadSection, where, "%s is %d bytes, want %d", field, len(b), n)
	}
	return nil
}
