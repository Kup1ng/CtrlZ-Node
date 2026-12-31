package cookie

import (
	"crypto/rand"
	"fmt"
	"log/slog"
)

// redacted is what every formatting and encoding path prints for a secret.
const redacted = "[REDACTED]"

// secretKey is one cookie secret. The Jar does not hold the bytes as an array
// because fmt prints an unexported field by reflection, where no method of its
// type is called: %v of a Jar would print the key. A pointer is not enough either:
// for a verb a pointer does not take (%s, %q) fmt follows a pointer to an array or
// a slice and prints what it points at. A func value prints as an address under
// every verb, so the bytes sit behind one (p4n-W6-r1-10).
//
// The methods cover the other paths, where a key is printed, logged or encoded
// directly. The zero value holds no key.
type secretKey struct {
	bytes func() *[32]byte
}

// newSecretKey reads a random key straight into the memory wipe zeroes, so no
// copy of it is left on the way.
func newSecretKey() (secretKey, error) {
	b := new([32]byte)
	if _, err := rand.Read(b[:]); err != nil {
		return secretKey{}, err
	}
	return secretKey{bytes: func() *[32]byte { return b }}, nil
}

// wipe zeroes the bytes in place: dropping the reference alone would leave them
// in memory until the collector reuses it.
func (k secretKey) wipe() {
	if k.bytes != nil {
		clear(k.bytes()[:])
	}
}

// String implements fmt.Stringer.
func (secretKey) String() string { return redacted }

// GoString implements fmt.GoStringer, which %#v uses.
func (secretKey) GoString() string { return redacted }

// Format implements fmt.Formatter, so that no verb reaches the content.
func (secretKey) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(redacted)) }

// LogValue implements slog.LogValuer.
func (secretKey) LogValue() slog.Value { return slog.StringValue(redacted) }

// MarshalText implements encoding.TextMarshaler, which encoding/json uses too.
func (secretKey) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// MarshalBinary implements encoding.BinaryMarshaler, which gob prefers.
func (secretKey) MarshalBinary() ([]byte, error) { return []byte(redacted), nil }
