// Package account carries the account a lookup is made for to the upstream clients of
// the identified path, which share out their streams by it.
//
// It is a package of its own, as replycheck is, because internal/dns, which knows the
// account, cannot import internal/resolve: the tests of resolve import dns.
package account

import "context"

// ID is the account_hash of the Endpoint's record, or the Endpoint id where the record
// has none. It is a one-way label: it names no tenant (R18) and goes nowhere but into the
// counters of the node's own process.
type ID [16]byte

type key struct{}

// Source is where inside its account a lookup comes from, so that one source cannot
// take the whole of what the account is sure of.
type Source struct {
	// Endpoint is the Endpoint id, zero where the lookup is made for none.
	Endpoint [16]byte
	// Unverified marks a source that may be spoofed: UDP with no valid server cookie.
	Unverified bool
}

type sourceKey struct{}

// With returns ctx carrying the account of the lookup. A lookup with no mark (a health
// check, a system name asked by a source with no identity) is held to no share.
func With(ctx context.Context, id ID) context.Context { return context.WithValue(ctx, key{}, id) }

// WithSource returns ctx carrying the source inside the account. A lookup with no mark
// is one source of its own, a proven one.
func WithSource(ctx context.Context, s Source) context.Context {
	return context.WithValue(ctx, sourceKey{}, s)
}

// SourceFrom is the source ctx carries.
func SourceFrom(ctx context.Context) Source {
	s, _ := ctx.Value(sourceKey{}).(Source)
	return s
}

// From is the account ctx carries.
func From(ctx context.Context) (ID, bool) {
	id, ok := ctx.Value(key{}).(ID)
	return id, ok
}
