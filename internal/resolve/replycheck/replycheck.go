// Package replycheck carries a caller's judgement of an upstream reply to the
// Router through the context of a lookup (T-403-node-dns-2).
//
// It is a package of its own because the caller that judges, internal/policy,
// is itself imported by internal/dns, which the tests of internal/resolve
// import: an import of resolve from policy would be a cycle there.
package replycheck

import (
	"context"

	"github.com/miekg/dns"
)

type key struct{}

// With returns ctx carrying usable, which says whether a reply may end the
// Router's walk.
func With(ctx context.Context, usable func(*dns.Msg) bool) context.Context {
	return context.WithValue(ctx, key{}, usable)
}

// From is the check ctx carries, nil when it carries none.
func From(ctx context.Context) func(*dns.Msg) bool {
	usable, _ := ctx.Value(key{}).(func(*dns.Msg) bool)
	return usable
}
