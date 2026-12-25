package freelimit

import "context"

// The class of the free miss a lookup belongs to, carried to the upstream pools.
//
// MissCap splits its slots by class, and that alone did not protect a proven
// source: a pool has fewer streams than the cap has slots, so the spoofable half
// of the cap could hold every stream of a single DoH, DoT or DoQ upstream and
// leave a real client REFUSED (T-403-node-dns-1). The pools split their streams
// the same way, and they are reached through a shared resolver that knows
// nothing of sources, so the class travels in the context.

type unverifiedKey struct{}

// WithUnverified marks ctx as the lookup of a source that may be spoofed: UDP
// with no valid server cookie. A lookup with no mark is a proven source's.
func WithUnverified(ctx context.Context) context.Context {
	return context.WithValue(ctx, unverifiedKey{}, true)
}

// Unverified says whether ctx carries the mark of WithUnverified.
func Unverified(ctx context.Context) bool {
	v, _ := ctx.Value(unverifiedKey{}).(bool)
	return v
}
