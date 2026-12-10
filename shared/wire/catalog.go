package wire

import (
	"bytes"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// RewriteTargets is the closed list of names a rewrite may answer as: the Safe Search and
// restricted-mode host of each product (R15, p6-catalog 9.3). It is a function so no
// importer can change the list. The builder, the hub and the node all refuse a target
// outside it, so a forged or buggy catalogue cannot point a household's Google or YouTube
// at a host of the attacker's choosing.
func RewriteTargets() []string {
	return []string{
		"forcesafesearch.google.com",
		"strict.bing.com",
		"safe.duckduckgo.com",
		"restrict.youtube.com",
		"restrictmoderate.youtube.com",
	}
}

// IsRewriteTarget reports whether n is one of RewriteTargets.
func IsRewriteTarget(n names.Name) bool {
	s := n.String()
	for _, t := range RewriteTargets() {
		if s == t {
			return true
		}
	}
	return false
}

// RewriteTargetsOf is the part of RewriteTargets that a rewrite of one kind may answer as:
// the Safe Search hosts of Google, Bing and DuckDuckGo for SAFE_SEARCH, the two restricted
// mode hosts of YouTube for YOUTUBE. The pairing is checked as well as the closed list, so
// one edit error in rewrites.json (a Google name that points at YouTube's host, or the
// reverse) is refused instead of breaking search or video for every household that has the
// setting on. An unknown kind has none.
func RewriteTargetsOf(kind policyv1.RewriteKind) []string {
	all := RewriteTargets()
	switch kind {
	case policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH:
		return all[:3]
	case policyv1.RewriteKind_REWRITE_KIND_YOUTUBE:
		return all[3:]
	}
	return nil
}

// IsRewriteTargetOf reports whether n is one of RewriteTargetsOf(kind).
func IsRewriteTargetOf(kind policyv1.RewriteKind, n names.Name) bool {
	s := n.String()
	for _, t := range RewriteTargetsOf(kind) {
		if s == t {
			return true
		}
	}
	return false
}

// ValidateCatalog checks a CatalogRef (p6-catalog 4).
//
//   - key is 16 bytes and not all zero: an all-zero key is what an unset field looks like,
//     and a table set hashed with it would be the same for every catalogue.
//   - a table is of kind 1 to 4 (filter, service, category, no-redirect) with a 32-byte
//     hash and a size from 1 to MaxTableBlob. A filter names its table by wire_id; the
//     other three kinds are one table each of a version, so their wire_id is 0 and each
//     kind appears once. No two filter tables have one wire_id.
//   - a rewrite is of a known kind, its name is a canonical wire name that is not the root,
//     its target is one of RewriteTargetsOf its kind, and no name is twice in one kind. There are at
//     most MaxCatalogRewrites.
//   - at most MaxCatalogTables tables and a marshalled reference of at most MaxCatalogRef
//     bytes, the caps of the node's socket.
//   - a location has a wire_id of at most 0xFFFF that no other has, and a country of two
//     letters or none.
func ValidateCatalog(c *policyv1.CatalogRef) error {
	const w = "catalog"
	if c == nil {
		return nil
	}
	// The size first: it is one pass over the message, and every list below is then bounded by
	// it. Unknown fields count, as they do on the node's socket.
	if n := proto.Size(c); n > MaxCatalogRef {
		return bad(reason.SizeCap, w, "reference of %d bytes", n)
	}
	if len(c.Tables) > MaxCatalogTables {
		return bad(reason.SizeCap, w, "%d tables", len(c.Tables))
	}
	if err := lenIs(w, "key", c.Key, 16); err != nil {
		return err
	}
	if allZeroBytes(c.Key) {
		return bad(reason.BadSection, w, "key is all zero")
	}
	// The key is the kind in the high half and the wire id in the low half, so no kind can
	// shift into another kind's wire ids however large the enum grows.
	seen := map[uint64]bool{}
	for _, t := range c.Tables {
		if t == nil {
			return bad(reason.BadSection, w, "empty table")
		}
		if t.Kind < policyv1.TableKind_TABLE_KIND_FILTER || t.Kind > policyv1.TableKind_TABLE_KIND_NO_REDIRECT {
			return bad(reason.BadEnum, w, "table kind %d", t.Kind)
		}
		if err := lenIs(w, "table hash", t.Hash, 32); err != nil {
			return err
		}
		if t.Size < 1 || t.Size > MaxTableBlob {
			return bad(reason.SizeCap, w, "table of %d bytes", t.Size)
		}
		if t.Kind != policyv1.TableKind_TABLE_KIND_FILTER && t.WireId != 0 {
			return bad(reason.BadSection, w, "table wire_id %d for kind %d, want 0", t.WireId, t.Kind)
		}
		k := uint64(t.Kind)<<32 | uint64(t.WireId)
		if seen[k] {
			if t.Kind == policyv1.TableKind_TABLE_KIND_FILTER {
				return bad(reason.BadSection, w, "duplicate table wire_id")
			}
			return bad(reason.BadSection, w, "duplicate table of kind %d", t.Kind)
		}
		seen[k] = true
	}
	if len(c.Rewrites) > MaxCatalogRewrites {
		return bad(reason.SizeCap, w, "%d rewrites", len(c.Rewrites))
	}
	rw := map[string]bool{}
	for _, r := range c.Rewrites {
		if r == nil {
			return bad(reason.BadSection, w, "empty rewrite")
		}
		if r.Kind != policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH && r.Kind != policyv1.RewriteKind_REWRITE_KIND_YOUTUBE {
			return bad(reason.BadEnum, w, "rewrite kind %d", r.Kind)
		}
		n, err := names.FromCanonicalWire(r.Name)
		// FromCanonicalWire folds case, so the bytes are compared too: a name that is not
		// already its own canonical form is refused, which also keeps the duplicate check by
		// bytes honest.
		if err != nil || n.IsRoot() || !bytes.Equal(n.Wire(), r.Name) {
			return bad(reason.BadName, w, "rewrite name is not a canonical wire name")
		}
		t, err := names.FromCanonicalWire(r.Target)
		if err != nil || !bytes.Equal(t.Wire(), r.Target) || !IsRewriteTarget(t) {
			return bad(reason.BadName, w, "rewrite target is not one of the closed list")
		}
		if !IsRewriteTargetOf(r.Kind, t) {
			return bad(reason.BadName, w, "rewrite target belongs to the other kind")
		}
		k := string(rune(r.Kind)) + string(r.Name)
		if rw[k] {
			return bad(reason.BadSection, w, "duplicate rewrite name")
		}
		rw[k] = true
	}
	locs := map[uint32]bool{}
	for _, l := range c.Locations {
		if l == nil {
			return bad(reason.BadSection, w, "empty location")
		}
		if l.WireId > 0xFFFF || locs[l.WireId] {
			return bad(reason.BadSection, w, "location wire_id %d", l.WireId)
		}
		locs[l.WireId] = true
		if len(l.Country) != 0 && len(l.Country) != 2 {
			return bad(reason.BadSection, w, "country must be two letters")
		}
	}
	return nil
}

func allZeroBytes(b []byte) bool {
	for _, v := range b {
		if v != 0 {
			return false
		}
	}
	return true
}
