package wire

import (
	"bytes"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

func RewriteTargets() []string {
	return []string{
		"forcesafesearch.google.com",
		"strict.bing.com",
		"safe.duckduckgo.com",
		"restrict.youtube.com",
		"restrictmoderate.youtube.com",
	}
}

func IsRewriteTarget(n names.Name) bool {
	s := n.String()
	for _, t := range RewriteTargets() {
		if s == t {
			return true
		}
	}
	return false
}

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

func IsRewriteTargetOf(kind policyv1.RewriteKind, n names.Name) bool {
	s := n.String()
	for _, t := range RewriteTargetsOf(kind) {
		if s == t {
			return true
		}
	}
	return false
}

func ValidateCatalog(c *policyv1.CatalogRef) error {
	const w = "catalog"
	if c == nil {
		return nil
	}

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
