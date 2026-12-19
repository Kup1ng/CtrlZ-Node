package vectors

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
)

// ---- categories -----------------------------------------------------------------
//
// The group states the merge of a category table (p6-catalog 6.4, 17.3) in plain form: the
// inputs, and the entries the merged table must hold. A key's mask is the OR of the masks
// of the filter inputs that hold it, and its service category is the lowest one among the
// service inputs that hold it. gtable.WriteCategories is judged against the listed entries
// and, byte for byte, against Builder.Build over the same names, so a node or a worker that
// merges with other code has one list of expectations to match.

// CategoriesCase is one case of the categories group. op is always "categories".
type CategoriesCase struct {
	ID     string          `json:"id"`
	Why    string          `json:"why"`
	Op     string          `json:"op"`
	Input  CategoriesInput `json:"input"`
	Expect CategoriesWant  `json:"expect"`
}

// CategoriesInput is the inputs of one merge. key_hex is the SipHash key of the catalogue
// version (default 00 to 0f in order).
type CategoriesInput struct {
	KeyHex  string           `json:"key_hex"`
	Version uint64           `json:"version"`
	Inputs  []CategoriesFrom `json:"inputs"`
}

// CategoriesFrom is one source: a filter table that gives every name its mask, or a service
// that gives every name its category. A name of a filter may be written host:name for an
// exact entry (full: or a hosts list); every other name is a suffix entry.
type CategoriesFrom struct {
	Kind   string   `json:"kind"`
	Mask   uint32   `json:"mask"`
	SvcCat uint8    `json:"svc_cat"`
	Names  []string `json:"names"`
}

// CategoriesWant is either the whole merged table, or the text a refusal must contain. A
// table is listed in full: count is the number of entries and entries are all of them.
type CategoriesWant struct {
	Error         bool           `json:"error"`
	ErrorContains string         `json:"error_contains"`
	Count         int            `json:"count"`
	Entries       []CategoriesAs `json:"entries"`
}

// CategoriesAs is one entry of the merged table: scope is "domain" (the name and below) or
// "host" (that name only).
type CategoriesAs struct {
	Name  string `json:"name"`
	Scope string `json:"scope"`
	Mask  uint32 `json:"mask"`
	Svc   uint8  `json:"svc"`
}

func runCategoriesGroup(t *testing.T, g *GroupFile) {
	var cases []CategoriesCase
	if err := decodeStrict(g.Cases, &cases); err != nil {
		t.Fatalf("%s: %v", g.Group, err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			if c.Op != "categories" {
				t.Fatalf("unknown vector op %q", c.Op)
			}
			if err := runCategoriesCase(c); err != nil {
				t.Errorf("%s: %v\n  case: %s", c.ID, err, c.Why)
			}
		})
	}
}

func runCategoriesCase(c CategoriesCase) error {
	key := [16]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	if c.Input.KeyHex != "" {
		b, err := hex.DecodeString(c.Input.KeyHex)
		if err != nil || len(b) != 16 {
			return fmt.Errorf("key_hex is not 16 bytes")
		}
		copy(key[:], b)
	}
	if c.Expect.Error && (len(c.Expect.Entries) > 0 || c.Expect.Count > 0) || c.Expect.Error != (c.Expect.ErrorContains != "") {
		return fmt.Errorf("a refusal names its cause in error_contains and lists no entries; a merge lists its entries and has no error_contains")
	}

	// The same content in the two forms the writers take, and the brute-force answer.
	var entries []gtable.Entry
	var inputs []gtable.CategoryInput
	type slot struct {
		mask uint32
		svc  uint8
	}
	brute := map[uint64]slot{}
	for i, in := range c.Input.Inputs {
		var es []gtable.Entry
		var keys []uint64
		ml := 0
		for _, text := range in.Names {
			text, host := strings.CutPrefix(text, "host:")
			if host && in.Kind != "filter" {
				return fmt.Errorf("input %d: host: is for a filter", i)
			}
			n, err := names.FromString(text)
			if err != nil || n.IsRoot() {
				return fmt.Errorf("input %d: name %q", i, text)
			}
			wire := append([]byte(nil), n.Wire()...)
			h := names.Hash64(key, wire)
			k := names.SuffixKey(h)
			if host {
				k = names.ExactKey(h)
			}
			b := brute[k]
			switch in.Kind {
			case "filter":
				es = append(es, gtable.Entry{Name: wire, Exact: host})
				entries = append(entries, gtable.Entry{Name: wire, Exact: host, Mask: in.Mask})
				b.mask |= in.Mask
			case "service":
				entries = append(entries, gtable.Entry{Name: wire, SvcCat: in.SvcCat})
				keys = append(keys, k)
				if b.svc == 0 || in.SvcCat < b.svc {
					b.svc = in.SvcCat
				}
			default:
				return fmt.Errorf("input %d: kind %q", i, in.Kind)
			}
			brute[k] = b
			ml = max(ml, n.Labels())
		}
		switch in.Kind {
		case "filter":
			data, err := (&gtable.Builder{Kind: gtable.KindFilter, CatalogVersion: c.Input.Version, Key: key, Entries: es}).Build()
			if err != nil {
				return fmt.Errorf("input %d: %w", i, err)
			}
			tb, err := gtable.Open(data)
			if err != nil {
				return fmt.Errorf("input %d: %w", i, err)
			}
			inputs = append(inputs, gtable.CategoryInput{Filter: tb, Mask: in.Mask})
		case "service":
			inputs = append(inputs, gtable.CategoryInput{Keys: sortedUniqueKeys(keys), MaxLabels: ml, SvcCat: in.SvcCat})
		}
	}

	var out bytes.Buffer
	err := gtable.WriteCategories(&out, c.Input.Version, key, inputs)
	if c.Expect.Error {
		switch {
		case err == nil:
			return fmt.Errorf("the merge was accepted, want a refusal containing %q", c.Expect.ErrorContains)
		case !strings.Contains(err.Error(), c.Expect.ErrorContains):
			return fmt.Errorf("refused with %q, want it to contain %q", err.Error(), c.Expect.ErrorContains)
		case out.Len() != 0:
			return fmt.Errorf("a refused merge wrote %d bytes", out.Len())
		}
		return nil
	}
	if err != nil {
		return err
	}
	tb, err := gtable.Open(out.Bytes())
	if err != nil {
		return fmt.Errorf("the written table does not open: %w", err)
	}
	if tb.Count() != c.Expect.Count || len(c.Expect.Entries) != c.Expect.Count {
		return fmt.Errorf("table holds %d entries, case says count %d with %d listed", tb.Count(), c.Expect.Count, len(c.Expect.Entries))
	}
	if len(brute) != c.Expect.Count {
		return fmt.Errorf("the brute-force map holds %d keys, the case lists %d: the case is wrong", len(brute), c.Expect.Count)
	}
	for _, e := range c.Expect.Entries {
		n, err := names.FromString(e.Name)
		if err != nil {
			return fmt.Errorf("entry %q: %w", e.Name, err)
		}
		h := names.Hash64(key, n.Wire())
		var k uint64
		switch e.Scope {
		case "domain":
			k = names.SuffixKey(h)
		case "host":
			k = names.ExactKey(h)
		default:
			return fmt.Errorf("entry %q: scope %q", e.Name, e.Scope)
		}
		mask, svc, ok := tb.Category(k)
		if !ok || mask != e.Mask || svc != e.Svc {
			return fmt.Errorf("%s (%s): table says mask %d svc %d found %v, case says mask %d svc %d", e.Name, e.Scope, mask, svc, ok, e.Mask, e.Svc)
		}
		if b := brute[k]; b.mask != e.Mask || b.svc != e.Svc {
			return fmt.Errorf("%s (%s): brute force says mask %d svc %d, case says mask %d svc %d: the case is wrong", e.Name, e.Scope, b.mask, b.svc, e.Mask, e.Svc)
		}
	}
	want, err := (&gtable.Builder{Kind: gtable.KindCategory, CatalogVersion: c.Input.Version, Key: key, Entries: entries}).Build()
	if err != nil {
		return err
	}
	if !bytes.Equal(out.Bytes(), want) {
		return fmt.Errorf("WriteCategories wrote %d bytes that differ from Builder.Build's %d", out.Len(), len(want))
	}
	return nil
}

// sortedUniqueKeys sorts ascending and drops repeats: the form a service input takes.
func sortedUniqueKeys(keys []uint64) []uint64 {
	out := append([]uint64(nil), keys...)
	slices.Sort(out)
	w := 0
	for i, k := range out {
		if i == 0 || k != out[i-1] {
			out[w] = k
			w++
		}
	}
	return out[:w]
}
