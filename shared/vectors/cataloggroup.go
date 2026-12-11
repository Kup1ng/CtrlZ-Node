package vectors

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// ---- catalog-ref and rewrites ---------------------------------------------------
//
// Both groups run wire.ValidateCatalog over a CatalogRef written in plain form: the node
// refuses a reference with the same function the hub builds it with, so these files are
// the one statement of what a reference may hold (p6-catalog 4). catalog-ref holds the
// key, the tables and the locations, rewrites holds CatalogRef.rewrites.

// CatalogCase is one case of catalog-ref or rewrites. op is always "catalog".
type CatalogCase struct {
	ID     string          `json:"id"`
	Why    string          `json:"why"`
	Op     string          `json:"op"`
	Input  CatalogRefInput `json:"input"`
	Expect WireExpect      `json:"expect"`
}

// CatalogRefInput is a CatalogRef in plain form. key_hex defaults to sixteen 0x01 bytes
// (an empty key_hex is not "no key": set key_hex to "-" for a reference with no key).
type CatalogRefInput struct {
	KeyHex    string              `json:"key_hex"`
	Tables    []CatalogTableIn    `json:"tables"`
	Rewrites  []CatalogRewriteIn  `json:"rewrites"`
	Locations []CatalogLocationIn `json:"locations"`
	// RewritesRepeat adds this many rewrites of kind safe_search, each with its own name
	// hN.example.com and the first target of the list, after the ones listed.
	RewritesRepeat int `json:"rewrites_repeat"`
	// FilterRepeat adds this many filter tables, wire_id 1000+i, after the ones listed.
	FilterRepeat int `json:"filter_repeat"`
	// PadTo grows the marshalled reference to exactly this many bytes with one unknown
	// field, the one part of it no list cap bounds (N1C-r1-7); 0 leaves it as built.
	PadTo int `json:"pad_to"`
}

// CatalogTableIn is a TableRef. kind is a name (filter, service, category, no_redirect)
// or a number; hash_len defaults to 32.
type CatalogTableIn struct {
	Kind    string `json:"kind"`
	WireID  uint32 `json:"wire_id"`
	HashLen *int   `json:"hash_len"`
	Size    uint64 `json:"size"`
}

// CatalogRewriteIn is a RewriteRow. name and target are text, or name_hex and target_hex
// when a case needs bytes that no canonical name prints as. kind is safe_search, youtube
// or a number.
type CatalogRewriteIn struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	NameHex   string `json:"name_hex"`
	Target    string `json:"target"`
	TargetHex string `json:"target_hex"`
}

// CatalogLocationIn is a LocationEntry.
type CatalogLocationIn struct {
	WireID  uint32 `json:"wire_id"`
	Country string `json:"country"`
}

func enumByName(s string, names map[string]int32) (int32, error) {
	if v, ok := names[s]; ok {
		return v, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil {
		return 0, fmt.Errorf("enum %q", s)
	}
	return int32(n), nil
}

func nameBytes(text, hexText string) ([]byte, error) {
	if hexText != "" {
		return hex.DecodeString(hexText)
	}
	if text == "" {
		return nil, nil
	}
	n, err := names.FromString(text)
	if err != nil {
		return nil, err
	}
	return append([]byte(nil), n.Wire()...), nil
}

func (in *CatalogRefInput) ref() (*policyv1.CatalogRef, error) {
	c := &policyv1.CatalogRef{CatalogVersion: 1}
	switch in.KeyHex {
	case "":
		c.Key = make([]byte, 16)
		for i := range c.Key {
			c.Key[i] = 1
		}
	case "-":
	default:
		k, err := hex.DecodeString(in.KeyHex)
		if err != nil {
			return nil, err
		}
		c.Key = k
	}
	kinds := map[string]int32{"filter": 1, "service": 2, "category": 3, "no_redirect": 4}
	for _, t := range in.Tables {
		k, err := enumByName(t.Kind, kinds)
		if err != nil {
			return nil, err
		}
		hl := 32
		if t.HashLen != nil {
			hl = *t.HashLen
		}
		c.Tables = append(c.Tables, &policyv1.TableRef{WireId: t.WireID, Kind: policyv1.TableKind(k), Hash: make([]byte, hl), Size: t.Size})
	}
	rkinds := map[string]int32{"safe_search": 1, "youtube": 2}
	for _, r := range in.Rewrites {
		k, err := enumByName(r.Kind, rkinds)
		if err != nil {
			return nil, err
		}
		nm, err := nameBytes(r.Name, r.NameHex)
		if err != nil {
			return nil, err
		}
		tg, err := nameBytes(r.Target, r.TargetHex)
		if err != nil {
			return nil, err
		}
		c.Rewrites = append(c.Rewrites, &policyv1.RewriteRow{Name: nm, Target: tg, Kind: policyv1.RewriteKind(k)})
	}
	for i := 0; i < in.RewritesRepeat; i++ {
		nm, err := nameBytes(fmt.Sprintf("h%d.example.com", i), "")
		if err != nil {
			return nil, err
		}
		tg, err := nameBytes(wire.RewriteTargets()[0], "")
		if err != nil {
			return nil, err
		}
		c.Rewrites = append(c.Rewrites, &policyv1.RewriteRow{Name: nm, Target: tg, Kind: policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH})
	}
	for _, l := range in.Locations {
		c.Locations = append(c.Locations, &policyv1.LocationEntry{WireId: l.WireID, Country: l.Country})
	}
	for i := 0; i < in.FilterRepeat; i++ {
		c.Tables = append(c.Tables, &policyv1.TableRef{WireId: uint32(1000 + i), Kind: policyv1.TableKind_TABLE_KIND_FILTER, Hash: make([]byte, 32), Size: 1})
	}
	if in.PadTo > 0 {
		base := proto.Size(c)
		if in.PadTo < base+6 {
			return nil, fmt.Errorf("pad_to %d is below the %d bytes the reference has", in.PadTo, base+6)
		}
		// Field 15, length delimited: a one-byte tag, a varint length, the payload. The
		// payload is sized so the whole field makes up the difference exactly.
		for n := in.PadTo - base - 5; ; n++ {
			raw := protowire.AppendBytes(protowire.AppendTag(nil, 15, protowire.BytesType), make([]byte, n))
			if base+len(raw) == in.PadTo {
				c.ProtoReflect().SetUnknown(raw)
				break
			}
			if base+len(raw) > in.PadTo {
				return nil, fmt.Errorf("pad_to %d cannot be met exactly", in.PadTo)
			}
		}
	}
	return c, nil
}

func runCatalogGroup(t *testing.T, g *GroupFile) {
	var cases []CatalogCase
	if err := decodeStrict(g.Cases, &cases); err != nil {
		t.Fatalf("%s: %v", g.Group, err)
	}
	for _, c := range cases {
		t.Run(c.ID, func(t *testing.T) {
			if c.Op != "catalog" {
				t.Fatalf("unknown vector op %q", c.Op)
			}
			ref, err := c.Input.ref()
			if err != nil {
				t.Fatalf("input: %v", err)
			}
			if msg := wireVerdict(c.Expect, wire.ValidateCatalog(ref)); msg != "" {
				t.Errorf("%s: %s\n  case: %s", c.ID, msg, c.Why)
			}
		})
	}
}
