package wire

import (
	"bytes"
	"fmt"
	"strings"
	"testing"

	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

func wireName(t *testing.T, s string) []byte {
	t.Helper()
	n, err := names.FromString(s)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte(nil), n.Wire()...)
}

func goodCatalog(t *testing.T) *policyv1.CatalogRef {
	t.Helper()
	return &policyv1.CatalogRef{
		CatalogVersion: 9, Key: bytes.Repeat([]byte{1}, 16),
		Tables: []*policyv1.TableRef{
			{WireId: 1<<16 | 1, Kind: policyv1.TableKind_TABLE_KIND_FILTER, Hash: make([]byte, 32), Size: 10},
			{Kind: policyv1.TableKind_TABLE_KIND_SERVICE, Hash: make([]byte, 32), Size: 10},
			{Kind: policyv1.TableKind_TABLE_KIND_CATEGORY, Hash: make([]byte, 32), Size: 10},
			{Kind: policyv1.TableKind_TABLE_KIND_NO_REDIRECT, Hash: make([]byte, 32), Size: 10},
		},
		Rewrites: []*policyv1.RewriteRow{
			{Name: wireName(t, "www.google.com"), Target: wireName(t, "forcesafesearch.google.com"), Kind: policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH},
			{Name: wireName(t, "www.youtube.com"), Target: wireName(t, "restrict.youtube.com"), Kind: policyv1.RewriteKind_REWRITE_KIND_YOUTUBE},
		},
		Locations: []*policyv1.LocationEntry{{WireId: 1, Country: "DE"}},
	}
}

// addFilters appends n filter tables with wire ids no other table has.
func addFilters(c *policyv1.CatalogRef, n int) {
	for i := 0; i < n; i++ {
		c.Tables = append(c.Tables, &policyv1.TableRef{WireId: uint32(1000 + i), Kind: policyv1.TableKind_TABLE_KIND_FILTER, Hash: make([]byte, 32), Size: 1})
	}
}

// padTo grows the marshalled size of c to exactly size with one unknown field, which is
// the one thing a reference holds that no other check of ValidateCatalog bounds.
func padTo(c *policyv1.CatalogRef, size int) {
	c.ProtoReflect().SetUnknown(nil)
	base := proto.Size(c)
	// Field 15, length delimited: one tag byte, a length of up to four bytes, the payload.
	for n := size - base - 5; ; n++ {
		raw := protowire.AppendBytes(protowire.AppendTag(nil, 15, protowire.BytesType), make([]byte, n))
		if base+len(raw) >= size {
			c.ProtoReflect().SetUnknown(raw)
			return
		}
	}
}

// The two caps of the node's socket are inclusive: a reference exactly at either is good.
func TestValidateCatalogCapsAreInclusive(t *testing.T) {
	c := goodCatalog(t)
	addFilters(c, MaxCatalogTables-len(c.Tables))
	if err := ValidateCatalog(c); err != nil {
		t.Errorf("%d tables: %v", len(c.Tables), err)
	}
	c = goodCatalog(t)
	padTo(c, MaxCatalogRef)
	if n := proto.Size(c); n != MaxCatalogRef {
		t.Fatalf("test helper made %d bytes", n)
	}
	if err := ValidateCatalog(c); err != nil {
		t.Errorf("a reference of exactly %d bytes: %v", MaxCatalogRef, err)
	}
}

func TestValidateCatalogAcceptsAWholeReference(t *testing.T) {
	if err := ValidateCatalog(goodCatalog(t)); err != nil {
		t.Fatal(err)
	}
	if err := ValidateCatalog(nil); err != nil {
		t.Fatalf("no catalog is no refusal: %v", err)
	}
}

// Every refusal of ValidateCatalog, each with the one field it breaks.
func TestValidateCatalogRefusals(t *testing.T) {
	cases := []struct {
		name string
		mut  func(c *policyv1.CatalogRef)
		code reason.Code
		text string
	}{
		{"key too short", func(c *policyv1.CatalogRef) { c.Key = c.Key[:15] }, reason.BadSection, "key is 15 bytes"},
		{"key absent", func(c *policyv1.CatalogRef) { c.Key = nil }, reason.BadSection, "key is 0 bytes"},
		{"key all zero", func(c *policyv1.CatalogRef) { c.Key = make([]byte, 16) }, reason.BadSection, "all zero"},
		{"table kind 0", func(c *policyv1.CatalogRef) { c.Tables[0].Kind = 0 }, reason.BadEnum, "table kind 0"},
		{"table kind 5", func(c *policyv1.CatalogRef) { c.Tables[0].Kind = 5 }, reason.BadEnum, "table kind 5"},
		{"table hash short", func(c *policyv1.CatalogRef) { c.Tables[0].Hash = make([]byte, 31) }, reason.BadSection, "table hash"},
		{"table size 0", func(c *policyv1.CatalogRef) { c.Tables[0].Size = 0 }, reason.SizeCap, "0 bytes"},
		{"table size over the cap", func(c *policyv1.CatalogRef) { c.Tables[1].Size = MaxTableBlob + 1 }, reason.SizeCap, "bytes"},
		{"service wire_id", func(c *policyv1.CatalogRef) { c.Tables[1].WireId = 3 }, reason.BadSection, "kind 2"},
		{"category wire_id", func(c *policyv1.CatalogRef) { c.Tables[2].WireId = 3 }, reason.BadSection, "kind 3"},
		{"no-redirect wire_id", func(c *policyv1.CatalogRef) { c.Tables[3].WireId = 3 }, reason.BadSection, "kind 4"},
		{"filter twice", func(c *policyv1.CatalogRef) { c.Tables = append(c.Tables, c.Tables[0]) }, reason.BadSection, "duplicate table wire_id"},
		{"service twice", func(c *policyv1.CatalogRef) { c.Tables = append(c.Tables, c.Tables[1]) }, reason.BadSection, "kind 2"},
		{"category twice", func(c *policyv1.CatalogRef) { c.Tables = append(c.Tables, c.Tables[2]) }, reason.BadSection, "kind 3"},
		{"no-redirect twice", func(c *policyv1.CatalogRef) { c.Tables = append(c.Tables, c.Tables[3]) }, reason.BadSection, "kind 4"},
		{"nil table", func(c *policyv1.CatalogRef) { c.Tables = append(c.Tables, nil) }, reason.BadSection, "empty table"},
		{"nil location", func(c *policyv1.CatalogRef) { c.Locations = append(c.Locations, nil) }, reason.BadSection, "empty location"},
		{"safe search to youtube strict", func(c *policyv1.CatalogRef) { c.Rewrites[0].Target = wireName(t, "restrict.youtube.com") }, reason.BadName, "other kind"},
		{"safe search to youtube moderate", func(c *policyv1.CatalogRef) { c.Rewrites[0].Target = wireName(t, "restrictmoderate.youtube.com") }, reason.BadName, "other kind"},
		{"youtube to google", func(c *policyv1.CatalogRef) { c.Rewrites[1].Target = wireName(t, "forcesafesearch.google.com") }, reason.BadName, "other kind"},
		{"youtube to bing", func(c *policyv1.CatalogRef) { c.Rewrites[1].Target = wireName(t, "strict.bing.com") }, reason.BadName, "other kind"},
		{"youtube to duckduckgo", func(c *policyv1.CatalogRef) { c.Rewrites[1].Target = wireName(t, "safe.duckduckgo.com") }, reason.BadName, "other kind"},
		{"rewrite kind 0", func(c *policyv1.CatalogRef) { c.Rewrites[0].Kind = 0 }, reason.BadEnum, "rewrite kind 0"},
		{"rewrite kind 3", func(c *policyv1.CatalogRef) { c.Rewrites[0].Kind = 3 }, reason.BadEnum, "rewrite kind 3"},
		{"rewrite name empty", func(c *policyv1.CatalogRef) { c.Rewrites[0].Name = nil }, reason.BadName, "rewrite name"},
		{"rewrite name root", func(c *policyv1.CatalogRef) { c.Rewrites[0].Name = []byte{0} }, reason.BadName, "rewrite name"},
		{"rewrite name upper case", func(c *policyv1.CatalogRef) { c.Rewrites[0].Name[1] = 'W' }, reason.BadName, "rewrite name"},
		{"rewrite name trailing byte", func(c *policyv1.CatalogRef) { c.Rewrites[0].Name = append(c.Rewrites[0].Name, 0) }, reason.BadName, "rewrite name"},
		{"rewrite name unrooted", func(c *policyv1.CatalogRef) { n := c.Rewrites[0].Name; c.Rewrites[0].Name = n[:len(n)-1] }, reason.BadName, "rewrite name"},
		{"rewrite target outside the list", func(c *policyv1.CatalogRef) { c.Rewrites[0].Target = wireName(t, "evil.example.com") }, reason.BadName, "closed list"},
		{"rewrite target absent", func(c *policyv1.CatalogRef) { c.Rewrites[0].Target = nil }, reason.BadName, "closed list"},
		{"rewrite target upper case", func(c *policyv1.CatalogRef) { c.Rewrites[0].Target[1] = 'F' }, reason.BadName, "closed list"},
		{"rewrite name twice", func(c *policyv1.CatalogRef) { c.Rewrites = append(c.Rewrites, c.Rewrites[0]) }, reason.BadSection, "duplicate rewrite name"},
		{"rewrite nil row", func(c *policyv1.CatalogRef) { c.Rewrites = append(c.Rewrites, nil) }, reason.BadSection, "empty rewrite"},
		{"location id too big", func(c *policyv1.CatalogRef) { c.Locations[0].WireId = 0x10000 }, reason.BadSection, "location wire_id"},
		{"location twice", func(c *policyv1.CatalogRef) { c.Locations = append(c.Locations, c.Locations[0]) }, reason.BadSection, "location wire_id"},
		{"country of three letters", func(c *policyv1.CatalogRef) { c.Locations[0].Country = "DEU" }, reason.BadSection, "two letters"},
		{"1025 tables", func(c *policyv1.CatalogRef) { addFilters(c, MaxCatalogTables+1-len(c.Tables)) }, reason.SizeCap, "1025 tables"},
		{"reference one byte over the socket cap", func(c *policyv1.CatalogRef) { padTo(c, MaxCatalogRef+1) }, reason.SizeCap, "reference of"},
		{"too many rewrites", func(c *policyv1.CatalogRef) {
			for i := 0; len(c.Rewrites) <= MaxCatalogRewrites; i++ {
				c.Rewrites = append(c.Rewrites, &policyv1.RewriteRow{Name: wireName(t, fmt.Sprintf("h%d.example.com", i)), Target: wireName(t, "strict.bing.com"), Kind: policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH})
			}
		}, reason.SizeCap, "rewrites"},
	}
	for _, c := range cases {
		ref := goodCatalog(t)
		c.mut(ref)
		err := ValidateCatalog(ref)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if reason.CodeOf(err) != c.code || !strings.Contains(err.Error(), c.text) {
			t.Errorf("%s: %v (code %s), want code %s with %q", c.name, err, reason.CodeOf(err), c.code, c.text)
		}
	}
}

// Finding 3: the old key was WireId | Kind<<30 in a uint32. A kind of 4 shifts out of it
// and let a no-redirect table collide with the filter of wire_id 0, and one kind's wire
// ids reached another's. Each set below is valid and was refused (or confused) by it.
func TestValidateCatalogKeysKindAndWireIdApart(t *testing.T) {
	tbl := func(kind policyv1.TableKind, id uint32) *policyv1.TableRef {
		return &policyv1.TableRef{WireId: id, Kind: kind, Hash: make([]byte, 32), Size: 1}
	}
	for name, tables := range map[string][]*policyv1.TableRef{
		"no-redirect beside the filter of wire_id 0":  {tbl(4, 0), tbl(1, 0)},
		"category beside the filter of wire_id 3<<30": {tbl(3, 0), tbl(1, 3<<30)},
		"service beside the filter of wire_id 2<<30":  {tbl(2, 0), tbl(1, 2<<30)},
		"two filters 1<<30 apart":                     {tbl(1, 0), tbl(1, 1<<30)},
		"all four with the largest filter wire_id":    {tbl(1, 0xFFFFFFFF), tbl(2, 0), tbl(3, 0), tbl(4, 0)},
	} {
		c := goodCatalog(t)
		c.Tables = tables
		if err := ValidateCatalog(c); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestValidateCatalogAcceptsTheLimits(t *testing.T) {
	c := goodCatalog(t)
	c.Tables[1].Size = MaxTableBlob
	c.Tables[0].Size = 1
	c.Rewrites = nil
	for i := 0; i < MaxCatalogRewrites; i++ {
		c.Rewrites = append(c.Rewrites, &policyv1.RewriteRow{Name: wireName(t, fmt.Sprintf("h%d.example.com", i)), Target: wireName(t, "restrictmoderate.youtube.com"), Kind: policyv1.RewriteKind_REWRITE_KIND_YOUTUBE})
	}
	if err := ValidateCatalog(c); err != nil {
		t.Fatal(err)
	}
}

func TestRewriteTargetsIsAClosedListOfFive(t *testing.T) {
	got := RewriteTargets()
	if len(got) != 5 {
		t.Fatalf("%v", got)
	}
	got[0] = "evil.example.com" // a caller changing its copy must not change the list
	for _, want := range []string{"forcesafesearch.google.com", "strict.bing.com", "safe.duckduckgo.com", "restrict.youtube.com", "restrictmoderate.youtube.com"} {
		n := names.MustString(want)
		if !IsRewriteTarget(n) {
			t.Errorf("%s is not a target", want)
		}
	}
	for _, not := range []string{"evil.example.com", "google.com", "www.forcesafesearch.google.com", "strict.bing.com.evil.net"} {
		n := names.MustString(not)
		if IsRewriteTarget(n) {
			t.Errorf("%s is a target", not)
		}
	}
}

// A catalog entry carries the reference, so ValidateEntry refuses a bad rewrite through it
// and takes a good one.
func TestValidateEntryJudgesTheCatalogRewrites(t *testing.T) {
	entry := func(c *policyv1.CatalogRef) *policyv1.ConfigEntry {
		return &policyv1.ConfigEntry{Seq: 1, Class: commonv1.EntryClass_ENTRY_CLASS_CATALOG, PrevHash: make([]byte, 32), Catalog: c}
	}
	if err := ValidateEntry(entry(goodCatalog(t))); err != nil {
		t.Fatalf("a good catalog entry: %v", err)
	}
	c := goodCatalog(t)
	c.Rewrites[0].Target = wireName(t, "evil.example.com")
	if err := ValidateEntry(entry(c)); err == nil || !strings.Contains(err.Error(), "closed list") {
		t.Fatalf("a rewrite to a host outside the list: %v", err)
	}
}

// The new fields survive a marshal and unmarshal.
func TestCatalogRefRewritesRoundTrip(t *testing.T) {
	c := goodCatalog(t)
	raw, err := proto.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	var back policyv1.CatalogRef
	if err := proto.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !proto.Equal(c, &back) || len(back.Rewrites) != 2 || back.Tables[3].Kind != policyv1.TableKind_TABLE_KIND_NO_REDIRECT {
		t.Fatal("round trip changed the reference")
	}
	if err := ValidateCatalog(&back); err != nil {
		t.Fatal(err)
	}
}

// Every target of RewriteTargets belongs to exactly one kind, and the two halves are the
// whole list, so adding a sixth target is a decision about its kind.
func TestRewriteTargetsOfPartitionTheClosedList(t *testing.T) {
	var all []string
	all = append(all, RewriteTargetsOf(policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH)...)
	all = append(all, RewriteTargetsOf(policyv1.RewriteKind_REWRITE_KIND_YOUTUBE)...)
	if got, want := strings.Join(all, ","), strings.Join(RewriteTargets(), ","); got != want {
		t.Errorf("the kinds hold %s, the list is %s", got, want)
	}
	if RewriteTargetsOf(0) != nil || RewriteTargetsOf(3) != nil {
		t.Error("an unknown kind has targets")
	}
	if len(RewriteTargetsOf(policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH)) != 3 {
		t.Error("Safe Search has the three hosts of Google, Bing and DuckDuckGo")
	}
}
