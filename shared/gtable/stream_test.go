package gtable

import (
	"bytes"
	"errors"
	"fmt"
	"math/rand"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// randomNames returns n random canonical names of 1 to 6 labels over a small alphabet, so
// that some are equal, some are under another and the buckets fill unevenly.
func randomNames(r *rand.Rand, n int) [][]byte {
	out := make([][]byte, 0, n)
	for len(out) < n {
		labels := 1 + r.Intn(6)
		parts := make([]string, labels)
		for i := range parts {
			parts[i] = string(rune('a'+r.Intn(5))) + fmt.Sprint(r.Intn(40))
		}
		out = append(out, w(strings.Join(parts, ".")))
	}
	return out
}

func labelsOf(t *testing.T, wire []byte) int {
	t.Helper()
	n, err := names.FromCanonicalWire(wire)
	if err != nil {
		t.Fatal(err)
	}
	return n.Labels()
}

func keyOf(wire []byte, exact bool) uint64 {
	h := names.Hash64(testKey, wire)
	if exact {
		return names.ExactKey(h)
	}
	return names.SuffixKey(h)
}

func sortedUnique(keys []uint64) []uint64 {
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	out := keys[:0]
	for i, k := range keys {
		if i == 0 || k != keys[i-1] {
			out = append(out, k)
		}
	}
	return out
}

func TestWriteKeysIsBuildForFilterAndNoRedirect(t *testing.T) {
	r := rand.New(rand.NewSource(7))
	// 0 and 1 entry, a size near each bucket-bit step, and one whose file is far above one
	// 64 KiB write of the sink.
	for _, kind := range []Kind{KindFilter, KindNoRedirect} {
		for _, n := range []int{0, 1, 3, 4, 5, 17, 1000, 20000, 60000} {
			t.Run(fmt.Sprintf("kind%d/%d", kind, n), func(t *testing.T) {
				ns := randomNames(r, n)
				var es []Entry
				var keys []uint64
				maxLabels := 0
				for i, nm := range ns {
					exact := i%3 == 0
					es = append(es, Entry{Name: nm, Exact: exact})
					keys = append(keys, keyOf(nm, exact))
					maxLabels = max(maxLabels, labelsOf(t, nm))
				}
				want, err := (&Builder{Kind: kind, CatalogVersion: 41, Key: testKey, Entries: es}).Build()
				if err != nil {
					t.Fatal(err)
				}
				var got bytes.Buffer
				if err := WriteKeys(&got, kind, 41, testKey, maxLabels, sortedUnique(keys)); err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(got.Bytes(), want) {
					t.Fatalf("WriteKeys wrote %d bytes that differ from Build's %d", got.Len(), len(want))
				}
				tb, err := Open(got.Bytes())
				if err != nil {
					t.Fatal(err)
				}
				if tb.Kind() != kind {
					t.Fatalf("kind %d", tb.Kind())
				}
				for _, k := range keys[:min(len(keys), 50)] {
					if !tb.Contains(k) {
						t.Fatal("a written key is not found")
					}
				}
			})
		}
	}
}

func TestWriteKeysRefusals(t *testing.T) {
	good := []uint64{1, 5, 9}
	cases := []struct {
		name string
		kind Kind
		ml   int
		keys []uint64
		code reason.Code
	}{
		{"service kind", KindService, 2, good, reason.BadEnum},
		{"category kind", KindCategory, 2, good, reason.BadEnum},
		{"unspecified kind", 0, 2, good, reason.BadEnum},
		{"unsorted", KindFilter, 2, []uint64{1, 9, 5}, reason.Unsorted},
		{"duplicate", KindNoRedirect, 2, []uint64{1, 5, 5}, reason.Unsorted},
		{"no labels with keys", KindFilter, 0, good, reason.BadEnum},
		{"too many labels", KindFilter, 128, good, reason.BadEnum},
		{"negative labels", KindFilter, -1, nil, reason.BadEnum},
	}
	for _, c := range cases {
		var out bytes.Buffer
		err := WriteKeys(&out, c.kind, 1, testKey, c.ml, c.keys)
		if reason.CodeOf(err) != c.code {
			t.Errorf("%s: err %v, want code %s", c.name, err, c.code)
		}
		if out.Len() != 0 {
			t.Errorf("%s: %d bytes written before the refusal", c.name, out.Len())
		}
	}
}

type failAfter struct {
	n   int
	err error
}

func (f *failAfter) Write(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, f.err
	}
	f.n--
	return len(p), nil
}

func TestWritersReturnTheWritersError(t *testing.T) {
	boom := errors.New("disk full")
	keys := make([]uint64, 40000)
	for i := range keys {
		keys[i] = uint64(i+1) << 20
	}
	if err := WriteKeys(&failAfter{n: 2, err: boom}, KindFilter, 1, testKey, 3, keys); !errors.Is(err, boom) {
		t.Errorf("WriteKeys: %v", err)
	}
	in := []CategoryInput{{Keys: keys, MaxLabels: 3, SvcCat: 101}}
	if err := WriteCategories(&failAfter{n: 2, err: boom}, 1, testKey, in); !errors.Is(err, boom) {
		t.Errorf("WriteCategories: %v", err)
	}
}

// randomCategoryCase builds the same content as Builder entries and as inputs of
// WriteCategories: filter tables with a mask each, and service key lists with a category
// each, with names shared across inputs so that the merge has something to merge.
func randomCategoryCase(t *testing.T, r *rand.Rand, filters, services, perInput int) ([]Entry, []CategoryInput) {
	t.Helper()
	pool := randomNames(r, perInput*2)
	var entries []Entry
	var inputs []CategoryInput
	for f := 0; f < filters; f++ {
		var fe []Entry
		mask := uint32(1) << uint(r.Intn(20))
		for i := 0; i < perInput; i++ {
			nm := pool[r.Intn(len(pool))]
			exact := r.Intn(4) == 0
			fe = append(fe, Entry{Name: nm, Exact: exact})
			entries = append(entries, Entry{Name: nm, Exact: exact, Mask: mask})
		}
		data, err := (&Builder{Kind: KindFilter, CatalogVersion: 9, Key: testKey, Entries: fe}).Build()
		if err != nil {
			t.Fatal(err)
		}
		tb, err := Open(data)
		if err != nil {
			t.Fatal(err)
		}
		inputs = append(inputs, CategoryInput{Filter: tb, Mask: mask})
	}
	for s := 0; s < services; s++ {
		cat := uint8(101 + r.Intn(12))
		var keys []uint64
		ml := 0
		for i := 0; i < perInput; i++ {
			nm := pool[r.Intn(len(pool))]
			entries = append(entries, Entry{Name: nm, SvcCat: cat})
			keys = append(keys, keyOf(nm, false))
			ml = max(ml, labelsOf(t, nm))
		}
		inputs = append(inputs, CategoryInput{Keys: sortedUnique(keys), MaxLabels: ml, SvcCat: cat})
	}
	return entries, inputs
}

func TestWriteCategoriesIsBuildOnRandomInputs(t *testing.T) {
	r := rand.New(rand.NewSource(11))
	for _, c := range []struct{ filters, services, per int }{
		{0, 0, 0}, {1, 0, 1}, {0, 1, 5}, {3, 2, 10}, {5, 4, 300}, {12, 12, 2500},
	} {
		t.Run(fmt.Sprintf("%d_%d_%d", c.filters, c.services, c.per), func(t *testing.T) {
			entries, inputs := randomCategoryCase(t, r, c.filters, c.services, c.per)
			want, err := (&Builder{Kind: KindCategory, CatalogVersion: 9, Key: testKey, Entries: entries}).Build()
			if err != nil {
				t.Fatal(err)
			}
			var got bytes.Buffer
			if err := WriteCategories(&got, 9, testKey, inputs); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got.Bytes(), want) {
				t.Fatalf("WriteCategories wrote %d bytes that differ from Build's %d", got.Len(), len(want))
			}
			if _, err := Open(got.Bytes()); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// The count that fixes the bucket bits is smaller than the sum of the inputs when they
// overlap, and the offsets must fold from the finer bits down to the real ones. Every
// input holds the same names, so the merged table has a tenth of the entries the bound
// assumes.
func TestWriteCategoriesFoldsOffsetsOfAnOverlappingMerge(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	pool := randomNames(r, 4000)
	var entries, one []Entry
	for _, nm := range pool {
		one = append(one, Entry{Name: nm})
	}
	data, err := (&Builder{Kind: KindFilter, CatalogVersion: 9, Key: testKey, Entries: one}).Build()
	if err != nil {
		t.Fatal(err)
	}
	tb, err := Open(data)
	if err != nil {
		t.Fatal(err)
	}
	var inputs []CategoryInput
	for i := 0; i < 10; i++ {
		inputs = append(inputs, CategoryInput{Filter: tb, Mask: 1 << uint(i)})
		for _, nm := range pool {
			entries = append(entries, Entry{Name: nm, Mask: 1 << uint(i)})
		}
	}
	want, err := (&Builder{Kind: KindCategory, CatalogVersion: 9, Key: testKey, Entries: entries}).Build()
	if err != nil {
		t.Fatal(err)
	}
	var got bytes.Buffer
	if err := WriteCategories(&got, 9, testKey, inputs); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatal("an overlapping merge differs from Build")
	}
	out, _ := Open(got.Bytes())
	if mask, _, ok := out.Category(keyOf(pool[0], false)); !ok || mask != 1<<10-1 {
		t.Errorf("mask %#x, want every input OR-ed", mask)
	}
}

func TestWriteCategoriesLowestServiceCategoryWins(t *testing.T) {
	k := keyOf(w("svc.example.com"), false)
	in := []CategoryInput{
		{Keys: []uint64{k}, MaxLabels: 3, SvcCat: 110},
		{Keys: []uint64{k}, MaxLabels: 3, SvcCat: 104},
	}
	var out bytes.Buffer
	if err := WriteCategories(&out, 9, testKey, in); err != nil {
		t.Fatal(err)
	}
	tb, err := Open(out.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if _, svc, ok := tb.Category(k); !ok || svc != 104 {
		t.Errorf("service category %d, want 104", svc)
	}
}

func TestWriteCategoriesRefusals(t *testing.T) {
	filter := func(version uint64, key [16]byte, kind Kind) *Table {
		d, err := (&Builder{Kind: kind, CatalogVersion: version, Key: key, Entries: []Entry{{Name: w("a.example.com")}}}).Build()
		if err != nil {
			t.Fatal(err)
		}
		tb, err := Open(d)
		if err != nil {
			t.Fatal(err)
		}
		return tb
	}
	otherKey := testKey
	otherKey[0]++
	cases := []struct {
		name string
		in   []CategoryInput
		code reason.Code
	}{
		{"service category 100", []CategoryInput{{Keys: []uint64{1}, MaxLabels: 1, SvcCat: 100}}, reason.BadEnum},
		{"service category 0", []CategoryInput{{Keys: []uint64{1}, MaxLabels: 1}}, reason.BadEnum},
		{"service category 113", []CategoryInput{{Keys: []uint64{1}, MaxLabels: 1, SvcCat: 113}}, reason.BadEnum},
		{"unsorted service keys", []CategoryInput{{Keys: []uint64{2, 1}, MaxLabels: 1, SvcCat: 101}}, reason.Unsorted},
		{"duplicate service keys", []CategoryInput{{Keys: []uint64{2, 2}, MaxLabels: 1, SvcCat: 101}}, reason.Unsorted},
		{"service keys without labels", []CategoryInput{{Keys: []uint64{2}, SvcCat: 101}}, reason.BadEnum},
		{"a service table is no filter input", []CategoryInput{{Filter: func() *Table {
			d, _ := (&Builder{Kind: KindService, CatalogVersion: 9, Key: testKey, Entries: []Entry{{Name: w("a.example.com"), Wire: 1}}}).Build()
			tb, _ := Open(d)
			return tb
		}(), Mask: 1}}, reason.BadEnum},
		{"a no-redirect table is no filter input", []CategoryInput{{Filter: filter(9, testKey, KindNoRedirect), Mask: 1}}, reason.BadEnum},
		{"another version", []CategoryInput{{Filter: filter(8, testKey, KindFilter), Mask: 1}}, reason.BadSection},
		{"another key", []CategoryInput{{Filter: filter(9, otherKey, KindFilter), Mask: 1}}, reason.BadSection},
		{"table and keys", []CategoryInput{{Filter: filter(9, testKey, KindFilter), Keys: []uint64{1}, MaxLabels: 1, SvcCat: 101}}, reason.BadSection},
	}
	for _, c := range cases {
		var out bytes.Buffer
		err := WriteCategories(&out, 9, testKey, c.in)
		if reason.CodeOf(err) != c.code {
			t.Errorf("%s: err %v, want code %s", c.name, err, c.code)
		}
		if out.Len() != 0 {
			t.Errorf("%s: %d bytes written before the refusal", c.name, out.Len())
		}
	}
}

func TestKeyAt(t *testing.T) {
	d, err := (&Builder{Kind: KindNoRedirect, CatalogVersion: 1, Key: testKey, Entries: []Entry{
		{Name: w("a.example.ir")}, {Name: w("b.example.ir"), Exact: true}, {Name: w("c.example.ir")},
	}}).Build()
	if err != nil {
		t.Fatal(err)
	}
	tb, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	var got []uint64
	for i := 0; ; i++ {
		k, ok := tb.KeyAt(i)
		if !ok {
			if i != tb.Count() {
				t.Fatalf("KeyAt stopped at %d of %d", i, tb.Count())
			}
			break
		}
		if !tb.Contains(k) {
			t.Errorf("KeyAt(%d) is not a key of the table", i)
		}
		got = append(got, k)
	}
	if !sort.SliceIsSorted(got, func(i, j int) bool { return got[i] < got[j] }) || len(got) != 3 {
		t.Errorf("keys %v are not three ascending keys", got)
	}
	if _, ok := tb.KeyAt(-1); ok {
		t.Error("KeyAt(-1) answered")
	}
	// A filter table walks the same way, a service table with its 16-byte entry too.
	sd, _ := (&Builder{Kind: KindService, CatalogVersion: 1, Key: testKey, Entries: []Entry{{Name: w("a.example.com"), Wire: 1}, {Name: w("b.example.com"), Wire: 2}}}).Build()
	st, _ := Open(sd)
	if k, ok := st.KeyAt(1); !ok || !st.Contains(k) {
		t.Error("KeyAt on a service table")
	}
}

func TestNoRedirectKindRoundTripAndItsOwnFile(t *testing.T) {
	d, err := (&Builder{Kind: KindNoRedirect, CatalogVersion: 5, Key: testKey, Entries: []Entry{
		{Name: w("digikala.com")}, {Name: w("shop.example.com"), Exact: true}, {Name: w("digikala.com")},
	}}).Build()
	if err != nil {
		t.Fatal(err)
	}
	tb, err := Open(d)
	if err != nil {
		t.Fatal(err)
	}
	if tb.Kind() != KindNoRedirect || tb.Count() != 2 {
		t.Fatalf("kind %d count %d", tb.Kind(), tb.Count())
	}
	// The same bytes as a filter table but for the kind byte: a node can tell them apart
	// and a reader that opens one as the other fails on the kind, not on its content.
	f, _ := (&Builder{Kind: KindFilter, CatalogVersion: 5, Key: testKey, Entries: []Entry{
		{Name: w("digikala.com")}, {Name: w("shop.example.com"), Exact: true},
	}}).Build()
	if d[8] != 4 || f[8] != 1 || !bytes.Equal(d[9:], f[9:]) || !bytes.Equal(d[:8], f[:8]) {
		t.Error("a no-redirect table is a filter table with kind 4")
	}
	dup := append([]byte(nil), d...)
	bits := int(dup[10])
	body := (HeaderLen + 4*((1<<bits)+1) + 7) &^ 7
	copy(dup[body+8:body+16], dup[body:body+8])
	if _, err := Open(dup); reason.CodeOf(err) != reason.Unsorted {
		t.Errorf("a duplicate key in a no-redirect table: %v", err)
	}
}

func FuzzWriteKeysIsBuild(f *testing.F) {
	f.Add([]byte("a.example.com\nb.example.net\n"), true)
	f.Add([]byte{}, false)
	f.Fuzz(func(t *testing.T, raw []byte, exact bool) {
		var es []Entry
		var keys []uint64
		ml := 0
		for _, line := range strings.Split(string(raw), "\n") {
			n, err := names.FromString(line)
			if err != nil || n.IsRoot() {
				continue
			}
			wire := append([]byte(nil), n.Wire()...)
			es = append(es, Entry{Name: wire, Exact: exact})
			keys = append(keys, keyOf(wire, exact))
			ml = max(ml, n.Labels())
		}
		want, err := (&Builder{Kind: KindFilter, CatalogVersion: 2, Key: testKey, Entries: es}).Build()
		if err != nil {
			t.Fatal(err)
		}
		var got bytes.Buffer
		if err := WriteKeys(&got, KindFilter, 2, testKey, ml, sortedUnique(keys)); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), want) {
			t.Fatal("WriteKeys differs from Build")
		}
	})
}

// FuzzWriteCategoriesIsBuild holds the merge to Builder.Build on inputs a fuzzer picks. A
// line of the input is "<slot><name>": the slot byte picks one of four sources (two
// filters with masks 1 and 2, two services with categories 101 and 107, so a name can sit
// in several and the OR and the lowest-category rules both run), and an odd second byte
// makes a filter entry an exact one. This is the code with the offset folding and the heap
// merge, so it is the writer a fixed-seed property test guards least.
func FuzzWriteCategoriesIsBuild(f *testing.F) {
	f.Add([]byte("0a.example.com\n1a.example.com\n2a.example.com\n3a.example.com\n"))
	f.Add([]byte("0\x01x.example.net\n1b.example.net\n3b.example.net\n2b.example.net\n"))
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, raw []byte) {
		type src struct {
			fe   []Entry
			keys []uint64
			ml   int
		}
		var srcs [4]src
		var entries []Entry
		for _, line := range strings.Split(string(raw), "\n") {
			if len(line) < 2 {
				continue
			}
			slot, exact, text := int(line[0])&3, line[1]&1 == 1, line[2:]
			if slot >= 2 {
				exact, text = false, line[1:]
			}
			if slot < 2 && len(line) < 3 {
				continue
			}
			n, err := names.FromString(text)
			if err != nil || n.IsRoot() {
				continue
			}
			wire := append([]byte(nil), n.Wire()...)
			s := &srcs[slot]
			if slot < 2 {
				mask := uint32(1) << uint(slot)
				s.fe = append(s.fe, Entry{Name: wire, Exact: exact})
				entries = append(entries, Entry{Name: wire, Exact: exact, Mask: mask})
				continue
			}
			cat := []uint8{101, 107}[slot-2]
			s.keys = append(s.keys, keyOf(wire, false))
			s.ml = max(s.ml, n.Labels())
			entries = append(entries, Entry{Name: wire, SvcCat: cat})
		}
		var inputs []CategoryInput
		for slot, s := range srcs {
			switch {
			case slot < 2 && len(s.fe) > 0:
				data, err := (&Builder{Kind: KindFilter, CatalogVersion: 9, Key: testKey, Entries: s.fe}).Build()
				if err != nil {
					t.Fatal(err)
				}
				tb, err := Open(data)
				if err != nil {
					t.Fatal(err)
				}
				inputs = append(inputs, CategoryInput{Filter: tb, Mask: 1 << uint(slot)})
			case slot >= 2 && len(s.keys) > 0:
				inputs = append(inputs, CategoryInput{Keys: sortedUnique(s.keys), MaxLabels: s.ml, SvcCat: []uint8{101, 107}[slot-2]})
			}
		}
		want, err := (&Builder{Kind: KindCategory, CatalogVersion: 9, Key: testKey, Entries: entries}).Build()
		if err != nil {
			t.Fatal(err)
		}
		var got bytes.Buffer
		if err := WriteCategories(&got, 9, testKey, inputs); err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got.Bytes(), want) {
			t.Fatal("WriteCategories differs from Build")
		}
	})
}
