package catalog

import (
	"errors"
	"os"
	"runtime"
	"testing"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
)

func openWorld(t *testing.T, w *world) *Set {
	t.Helper()
	dir := mkdir(t, tmpCatalogDir(t))
	w.install(t, dir)
	s, err := Open(dir, w.ref, OpenOptions{VerifyHash: true})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func nm(s string) names.Name { return names.MustString(s) }

// A set holds the four kinds of table, the rewrite maps and the never-proxied list, and a name
// is judged by D42 through the list as a node reads it.
func TestOpenBuildsTheSet(t *testing.T) {
	w := newWorld(t, 5, 1)
	s := openWorld(t, w)
	if s.Version() != 5 || s.Policy.Version != 5 || s.Policy.Cat.Version != 5 {
		t.Fatalf("versions %d %d", s.Version(), s.Policy.Version)
	}
	c := s.Policy.Cat
	if c.Services == nil || c.Category == nil || c.NoRedirect == nil || c.Filters[policy.FilterWire(1, 1)] == nil || len(c.Filters) != 1 {
		t.Fatalf("tables: %+v", c)
	}
	if c.Key != w.key {
		t.Fatal("the catalogue key is not the reference's")
	}
	if got := c.Rewrite.SafeSearch[string(wireOf("google.com"))]; got.String() != "forcesafesearch.google.com" {
		t.Fatalf("rewrite: %v", got)
	}
	for name, want := range map[string]bool{
		"bank.example": true, "www.bank.example": true, "a.b.bank.example": true,
		"host.example": true, "sub.host.example": false, // a host entry is the name alone
		"shop.ir": true, "x.xn--mgba3a4f16a": true, // the two top-level domains need no row
		"example.com": false, "bank.example.com": false,
	} {
		if got := s.Policy.NeverProxied(nm(name)); got != want {
			t.Errorf("NeverProxied(%s) = %v, want %v", name, got, want)
		}
	}
}

// route.GeoSites over the set: geosite:ir and geosite:svc-<wire> (11.4).
func TestGeoSiteTags(t *testing.T) {
	s := openWorld(t, newWorld(t, 1, 2))
	has := func(tag, name string) bool { n := nm(name); return s.Has(tag, &n) }
	for _, c := range []struct {
		tag, name string
		want      bool
	}{
		{"geosite:ir", "digikala.ir", true},
		{"geosite:ir", "bank.example", true},
		{"geosite:ir", "x.bank.example", true},
		{"geosite:ir", "host.example", true},
		{"geosite:ir", "x.host.example", false},
		{"geosite:ir", "example.com", false},
		{"geosite:svc-7", "video.example", true},
		{"geosite:svc-7", "a.b.video.example", true},
		{"geosite:svc-7", "only.host.example", true},    // an exact entry
		{"geosite:svc-7", "x.only.host.example", false}, // and not below it
		{"geosite:svc-7", "chat.example", false},        // another service's name
		{"geosite:svc-8", "chat.example", true},         // that service has it
		{"geosite:svc-9", "video.example", false},       // no such service
		{"geosite:svc-07", "video.example", false},      // not the canonical decimal
		{"geosite:google", "video.example", false},      // a slug never reaches a node
		{"geosite:svc-7", "notvideo.example", false},    // a label is not a suffix
		{"geosite:svc-7", "example", false},
	} {
		if got := has(c.tag, c.name); got != c.want {
			t.Errorf("Has(%s, %s) = %v, want %v", c.tag, c.name, got, c.want)
		}
	}
	// A node with no set answers no, and so does a set with no service table.
	var none *Set
	n := nm("digikala.ir")
	if none.Has("geosite:ir", &n) {
		t.Error("a nil set answered yes")
	}
	if s.Has("geosite:ir", nil) {
		t.Error("a nil name answered yes")
	}
}

// Every way a set can be wrong is a refusal that names the file at fault, and nothing stays
// mapped (the second Open of the same directory would otherwise fail on a held file on Windows
// and leak on Linux; the test asserts what it can: the error and its code).
func TestOpenRefusals(t *testing.T) {
	type mut func(t *testing.T, dir string, w *world) *policyv1.CatalogRef
	other := newWorld(t, 5, 99) // another key, same version
	cases := map[string]struct {
		code string
		mut  mut
	}{
		"missing": {CodeMissing, func(t *testing.T, dir string, w *world) *policyv1.CatalogRef {
			os.Remove(PathOf(dir, w.hashOfKind(policyv1.TableKind_TABLE_KIND_SERVICE)))
			return w.ref
		}},
		"short file": {CodeSize, func(t *testing.T, dir string, w *world) *policyv1.CatalogRef {
			h := w.hashOfKind(policyv1.TableKind_TABLE_KIND_FILTER)
			os.WriteFile(PathOf(dir, h), w.files[h][:10], 0o640)
			return w.ref
		}},
		"flipped byte": {CodeHash, func(t *testing.T, dir string, w *world) *policyv1.CatalogRef {
			h := w.hashOfKind(policyv1.TableKind_TABLE_KIND_FILTER)
			b := append([]byte(nil), w.files[h]...)
			b[len(b)-1] ^= 1
			os.WriteFile(PathOf(dir, h), b, 0o640)
			return w.ref
		}},
		"bytes that hash right and do not open": {CodeOpen, func(t *testing.T, dir string, w *world) *policyv1.CatalogRef {
			h := w.hashOfKind(policyv1.TableKind_TABLE_KIND_FILTER)
			junk := make([]byte, len(w.files[h]))
			copy(junk, "NOPE")
			sum := hashBytes(junk)
			os.WriteFile(PathOf(dir, sum), junk, 0o640)
			ref := cloneRef(w.ref)
			ref.Tables[0].Hash = sum[:]
			return ref
		}},
		"a service table in the filter slot": {CodeMismatch, func(t *testing.T, dir string, w *world) *policyv1.CatalogRef {
			ref := cloneRef(w.ref)
			ref.Tables[0].Kind, ref.Tables[0].Hash, ref.Tables[0].Size = policyv1.TableKind_TABLE_KIND_FILTER, ref.Tables[1].Hash, ref.Tables[1].Size
			return ref
		}},
		"a table of another key": {CodeMismatch, func(t *testing.T, dir string, w *world) *policyv1.CatalogRef {
			other.install(t, dir)
			ref := cloneRef(w.ref)
			ref.Tables[1] = other.ref.Tables[1]
			return ref
		}},
		"a table of another version": {CodeMismatch, func(t *testing.T, dir string, w *world) *policyv1.CatalogRef {
			ref := cloneRef(w.ref)
			ref.CatalogVersion = 6
			return ref
		}},
		"an empty never-proxied list": {CodeSet, func(t *testing.T, dir string, w *world) *policyv1.CatalogRef {
			empty, err := (&gtable.Builder{Kind: gtable.KindNoRedirect, CatalogVersion: 5, Key: w.key}).Build()
			if err != nil {
				t.Fatal(err)
			}
			sum := hashBytes(empty)
			os.WriteFile(PathOf(dir, sum), empty, 0o640)
			ref := cloneRef(w.ref)
			ref.Tables[3].Hash, ref.Tables[3].Size = sum[:], uint64(len(empty))
			return ref
		}},
		"a zero key": {CodeReference, func(t *testing.T, dir string, w *world) *policyv1.CatalogRef {
			ref := cloneRef(w.ref)
			ref.Key = make([]byte, 16)
			return ref
		}},
		"a rewrite target outside the closed list": {CodeReference, func(t *testing.T, dir string, w *world) *policyv1.CatalogRef {
			ref := cloneRef(w.ref)
			ref.Rewrites[0].Target = wireOf("evil.example")
			return ref
		}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t, 5, 1)
			dir := mkdir(t, tmpCatalogDir(t))
			w.install(t, dir)
			ref := c.mut(t, dir, w)
			s, err := Open(dir, ref, OpenOptions{VerifyHash: true})
			var ce *Error
			if err == nil || !errors.As(err, &ce) || s != nil {
				t.Fatalf("a bad set was taken: %v", err)
			}
			if ce.Code != c.code {
				t.Fatalf("code %q, want %q", ce.Code, c.code)
			}
			switch c.code {
			case CodeMissing, CodeSize, CodeHash, CodeOpen, CodeMismatch:
				if !ce.HasFile() {
					t.Fatal("the refusal does not name its file")
				}
			}
			if c.code == CodeOpen && ce.Reason == "" {
				t.Fatal("no decoder reason for bytes that do not open")
			}
		})
	}
}

// dns does not hash: the agent did. gtable's own pass over the bytes still refuses a damaged one
// that the size lets through, and a flipped byte in the body of a table that still parses is the
// case the hash exists for.
func TestOpenWithoutHashTakesWhatGtableTakes(t *testing.T) {
	w := newWorld(t, 5, 1)
	dir := mkdir(t, tmpCatalogDir(t))
	w.install(t, dir)
	h := w.hashOfKind(policyv1.TableKind_TABLE_KIND_FILTER)
	b := append([]byte(nil), w.files[h]...)
	b[len(b)-1] ^= 0xff // an entry key: the table is still sorted or not
	os.WriteFile(PathOf(dir, h), b, 0o640)
	_, errNoHash := Open(dir, w.ref, OpenOptions{})
	_, errHash := Open(dir, w.ref, OpenOptions{VerifyHash: true})
	var ce *Error
	if !errors.As(errHash, &ce) || ce.Code != CodeHash {
		t.Fatalf("with the hash: %v", errHash)
	}
	// Without it the answer is gtable's alone: either a refusal by the decoder or a set; what
	// must never happen is a panic or a refusal under another code.
	if errNoHash != nil && (!errors.As(errNoHash, &ce) || ce.Code != CodeOpen) {
		t.Fatalf("without the hash: %v", errNoHash)
	}
}

// A table is a file the node opens by name: a link is not followed.
func TestOpenDoesNotFollowALink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("links need rights on Windows")
	}
	w := newWorld(t, 5, 1)
	dir := mkdir(t, tmpCatalogDir(t))
	w.install(t, dir)
	h := w.hashOfKind(policyv1.TableKind_TABLE_KIND_SERVICE)
	elsewhere := PathOf(t.TempDir(), h)
	os.WriteFile(elsewhere, w.files[h], 0o640)
	os.Remove(PathOf(dir, h))
	if err := os.Symlink(elsewhere, PathOf(dir, h)); err != nil {
		t.Skip("no symlinks here")
	}
	_, err := Open(dir, w.ref, OpenOptions{VerifyHash: true})
	var ce *Error
	if !errors.As(err, &ce) || ce.Code != CodeMissing {
		t.Fatalf("a linked table was taken: %v", err)
	}
}

// The agent's own check of one file.
func TestVerify(t *testing.T) {
	w := newWorld(t, 1, 1)
	dir := mkdir(t, tmpCatalogDir(t))
	w.install(t, dir)
	for _, f := range FilesOf(w.ref) {
		if err := Verify(PathOf(dir, f.Hash), f); err != nil {
			t.Fatalf("a good file: %v", err)
		}
	}
	f := FilesOf(w.ref)[0]
	if err := Verify(PathOf(dir, f.Hash), File{Hash: f.Hash, Size: f.Size + 1}); err == nil {
		t.Fatal("a wrong size passed")
	}
	if err := Verify(PathOf(dir, [32]byte{1}), f); err == nil {
		t.Fatal("a missing file passed")
	}
}

func TestFilesOfAreDistinctAndPathsFollowTables(t *testing.T) {
	w := newWorld(t, 1, 1)
	// Two tables with the same bytes are one file.
	ref := cloneRef(w.ref)
	ref.Tables = append(ref.Tables, &policyv1.TableRef{WireId: policy.FilterWire(2, 1), Kind: policyv1.TableKind_TABLE_KIND_FILTER, Hash: ref.Tables[0].Hash, Size: ref.Tables[0].Size})
	if len(FilesOf(ref)) != 4 || len(Paths("/x", ref)) != 5 {
		t.Fatalf("%d files, %d paths", len(FilesOf(ref)), len(Paths("/x", ref)))
	}
	if Paths("/x", ref)[4] != Paths("/x", ref)[0] {
		t.Fatal("equal tables did not give one path")
	}
}
