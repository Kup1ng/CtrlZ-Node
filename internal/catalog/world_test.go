package catalog

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
)

// world is one catalogue version as the hub holds it: the table files by hash, and the
// reference that names them. A different seed gives different bytes, so two worlds share no file.
type world struct {
	ref   *policyv1.CatalogRef
	files map[[32]byte][]byte
	key   [16]byte
}

func wireOf(s string) []byte { n := names.MustString(s); return append([]byte(nil), n.Wire()...) }

// newWorld builds a filter table, a service table (service 7: video.example as a suffix and
// api.video.example is not listed), a category table, a never-proxied table (bank.example as a
// domain, host.example as a host) and the Safe Search rewrite of google.com.
func newWorld(t testing.TB, version uint64, seed byte, extraBlocked ...string) *world {
	t.Helper()
	w := &world{files: map[[32]byte][]byte{}}
	for i := range w.key {
		w.key[i] = seed + byte(i) + 1
	}
	build := func(kind gtable.Kind, es []gtable.Entry) []byte {
		b, err := (&gtable.Builder{Kind: kind, CatalogVersion: version, Key: w.key, Entries: es}).Build()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	blocked := []gtable.Entry{{Name: wireOf("blocked.example")}}
	for _, x := range extraBlocked {
		blocked = append(blocked, gtable.Entry{Name: wireOf(x)})
	}
	ref := &policyv1.CatalogRef{CatalogVersion: version, Key: w.key[:], SysnamesVersion: 1}
	add := func(kind policyv1.TableKind, wireID uint32, data []byte) {
		h := sha256.Sum256(data)
		w.files[h] = data
		ref.Tables = append(ref.Tables, &policyv1.TableRef{WireId: wireID, Kind: kind, Hash: h[:], Size: uint64(len(data))})
	}
	add(policyv1.TableKind_TABLE_KIND_FILTER, policy.FilterWire(1, 1), build(gtable.KindFilter, blocked))
	add(policyv1.TableKind_TABLE_KIND_SERVICE, 0, build(gtable.KindService, []gtable.Entry{
		{Name: wireOf("video.example"), Wire: 7}, {Name: wireOf("only.host.example"), Wire: 7, Exact: true}, {Name: wireOf("chat.example"), Wire: 8}}))
	add(policyv1.TableKind_TABLE_KIND_CATEGORY, 0, build(gtable.KindCategory, []gtable.Entry{{Name: wireOf("video.example"), SvcCat: 101}}))
	add(policyv1.TableKind_TABLE_KIND_NO_REDIRECT, 0, build(gtable.KindNoRedirect, []gtable.Entry{
		{Name: wireOf("bank.example")}, {Name: wireOf("host.example"), Exact: true}}))
	ref.Rewrites = []*policyv1.RewriteRow{{Name: wireOf("google.com"), Target: wireOf("forcesafesearch.google.com"), Kind: policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH}}
	w.ref = ref
	return w
}

// install writes every file of the world into dir under its hash.
func (w *world) install(t testing.TB, dir string) {
	t.Helper()
	for h, b := range w.files {
		if err := os.WriteFile(PathOf(dir, h), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

// hashOfKind is the hash of the table of a kind (the first of a kind).
func (w *world) hashOfKind(k policyv1.TableKind) [32]byte {
	for _, t := range w.ref.Tables {
		if t.Kind == k {
			return [32]byte(t.Hash)
		}
	}
	panic("no such table")
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil }

func readFile(t testing.TB, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func tmpCatalogDir(t testing.TB) string {
	t.Helper()
	return filepath.Join(t.TempDir(), "catalog")
}

func mkdir(t testing.TB, p string) string {
	t.Helper()
	if err := os.MkdirAll(p, 0o750); err != nil {
		t.Fatal(err)
	}
	return p
}

func hashBytes(b []byte) [32]byte { return sha256.Sum256(b) }

func cloneRef(r *policyv1.CatalogRef) *policyv1.CatalogRef {
	return proto.Clone(r).(*policyv1.CatalogRef)
}

type blobFile struct {
	hash [32]byte
	data []byte
}

// buildEmptyNoRedirect is a valid kind 4 table with no entry, in the key and version of w.
func buildEmptyNoRedirect(t testing.TB, w *world) blobFile {
	t.Helper()
	b, err := (&gtable.Builder{Kind: gtable.KindNoRedirect, CatalogVersion: w.ref.CatalogVersion, Key: w.key}).Build()
	if err != nil {
		t.Fatal(err)
	}
	return blobFile{hash: sha256.Sum256(b), data: b}
}
