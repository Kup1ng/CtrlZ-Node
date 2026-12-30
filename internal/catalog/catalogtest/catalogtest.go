// Package catalogtest builds small catalogue versions for the tests of the packages that serve
// them: the real CZGT bytes of a filter, a service, a category and a never-proxied table, and the
// reference that names them. Nothing here is used outside tests.
package catalogtest

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
)

// World is one catalogue version as the hub holds it.
type World struct {
	Ref   *policyv1.CatalogRef
	Files map[[32]byte][]byte
	Key   [16]byte
}

// FilterWire is the wire id of the one filter table of a World (filter 1, mode 1).
var FilterWire = policy.FilterWire(1, 1)

func wireOf(s string) []byte { n := names.MustString(s); return append([]byte(nil), n.Wire()...) }

// New builds a version. A different seed gives a different key and so different bytes. The tables:
//
//	filter 1/1:     blocked.example (suffix) plus the given extra names
//	service 7:      video.example (suffix), only.host.example (exact); service 8: chat.example
//	category:       video.example as service category 101
//	never-proxied:  bank.example (domain), host.example (host)
//
// and the Safe Search rewrite of google.com.
func New(t testing.TB, version uint64, seed byte, extraBlocked ...string) *World {
	t.Helper()
	w := &World{Files: map[[32]byte][]byte{}}
	for i := range w.Key {
		w.Key[i] = seed + byte(i) + 1
	}
	build := func(kind gtable.Kind, es []gtable.Entry) []byte {
		b, err := (&gtable.Builder{Kind: kind, CatalogVersion: version, Key: w.Key, Entries: es}).Build()
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	blocked := []gtable.Entry{{Name: wireOf("blocked.example")}}
	for _, x := range extraBlocked {
		blocked = append(blocked, gtable.Entry{Name: wireOf(x)})
	}
	ref := &policyv1.CatalogRef{CatalogVersion: version, Key: w.Key[:], SysnamesVersion: 1}
	add := func(kind policyv1.TableKind, wireID uint32, data []byte) {
		h := sha256.Sum256(data)
		w.Files[h] = data
		ref.Tables = append(ref.Tables, &policyv1.TableRef{WireId: wireID, Kind: kind, Hash: h[:], Size: uint64(len(data))})
	}
	add(policyv1.TableKind_TABLE_KIND_FILTER, FilterWire, build(gtable.KindFilter, blocked))
	add(policyv1.TableKind_TABLE_KIND_SERVICE, 0, build(gtable.KindService, []gtable.Entry{
		{Name: wireOf("video.example"), Wire: 7}, {Name: wireOf("only.host.example"), Wire: 7, Exact: true}, {Name: wireOf("chat.example"), Wire: 8}}))
	add(policyv1.TableKind_TABLE_KIND_CATEGORY, 0, build(gtable.KindCategory, []gtable.Entry{{Name: wireOf("video.example"), SvcCat: 101}}))
	add(policyv1.TableKind_TABLE_KIND_NO_REDIRECT, 0, build(gtable.KindNoRedirect, []gtable.Entry{
		{Name: wireOf("bank.example")}, {Name: wireOf("host.example"), Exact: true}}))
	ref.Rewrites = []*policyv1.RewriteRow{{Name: wireOf("google.com"), Target: wireOf("forcesafesearch.google.com"), Kind: policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH}}
	w.Ref = ref
	return w
}

// Install writes every file of the world into dir under its hash, as the agent keeps them.
func (w *World) Install(t testing.TB, dir string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	for h, b := range w.Files {
		if err := os.WriteFile(filepath.Join(dir, hex(h)), b, 0o640); err != nil {
			t.Fatal(err)
		}
	}
}

func hex(h [32]byte) string {
	const d = "0123456789abcdef"
	out := make([]byte, 64)
	for i, b := range h {
		out[2*i], out[2*i+1] = d[b>>4], d[b&15]
	}
	return string(out)
}
