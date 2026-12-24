package catalog

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime/debug"
	"time"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/noredirect"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
	"github.com/Kup1ng/CtrlZ-Shared/route"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

const CloseDelay = 60 * time.Second

const IranTag = "geosite:ir"

const (
	CodeReference = "reference"
	CodeMissing   = "missing"
	CodeSize      = "size"
	CodeHash      = "hash"
	CodeOpen      = "open"
	CodeMismatch  = "mismatch"
	CodeSet       = "set"
	CodePath      = "path"
	CodePanic     = "panic"
	CodeFault     = "fault"
	CodeIO        = "io"
)

type Error struct {
	Code string
	File [32]byte

	Reason reason.Code
}

func (e *Error) Error() string { return "catalog: set refused (" + e.Code + ")" }

func (e *Error) HasFile() bool { return e.File != [32]byte{} }

type File struct {
	Hash [32]byte
	Size uint64
}

func FilesOf(ref *policyv1.CatalogRef) []File {
	var out []File
	seen := map[[32]byte]bool{}
	for _, t := range ref.GetTables() {
		if len(t.Hash) != 32 {
			continue
		}
		h := [32]byte(t.Hash)
		if seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, File{Hash: h, Size: t.Size})
	}
	return out
}

func Name(h [32]byte) string { return hex.EncodeToString(h[:]) }

func PathOf(dir string, h [32]byte) string { return filepath.Join(dir, Name(h)) }

func Paths(dir string, ref *policyv1.CatalogRef) []string {
	out := make([]string, 0, len(ref.GetTables()))
	for _, t := range ref.GetTables() {
		if len(t.Hash) == 32 {
			out = append(out, PathOf(dir, [32]byte(t.Hash)))
		}
	}
	return out
}

type Set struct {
	Policy *policy.CatalogSet

	Ref *policyv1.CatalogRef

	maps []mapping
}

func (s *Set) Version() uint64 { return s.Ref.GetCatalogVersion() }

func (s *Set) Close() error {
	if s == nil {
		return nil
	}
	var first error
	for i := range s.maps {
		if err := s.maps[i].close(); err != nil && first == nil {
			first = err
		}
	}
	s.maps = nil
	return first
}

type OpenOptions struct {
	VerifyHash bool

	afterMap func(path string)

	open func(path string) (*os.File, error)
}

func Open(dir string, ref *policyv1.CatalogRef, opt OpenOptions) (set *Set, err error) {
	var maps []mapping
	var cur [32]byte

	defer debug.SetPanicOnFault(debug.SetPanicOnFault(true))
	defer func() {
		if r := recover(); r != nil {
			if isFault(r) {
				set, err = nil, &Error{Code: CodeFault, File: cur}
			} else {
				set, err = nil, &Error{Code: CodePanic}
			}
		}
		if err != nil {
			for i := range maps {
				_ = maps[i].close()
			}
		}
	}()
	if ref == nil || wire.ValidateCatalog(ref) != nil {
		return nil, &Error{Code: CodeReference}
	}
	var (
		services, category, noRedirect *gtable.Table
		filters                        = map[uint32]*gtable.Table{}
		opened                         = map[[32]byte]*gtable.Table{}
	)
	for _, tr := range ref.Tables {
		h := [32]byte(tr.Hash)
		cur = h
		t, ok := opened[h]
		if !ok {
			m, merr := mapFile(PathOf(dir, h), tr.Size, opt.VerifyHash, h, opt.open)
			if merr != nil {
				return nil, merr
			}
			maps = append(maps, m)
			if opt.afterMap != nil {
				opt.afterMap(PathOf(dir, h))
			}

			touchPages(m.data)
			var oerr error
			if t, oerr = gtable.Open(m.data); oerr != nil {
				return nil, &Error{Code: CodeOpen, File: h, Reason: reason.CodeOf(oerr)}
			}
			opened[h] = t
		}

		if gtable.Kind(tr.Kind) != t.Kind() || t.Key() != [16]byte(ref.Key) || t.CatalogVersion() != ref.CatalogVersion {
			return nil, &Error{Code: CodeMismatch, File: h}
		}
		switch tr.Kind {
		case policyv1.TableKind_TABLE_KIND_FILTER:
			filters[tr.WireId] = t
		case policyv1.TableKind_TABLE_KIND_SERVICE:
			services = t
		case policyv1.TableKind_TABLE_KIND_CATEGORY:
			category = t
		case policyv1.TableKind_TABLE_KIND_NO_REDIRECT:
			noRedirect = t
		}
	}
	rw, rerr := rewriteOf(ref)
	if rerr != nil {
		return nil, &Error{Code: CodeReference}
	}
	cat, cerr := policy.NewCatalog(services, filters, category, noRedirect, rw)
	if cerr != nil {
		return nil, &Error{Code: CodeSet}
	}
	cs, cerr := policy.NewCatalogSet(cat)
	if cerr != nil {
		return nil, &Error{Code: CodeSet}
	}
	return &Set{Policy: cs, Ref: proto.Clone(ref).(*policyv1.CatalogRef), maps: maps}, nil
}

//go:noinline
func touchPages(b []byte) uint32 {
	var sum uint32
	step := os.Getpagesize()
	for i := 0; i < len(b); i += step {
		sum += uint32(b[i])
	}
	if len(b) > 0 {
		sum += uint32(b[len(b)-1])
	}
	return sum
}

func isFault(r any) bool {
	_, ok := r.(interface{ Addr() uintptr })
	return ok
}

func rewriteOf(ref *policyv1.CatalogRef) (policy.Rewrite, error) {
	rw := policy.Rewrite{SafeSearch: map[string]names.Name{}, YouTube: map[string]names.Name{}}
	for _, r := range ref.Rewrites {
		target, err := names.FromCanonicalWire(r.Target)
		if err != nil {
			return rw, err
		}
		switch r.Kind {
		case policyv1.RewriteKind_REWRITE_KIND_SAFE_SEARCH:
			rw.SafeSearch[string(r.Name)] = target
		case policyv1.RewriteKind_REWRITE_KIND_YOUTUBE:
			rw.YouTube[string(r.Name)] = target
		default:
			return rw, errors.New("catalog: rewrite of an unknown kind")
		}
	}
	return rw, nil
}

func (s *Set) Has(tag string, n *names.Name) bool {
	if s == nil || s.Policy == nil || n == nil {
		return false
	}
	if tag == IranTag {
		return noredirect.NameIn(*n, s.Policy.NoRedirect)
	}
	wireID, ok := route.ParseServiceTag(tag)
	if !ok || s.Policy.Cat == nil || s.Policy.Cat.Services == nil {
		return false
	}
	return serviceHas(s.Policy.Cat.Services, wireID, n)
}

var _ route.GeoSites = (*Set)(nil)

func serviceHas(t *gtable.Table, wireID uint32, n *names.Name) bool {
	top := n.Labels()
	if m := t.MaxLabels(); m < top {
		top = m
	}
	found := false
	for k := top; k >= 1 && !found; k-- {
		h := names.Hash64(t.Key(), n.SuffixWire(k))
		visit := func(key uint64) {
			t.Services(key, func(w uint32) bool {
				if w == wireID {
					found = true
				}
				return !found
			})
		}
		if k == n.Labels() {
			visit(names.ExactKey(h))
		}
		if !found {
			visit(names.SuffixKey(h))
		}
	}
	return found
}

func Verify(path string, f File) error { return verifyWith(path, f, nil) }

func verifyWith(path string, f File, open func(string) (*os.File, error)) error {
	m, err := mapFile(path, f.Size, true, f.Hash, open)
	if err != nil {
		return err
	}
	return m.close()
}

func hashOf(r io.Reader) ([32]byte, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, n, err
}
