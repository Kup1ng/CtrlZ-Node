// Package catalog is the node's side of the catalogue (p6-catalog 11.3 and 11.4): the files of
// one catalogue version, how a set of them is opened and judged, the geosite tags it answers,
// and (manager.go) how the agent fetches them.
//
// Who does what. The agent fetches and stores the files and judges that a set can be used;
// dns opens the same files, swaps one pointer and acknowledges. Neither holds the log. A set
// is never edited: a new version is a new Set, and the old one is closed 60 s after the
// swap, longer than any query or Domain Test (CloseDelay).
//
// Why the care. The tables are the only data a node reads that the panel builds daily from
// third-party lists, and a node that stops answering over a bad list is worse than one that
// does not use it. So a file is opened under recover, checked against the reference (size,
// kind, key, version) and, in the agent, against its hash, and a set that fails any of it is
// not taken: the one in use stays.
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

// CloseDelay is how long a replaced set stays mapped (11.3, Serving).
const CloseDelay = 60 * time.Second

// IranTag is the geosite tag of the two Iranian top-level domains and the never-proxied list
// (11.4). Every other tag a node judges is geosite:svc-<wire>.
const IranTag = "geosite:ir"

// Codes of a refusal. They go to dns's catalog_ack and, with a file's hash, to the
// QuarantineReport, so they are plain counter names and never carry a path.
const (
	CodeReference = "reference" // wire.ValidateCatalog refused the reference
	CodeMissing   = "missing"   // a file is not there, or is not a regular file
	CodeSize      = "size"      // a file's size is not the reference's
	CodeHash      = "hash"      // a file does not hash to its name
	CodeOpen      = "open"      // the bytes are what the hub said and gtable does not take them
	CodeMismatch  = "mismatch"  // a table is not of the kind, key or version the reference names
	CodeSet       = "set"       // the tables do not make a catalogue (policy.NewCatalog, NewCatalogSet)
	CodePath      = "path"      // dns: a path in the message is not where the agent keeps the file
	CodePanic     = "panic"
	CodeFault     = "fault" // reading a mapped file faulted (a failing disk): the file is dropped and fetched again
	CodeIO        = "io"    // opening, seeking or mapping a file failed for a reason that says nothing about the file (descriptors, memory, permission): nothing is removed
)

// Error says why a set was not taken. File is the hash of the file at fault, zero when the
// fault is the set's as a whole.
type Error struct {
	Code string
	File [32]byte
	// Reason is the decoder's code when gtable refused the bytes, for the QuarantineReport.
	Reason reason.Code
}

func (e *Error) Error() string { return "catalog: set refused (" + e.Code + ")" }

// HasFile reports whether the error names one file.
func (e *Error) HasFile() bool { return e.File != [32]byte{} }

// File is one distinct file of a reference: tables with the same bytes are one file.
type File struct {
	Hash [32]byte
	Size uint64
}

// FilesOf lists the distinct files of a reference, in the order of its tables.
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

// Name is the file name of a table: the lower-case hex of its SHA-256.
func Name(h [32]byte) string { return hex.EncodeToString(h[:]) }

// PathOf is where the file with hash h is, in the directory dir (catalog/ of the store).
func PathOf(dir string, h [32]byte) string { return filepath.Join(dir, Name(h)) }

// Paths gives the path of each table of ref in dir, in the order of ref.Tables: the second half
// of the catalog message.
func Paths(dir string, ref *policyv1.CatalogRef) []string {
	out := make([]string, 0, len(ref.GetTables()))
	for _, t := range ref.GetTables() {
		if len(t.Hash) == 32 {
			out = append(out, PathOf(dir, [32]byte(t.Hash)))
		}
	}
	return out
}

// Set is one opened catalogue version. Policy is what the query path reads; the rest keeps the
// mappings alive. A Set is read by any number of queries at once and changed by none.
type Set struct {
	// Policy is the set of the shared evaluator: the opened tables, the never-proxied list and
	// the version. Its NeverProxied answers true for a set with no list (D42 fails closed).
	Policy *policy.CatalogSet
	// Ref is the reference the set was opened from.
	Ref *policyv1.CatalogRef

	maps []mapping
}

// Version is the catalog_version of the set.
func (s *Set) Version() uint64 { return s.Ref.GetCatalogVersion() }

// Close unmaps the files. The caller closes a set only once no query can still read it
// (CloseDelay after a swap). Closing twice is harmless.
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

// OpenOptions are the two ways dns and the agent differ.
type OpenOptions struct {
	// VerifyHash hashes each file against its name. The agent does, when it judges a set and at
	// start; dns does not, because the agent hashed the file before it named it and the only
	// writer of the directory is the agent. gtable.Open still reads every byte of the file.
	VerifyHash bool

	// afterMap is a test seam, called with the path of each table just mapped.
	afterMap func(path string)
	// open is a test seam for the open of a file; nil is openRegular.
	open func(path string) (*os.File, error)
}

// Open opens every table of ref from dir and builds the set. It runs under recover: whatever
// the files hold, it returns an *Error and no panic. Nothing is left mapped on an error.
func Open(dir string, ref *policyv1.CatalogRef, opt OpenOptions) (set *Set, err error) {
	var maps []mapping
	var cur [32]byte // the file being opened, for a fault
	// A read of a mapped page that the disk cannot give is a SIGBUS, which kills the process unless
	// the goroutine asked for a panic instead. It is the goroutine's own setting, put back at the end.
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
			// gtable.Open reads every byte of the file but recovers every panic itself, and would
			// turn a fault into CodeOpen: a good table set aside for good and reported as hostile.
			// The first touch of each page is made here, where the fault is still a fault.
			touchPages(m.data)
			var oerr error
			if t, oerr = gtable.Open(m.data); oerr != nil {
				return nil, &Error{Code: CodeOpen, File: h, Reason: reason.CodeOf(oerr)}
			}
			opened[h] = t
		}
		// The table must be what the reference says it is, not only a table: a filter in the
		// service slot, or another version's key, would make every probe miss silently.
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

// touchPages reads one byte of every page of b. Under Open's panic-on-fault a page the disk cannot
// give panics here, in code that classifies it as CodeFault (drop the file and fetch it again).
//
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
	return sum // returned so the reads are live
}

// isFault reports whether a recovered value is the panic of an access to an address the process
// could not read (the runtime's error carries the address), as opposed to a bug of the decoder.
func isFault(r any) bool {
	_, ok := r.(interface{ Addr() uintptr })
	return ok
}

// rewriteOf builds the exact-name tables of Safe Search and Restricted YouTube from the
// reference. Keys are canonical wire names (the evaluator looks up string(n.Wire())).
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

// Has implements route.GeoSites over the set (11.4). geosite:ir is the two Iranian top-level
// domains and the never-proxied list; geosite:svc-<wire> is the domains of that service, read
// from the service table the way the evaluator reads it (a suffix entry covers the name and
// everything under it, an exact entry the name alone). Any other tag is unknown here: the hub
// turns a slug into its wire id before the tag reaches a node, so an unknown tag matches
// nothing. A nil set answers no (a node with no set), as the interface needs.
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

// serviceHas reports whether service wire owns the name n or a suffix of it in the table.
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

// Verify hashes the file at path and checks its size. It reads the file once, through the same
// no-link, regular-file open that Open uses.
func Verify(path string, f File) error { return verifyWith(path, f, nil) }

func verifyWith(path string, f File, open func(string) (*os.File, error)) error {
	m, err := mapFile(path, f.Size, true, f.Hash, open)
	if err != nil {
		return err
	}
	return m.close()
}

// hashOf is the SHA-256 of a reader, for the fetch's own check of a file it just wrote.
func hashOf(r io.Reader) ([32]byte, int64, error) {
	h := sha256.New()
	n, err := io.Copy(h, r)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out, n, err
}
