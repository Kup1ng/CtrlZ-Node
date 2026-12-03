package catalog

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
)

// Limits of p6-catalog 11.3 (D31).
const (
	// FetchParallel is how many files are fetched at once.
	FetchParallel = 2
	// SetTimeout is the time one attempt may take to fetch what a set is missing.
	SetTimeout = 15 * time.Minute
	// BackoffMin and BackoffMax bound the wait between two attempts.
	BackoffMin = time.Second
	BackoffMax = 5 * time.Minute
	// MinFree is the free space under which nothing is fetched: the disk also holds the state,
	// the log and the images, and a full disk costs more than a late catalogue.
	MinFree uint64 = 2 << 30
	// FirstSetWait is how long the first image waits for the first set (D31).
	FirstSetWait = 10 * time.Minute
)

// Fixed names inside the directory besides the files named by hash.
const (
	useFile  = "use.ref"
	prevFile = "prev.ref"
	badFile  = "bad.ref"
	refMagic = "CZCR"
	badMagic = "CZBR"
	partExt  = ".part"
	badExt   = ".bad"
	modeFile = 0o640
)

// Source is where the files come from: the hub's FetchBlob over the transfer connection.
type Source interface {
	// OpenAt streams the file with hash h from offset. limit is the most the caller will read;
	// a source may use it to stop early. ctx ends the transfer.
	OpenAt(ctx context.Context, h [32]byte, offset uint64, limit int64) (io.ReadCloser, error)
}

// Config is what a Manager needs. Everything that touches the outside is a function, so a test
// supplies a fake of each and the agent supplies its own.
type Config struct {
	// Dir is catalog/ of the store and W the writer of the store.
	Dir string
	W   *fsx.Writer
	// Source gives the files. Required.
	Source Source
	// Serve hands a set that was judged usable to dns, with the path of each of its tables. It
	// is called once per set, from the manager's goroutine, and must not block.
	Serve func(ref *policyv1.CatalogRef, paths []string)
	// Quarantine says that bytes which hash as the hub named them were set aside because the
	// decoder refused them; the agent turns it into a QuarantineReport of scope blob.
	Quarantine func(file [32]byte, code reason.Code)
	// Alert and Clear raise and end a condition of the node by a code of the agent's alert list.
	Alert func(code, detail string)
	Clear func(code string)
	// Decoder names the decoder that judges the tables (the build of the node). A reference set
	// aside is remembered across restarts for as long as it is the same, so a restart does not fetch
	// and refuse the same table again, and a new build, which may take what the old one refused,
	// tries again.
	Decoder string
	// FreeBytes is the free space of the disk the directory is on; nil means no limit (a test).
	FreeBytes func(dir string) (uint64, error)
	// Tuning for tests: zero takes the limits above.
	MinFree    uint64
	Parallel   int
	SetTimeout time.Duration
	BackoffMin time.Duration
	BackoffMax time.Duration
}

// Alert codes the manager raises; they are the agent's own words.
const (
	AlertDisk    = "catalog_disk"
	AlertRefused = "catalog_refused"
	AlertFetch   = "catalog_fetch"
)

// Manager keeps the node's files of the catalogue and decides which set is served. It never
// serves a set it did not open itself, and it never serves one that was not whole.
type Manager struct {
	cfg Config

	// afterMap is a test seam handed to the judging Open; nil in production.
	afterMap func(path string)

	mu      sync.Mutex
	target  *policyv1.CatalogRef // the reference of the log, what the node wants to serve
	use     *policyv1.CatalogRef // what dns was told to serve
	prev    *policyv1.CatalogRef // the one before it, the fallback of a corrupt current set
	bad     map[string]bool      // references judged bad in this run, by key (11.3, Judging)
	have    map[[32]byte]bool    // files verified in this run
	cancel  context.CancelFunc   // of the pass that is fetching, ended by a newer target
	working string               // key of the target that pass works on
	fails   int
	wake    chan struct{}
}

// New returns a Manager. Start loads what the last run left; Run does the work.
func New(cfg Config) *Manager {
	if cfg.W == nil {
		cfg.W = &fsx.Writer{}
	}
	if cfg.Parallel <= 0 {
		cfg.Parallel = FetchParallel
	}
	if cfg.SetTimeout <= 0 {
		cfg.SetTimeout = SetTimeout
	}
	if cfg.BackoffMin <= 0 {
		cfg.BackoffMin = BackoffMin
	}
	if cfg.BackoffMax <= 0 {
		cfg.BackoffMax = BackoffMax
	}
	if cfg.MinFree == 0 {
		cfg.MinFree = MinFree
	}
	if cfg.Alert == nil {
		cfg.Alert = func(string, string) {}
	}
	if cfg.Clear == nil {
		cfg.Clear = func(string) {}
	}
	return &Manager{cfg: cfg, bad: map[string]bool{}, have: map[[32]byte]bool{}, wake: make(chan struct{}, 1)}
}

// refKey names a reference by its bytes, for the set of references judged bad.
func refKey(ref *policyv1.CatalogRef) string {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(ref)
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return string(s[:])
}

// Ready reports whether a set is being served: the first image of a new node waits for it.
func (m *Manager) Ready() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.use != nil
}

// Serving is the reference of the set dns was told to serve, nil when none.
func (m *Manager) Serving() *policyv1.CatalogRef {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.use
}

// SetTarget gives the manager the reference of the log: the latest one an entry or a snapshot
// carried. A reference that differs from the one a pass is working on replaces it, and the pass
// is ended so the files of the old one are not fetched for nothing (11.3, Fetch).
func (m *Manager) SetTarget(ref *policyv1.CatalogRef) {
	if ref != nil {
		ref = proto.Clone(ref).(*policyv1.CatalogRef)
	}
	m.mu.Lock()
	changed := !proto.Equal(m.target, ref)
	m.target = ref
	if changed && m.cancel != nil && m.working != refKey(ref) {
		m.cancel()
	}
	m.mu.Unlock()
	// Only a new reference wakes the loop: the agent calls this after every apply, and a wake
	// resets the backoff, so a log that moves while a table cannot be fetched would otherwise
	// retry (and download again) at the rate of the log.
	if changed {
		m.poke()
	}
}

func (m *Manager) poke() {
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// ---- start

// Start serves what the last run left, before the first image is handed to dns: the set in use,
// checked by hash and opened; when that does not hold, the one before it. A file that fails its
// hash is removed so the next pass fetches it again. It reports whether a set is being served.
func (m *Manager) Start() bool {
	use, prev := m.loadRef(useFile), m.loadRef(prevFile)
	m.loadBad()
	for i, ref := range []*policyv1.CatalogRef{use, prev} {
		if ref == nil {
			continue
		}
		if m.isBad(ref) {
			// Refused by this decoder in an earlier run and already reported: not opened again.
			m.cfg.Alert(AlertRefused, "the catalogue set was refused")
			continue
		}
		// report is true: a refused stored set is told to the hub like any other (the Control
		// client exists when this runs, and holds the report until it is connected).
		if !m.judge(ref, true) {
			continue
		}
		m.serve(ref)
		m.mu.Lock()
		m.use = ref
		if i == 0 {
			m.prev = prev
		}
		m.mu.Unlock()
		m.gc()
		return true
	}
	m.gc()
	return false
}

// loadRef reads one of the two references the manager keeps. A file that does not read, is not
// sealed, does not decode or does not validate is no reference.
func (m *Manager) loadRef(name string) *policyv1.CatalogRef {
	b, err := os.ReadFile(filepath.Join(m.cfg.Dir, name))
	if err != nil || len(b) > 4<<20 {
		return nil
	}
	body, err := fsx.Unseal(refMagic, b)
	if err != nil {
		return nil
	}
	ref := &policyv1.CatalogRef{}
	if proto.Unmarshal(body, ref) != nil || wire.ValidateCatalog(ref) != nil || len(ref.Tables) == 0 {
		return nil
	}
	return ref
}

func (m *Manager) saveRef(name string, ref *policyv1.CatalogRef) error {
	p := filepath.Join(m.cfg.Dir, name)
	if ref == nil {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(ref)
	if err != nil {
		return err
	}
	return m.cfg.W.WriteFile(p, fsx.Seal(refMagic, b), 0o600)
}

// ---- the pass

// Run converges until ctx ends: it works toward the target, waits after a failure by a growing
// delay (1 s to 5 min), and sleeps until a new target while there is nothing to do.
func (m *Manager) Run(ctx context.Context) {
	for ctx.Err() == nil {
		err := m.Converge(ctx)
		var wait time.Duration
		m.mu.Lock()
		if err != nil && ctx.Err() == nil {
			m.fails++
			wait = m.cfg.BackoffMin << min(m.fails-1, 20)
			if wait > m.cfg.BackoffMax || wait <= 0 {
				wait = m.cfg.BackoffMax
			}
		} else {
			m.fails = 0
		}
		m.mu.Unlock()
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-m.wake:
				// A new target is a new chance: the backoff is for the same one.
				m.mu.Lock()
				m.fails = 0
				m.mu.Unlock()
			case <-t.C:
			}
			t.Stop()
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		}
	}
}

var errNoSpace = errors.New("catalog: not enough free space to fetch")

// Converge makes one pass toward the target: it fetches what is missing, judges the set and, if
// it is usable, serves it. It returns nil when there is nothing more to do now (no target, the
// target is served, or it was judged bad and waits for another), and an error for a pass that
// must be tried again.
func (m *Manager) Converge(ctx context.Context) error {
	m.mu.Lock()
	want := m.target
	if want == nil || proto.Equal(m.use, want) {
		m.mu.Unlock()
		return nil
	}
	if m.bad[refKey(want)] {
		m.mu.Unlock()
		m.cfg.Alert(AlertRefused, "the catalogue set was refused")
		return nil
	}
	key := refKey(want)
	pctx, cancel := context.WithCancel(ctx)
	m.cancel, m.working = cancel, key
	m.mu.Unlock()
	defer func() {
		cancel()
		m.mu.Lock()
		m.cancel, m.working = nil, ""
		m.mu.Unlock()
	}()

	if err := m.fetchMissing(pctx, want); err != nil {
		if pctx.Err() != nil && ctx.Err() == nil {
			return nil // a newer target ended this pass; the loop starts the next
		}
		return err
	}
	if !m.judge(want, true) {
		m.mu.Lock()
		stillWanted := m.target != nil && refKey(m.target) == key
		bad := m.bad[key]
		m.mu.Unlock()
		if !stillWanted || bad {
			return nil
		}
		return errors.New("catalog: the set is not whole yet")
	}
	m.mu.Lock()
	if m.target == nil || refKey(m.target) != key {
		m.mu.Unlock()
		return nil // replaced while it was judged; the files stay for the next one
	}
	prev := m.use
	m.mu.Unlock()
	// The references are written before dns is told: a crash in between restarts onto the new
	// set, which is whole, and never onto one that was served and forgotten.
	if err := m.saveRef(useFile, want); err != nil {
		m.cfg.Alert(AlertFetch, "the catalogue reference could not be written")
	}
	if err := m.saveRef(prevFile, prev); err != nil {
		m.cfg.Alert(AlertFetch, "the catalogue reference could not be written")
	}
	m.serve(want)
	// Ready turns true only after dns was told, so the first image, which waits for it, is
	// always sent after the set it needs (the socket keeps the order).
	m.mu.Lock()
	m.prev, m.use = prev, want
	m.mu.Unlock()
	m.gc()
	m.cfg.Clear(AlertDisk)
	m.cfg.Clear(AlertRefused)
	m.cfg.Clear(AlertFetch)
	return nil
}

func (m *Manager) serve(ref *policyv1.CatalogRef) {
	if m.cfg.Serve != nil {
		m.cfg.Serve(ref, Paths(m.cfg.Dir, ref))
	}
}

// judge checks the files of ref by hash and opens the set once under recover, then lets it go
// (dns opens its own). A file that is missing or is not what its hash says is removed so the
// next pass fetches it. Bytes that hash right and do not open are set aside, reported, and the
// reference is marked bad until another arrives. It reports whether the set can be served.
func (m *Manager) judge(ref *policyv1.CatalogRef, report bool) bool {
	for _, f := range FilesOf(ref) {
		if !m.verified(f) {
			return false // verified removed the file that failed, so the next pass fetches it
		}
	}
	// Every file was just hashed (or was in this run), so the open does not hash them again.
	set, err := Open(m.cfg.Dir, ref, OpenOptions{afterMap: m.afterMap})
	if err == nil {
		_ = set.Close()
		return true
	}
	var ce *Error
	if !errors.As(err, &ce) {
		return false
	}
	switch ce.Code {
	case CodeOpen, CodeMismatch:
		m.setAside(ref, ce, report)
	case CodeSet, CodeReference, CodePanic:
		m.markBad(ref)
		if report {
			m.cfg.Alert(AlertRefused, "the catalogue set was refused")
		}
	default:
		// missing, size, hash: the disk changed under us; remove the file and try again.
		if ce.HasFile() {
			m.forget(ce.File)
		}
	}
	return false
}

// verified checks one file against its hash and size and removes it when it fails.
func (m *Manager) verified(f File) bool {
	m.mu.Lock()
	ok := m.have[f.Hash]
	m.mu.Unlock()
	if ok {
		return true
	}
	err := Verify(PathOf(m.cfg.Dir, f.Hash), f)
	if err != nil {
		var ce *Error
		if errors.As(err, &ce) && (ce.Code == CodeSize || ce.Code == CodeHash) {
			_ = os.Remove(PathOf(m.cfg.Dir, f.Hash))
		}
		return false
	}
	m.mu.Lock()
	m.have[f.Hash] = true
	m.mu.Unlock()
	return true
}

func (m *Manager) forget(h [32]byte) {
	m.mu.Lock()
	delete(m.have, h)
	m.mu.Unlock()
	_ = os.Remove(PathOf(m.cfg.Dir, h))
}

// setAside moves bytes that gtable refused to name.bad, keeps them as evidence for as long as the
// reference is wanted, and tells the hub once. The reference is not fetched again until another
// one arrives or the agent restarts with a decoder that may have changed.
func (m *Manager) setAside(ref *policyv1.CatalogRef, ce *Error, report bool) {
	m.markBad(ref)
	m.mu.Lock()
	delete(m.have, ce.File)
	m.mu.Unlock()
	p := PathOf(m.cfg.Dir, ce.File)
	if err := os.Rename(p, p+badExt); err != nil {
		_ = os.Remove(p)
	}
	if report {
		code := ce.Reason
		if code == "" {
			code = reason.BadSection
		}
		if m.cfg.Quarantine != nil {
			m.cfg.Quarantine(ce.File, code)
		}
		m.cfg.Alert(AlertRefused, "a catalogue table was refused by the decoder")
	}
}

// ---- references set aside, kept across restarts

func (m *Manager) decoderID() []byte {
	h := sha256.Sum256([]byte(m.cfg.Decoder))
	return h[:]
}

func (m *Manager) isBad(ref *policyv1.CatalogRef) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bad[refKey(ref)]
}

// markBad records that the decoder refused ref, in memory and on disk.
func (m *Manager) markBad(ref *policyv1.CatalogRef) {
	m.mu.Lock()
	m.bad[refKey(ref)] = true
	body := m.decoderID()
	for k := range m.bad {
		if len(k) == 32 {
			body = append(body, k...)
		}
	}
	m.mu.Unlock()
	// A write that fails costs one more fetch after a restart, which is no worse than before.
	_ = m.cfg.W.WriteFile(filepath.Join(m.cfg.Dir, badFile), fsx.Seal(badMagic, body), 0o600)
}

// loadBad reads the references an earlier run set aside. A file written by another decoder says
// nothing: the new decoder tries them again.
func (m *Manager) loadBad() {
	b, err := os.ReadFile(filepath.Join(m.cfg.Dir, badFile))
	if err != nil || len(b) > 1<<20 {
		return
	}
	body, err := fsx.Unseal(badMagic, b)
	if err != nil || len(body) < 32 || len(body)%32 != 0 || string(body[:32]) != string(m.decoderID()) {
		return
	}
	m.mu.Lock()
	for i := 32; i < len(body); i += 32 {
		m.bad[string(body[i:i+32])] = true
	}
	m.mu.Unlock()
}

// fetchMissing fetches every file of ref that is not whole on disk, two at a time, under the
// 15 minute limit of one attempt.
func (m *Manager) fetchMissing(ctx context.Context, ref *policyv1.CatalogRef) error {
	var missing []File
	var need uint64
	for _, f := range FilesOf(ref) {
		if !m.verified(f) {
			missing = append(missing, f)
			need += f.Size
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if m.cfg.FreeBytes != nil {
		free, err := m.cfg.FreeBytes(m.cfg.Dir)
		if err != nil || free < m.cfg.MinFree {
			m.cfg.Alert(AlertDisk, "less than 2 GiB is free; the catalogue is not fetched")
			return errNoSpace
		}
		m.cfg.Clear(AlertDisk)
	}
	ctx, cancel := context.WithTimeout(ctx, m.cfg.SetTimeout)
	defer cancel()
	sem := make(chan struct{}, m.cfg.Parallel)
	var wg sync.WaitGroup
	var emu sync.Mutex
	var first error
	for _, f := range missing {
		select {
		case sem <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Add(1)
		go func(f File) {
			defer wg.Done()
			defer func() { <-sem }()
			err := m.fetchOne(ctx, f)
			if err != nil {
				emu.Lock()
				if first == nil {
					first = err
				}
				emu.Unlock()
			}
		}(f)
	}
	wg.Wait()
	if first != nil {
		if ctx.Err() == nil {
			m.cfg.Alert(AlertFetch, "a catalogue table could not be fetched")
		}
		return first
	}
	return nil
}

// fetchOne brings one file to its final name: bytes to name.part from the offset the part
// already has, then size and SHA-256, a sync and a rename. A short part is kept for the next
// attempt, a part that is too long or does not hash is thrown away.
func (m *Manager) fetchOne(ctx context.Context, f File) (err error) {
	final := PathOf(m.cfg.Dir, f.Hash)
	part := final + partExt
	var off uint64
	if st, serr := os.Lstat(part); serr == nil {
		if !st.Mode().IsRegular() || uint64(st.Size()) > f.Size {
			_ = os.Remove(part)
		} else {
			off = uint64(st.Size())
		}
	}
	if off < f.Size {
		if err := m.download(ctx, f, part, off); err != nil {
			return err
		}
	}
	// The part is whole by size now: judge it by its hash before it gets its name.
	pf, err := os.Open(part)
	if err != nil {
		return err
	}
	h, n, err := hashOf(pf)
	_ = pf.Close()
	if err != nil {
		return err
	}
	if uint64(n) != f.Size || h != f.Hash {
		_ = os.Remove(part)
		return errors.New("catalog: a fetched table does not hash to its name")
	}
	if err := os.Chmod(part, modeFile); err != nil {
		return err
	}
	if err := m.cfg.W.RenameFile(part, final); err != nil {
		return err
	}
	m.mu.Lock()
	m.have[f.Hash] = true
	m.mu.Unlock()
	return nil
}

// download appends the rest of the file to the part. It reads at most one byte more than the
// file needs, so a hub that sends too much is seen and not kept.
func (m *Manager) download(ctx context.Context, f File, part string, off uint64) error {
	want := int64(f.Size - off)
	rc, err := m.cfg.Source.OpenAt(ctx, f.Hash, off, want+1)
	if err != nil {
		return err
	}
	defer rc.Close()
	out, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	n, cerr := io.Copy(out, io.LimitReader(rc, want+1))
	if serr := out.Sync(); cerr == nil {
		cerr = serr
	}
	if xerr := out.Close(); cerr == nil {
		cerr = xerr
	}
	switch {
	case n > want:
		_ = os.Remove(part)
		return errors.New("catalog: the hub sent more than the file holds")
	case cerr != nil:
		return cerr
	case n < want:
		return fmt.Errorf("catalog: the hub ended the file early")
	}
	return nil
}

// ---- keeping the directory tidy

// gc deletes what the node no longer needs: every file but those of the set in use, the one
// before it and the target (with its parts and the bytes set aside), and the two references.
// A file dns still has mapped stays readable to dns until it unmaps it.
func (m *Manager) gc() {
	m.mu.Lock()
	keep := map[string]bool{useFile: true, prevFile: true, badFile: true}
	add := func(ref *policyv1.CatalogRef, parts bool) {
		for _, f := range FilesOf(ref) {
			n := Name(f.Hash)
			keep[n] = true
			if parts {
				keep[n+partExt], keep[n+badExt] = true, true
			}
		}
	}
	add(m.use, false)
	add(m.prev, false)
	add(m.target, true)
	m.mu.Unlock()
	ents, err := os.ReadDir(m.cfg.Dir)
	if err != nil {
		return
	}
	for _, e := range ents {
		name := e.Name()
		if keep[name] || strings.Contains(name, ".tmp-") {
			continue // a temporary of fsx is cleaned by the store at start
		}
		_ = os.Remove(filepath.Join(m.cfg.Dir, name))
	}
}
