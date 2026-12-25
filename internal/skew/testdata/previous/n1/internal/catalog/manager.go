package catalog

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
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

const (
	FetchParallel = 2

	SetTimeout = 15 * time.Minute

	BackoffMin = time.Second
	BackoffMax = 5 * time.Minute

	MinFree uint64 = 2 << 30

	FirstSetWait = 10 * time.Minute
)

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

type Source interface {
	OpenAt(ctx context.Context, h [32]byte, offset uint64, limit int64) (io.ReadCloser, error)
}

type Config struct {
	Dir string
	W   *fsx.Writer

	Source Source

	Serve func(ref *policyv1.CatalogRef, paths []string) error

	Quarantine func(file [32]byte, code reason.Code)

	Alert func(code, detail string)
	Clear func(code string)

	Decoder string

	FreeBytes func(dir string) (uint64, error)

	MinFree    uint64
	Parallel   int
	SetTimeout time.Duration
	BackoffMin time.Duration
	BackoffMax time.Duration
}

const (
	AlertDisk    = "catalog_disk"
	AlertRefused = "catalog_refused"
	AlertFetch   = "catalog_fetch"
)

type Manager struct {
	cfg Config

	afterMap func(path string)

	open func(path string) (*os.File, error)

	mu      sync.Mutex
	target  *policyv1.CatalogRef
	use     *policyv1.CatalogRef
	prev    *policyv1.CatalogRef
	bad     map[string]bool
	have    map[[32]byte]bool
	ioFault bool
	cancel  context.CancelFunc
	working string
	fails   int
	wake    chan struct{}
}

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

func refKey(ref *policyv1.CatalogRef) string {
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(ref)
	if err != nil {
		return ""
	}
	s := sha256.Sum256(b)
	return string(s[:])
}

func (m *Manager) Ready() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.use != nil
}

func (m *Manager) Serving() *policyv1.CatalogRef {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.use
}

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

func (m *Manager) Start() bool {
	use, prev := m.loadRef(useFile), m.loadRef(prevFile)

	for _, n := range []string{useFile, prevFile} {
		_ = os.Chmod(filepath.Join(m.cfg.Dir, n), modeFile)
	}
	m.loadBad()
	m.mu.Lock()
	m.ioFault = false
	m.mu.Unlock()
	for i, ref := range []*policyv1.CatalogRef{use, prev} {
		if ref == nil {
			continue
		}
		if m.isBad(ref) {

			m.cfg.Alert(AlertRefused, "the catalogue set was refused")
			continue
		}

		if !m.judge(ref, true) {
			continue
		}
		if !m.serve(ref) {
			continue
		}
		m.mu.Lock()
		m.use = ref
		if i == 0 {
			m.prev = prev
		}
		m.mu.Unlock()
		m.gc()
		return true
	}

	m.mu.Lock()
	io := m.ioFault
	m.mu.Unlock()
	if !io {
		m.gc()
	}
	return false
}

func LoadStored(dir string) (use, prev *policyv1.CatalogRef) {
	return readRef(dir, useFile), readRef(dir, prevFile)
}

func (m *Manager) loadRef(name string) *policyv1.CatalogRef { return readRef(m.cfg.Dir, name) }

func readRef(dir, name string) *policyv1.CatalogRef {
	b, err := os.ReadFile(filepath.Join(dir, name))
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

	return m.cfg.W.WriteFile(p, fsx.Seal(refMagic, b), modeFile)
}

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

func (m *Manager) Converge(ctx context.Context) error {
	m.mu.Lock()
	want := m.target
	if want == nil {
		m.mu.Unlock()
		return nil
	}
	if proto.Equal(m.use, want) {
		m.mu.Unlock()

		m.cfg.Clear(AlertDisk)
		m.cfg.Clear(AlertRefused)
		m.cfg.Clear(AlertFetch)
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
			return nil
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
		return nil
	}
	prev, oldPrev := m.use, m.prev
	m.mu.Unlock()

	if err := m.saveRef(useFile, want); err != nil {
		m.cfg.Alert(AlertFetch, "the catalogue reference could not be written")
	}
	if err := m.saveRef(prevFile, prev); err != nil {
		m.cfg.Alert(AlertFetch, "the catalogue reference could not be written")
	}
	if !m.serve(want) {

		_ = m.saveRef(useFile, prev)
		_ = m.saveRef(prevFile, oldPrev)
		return nil
	}

	m.mu.Lock()
	m.prev, m.use = prev, want
	m.mu.Unlock()
	m.gc()
	m.cfg.Clear(AlertDisk)
	m.cfg.Clear(AlertRefused)
	m.cfg.Clear(AlertFetch)
	return nil
}

func (m *Manager) serve(ref *policyv1.CatalogRef) bool {
	if m.cfg.Serve == nil {
		return true
	}
	if err := m.cfg.Serve(ref, Paths(m.cfg.Dir, ref)); err != nil {
		m.markBad(ref)
		m.cfg.Alert(AlertRefused, "the catalogue set could not be handed to dns")
		return false
	}
	return true
}

func (m *Manager) judge(ref *policyv1.CatalogRef, report bool) bool {
	for _, f := range FilesOf(ref) {
		if err := m.verify(f); err != nil {

			m.noteIO(err)
			return false
		}
	}

	set, err := Open(m.cfg.Dir, ref, OpenOptions{afterMap: m.afterMap, open: m.open})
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
	case CodeIO:

		m.noteIO(err)
	default:

		if ce.HasFile() {
			m.forget(ce.File)
		}
	}
	return false
}

func (m *Manager) noteIO(err error) {
	var ce *Error
	if errors.As(err, &ce) && ce.Code == CodeIO {
		m.mu.Lock()
		m.ioFault = true
		m.mu.Unlock()

		m.cfg.Alert(AlertFetch, "catalogue files could not be read")
	}
}

func (m *Manager) verified(f File) bool { return m.verify(f) == nil }

func (m *Manager) verify(f File) error {
	m.mu.Lock()
	ok := m.have[f.Hash]
	m.mu.Unlock()
	if ok {
		return nil
	}
	err := verifyWith(PathOf(m.cfg.Dir, f.Hash), f, m.open)
	if err != nil {
		var ce *Error
		if errors.As(err, &ce) && (ce.Code == CodeSize || ce.Code == CodeHash) {
			_ = os.Remove(PathOf(m.cfg.Dir, f.Hash))
		}
		return err
	}
	m.mu.Lock()
	m.have[f.Hash] = true
	m.mu.Unlock()
	return nil
}

func (m *Manager) forget(h [32]byte) {
	m.mu.Lock()
	delete(m.have, h)
	m.mu.Unlock()
	_ = os.Remove(PathOf(m.cfg.Dir, h))
}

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

func (m *Manager) decoderID() []byte {
	h := sha256.Sum256([]byte(m.cfg.Decoder))
	return h[:]
}

func (m *Manager) isBad(ref *policyv1.CatalogRef) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.bad[refKey(ref)]
}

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

	_ = m.cfg.W.WriteFile(filepath.Join(m.cfg.Dir, badFile), fsx.Seal(badMagic, body), 0o600)
}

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

func (m *Manager) fetchMissing(ctx context.Context, ref *policyv1.CatalogRef) error {
	var missing []File
	var need uint64
	for _, f := range FilesOf(ref) {
		if err := m.verify(f); err != nil {
			var ce *Error
			if errors.As(err, &ce) && ce.Code == CodeIO {

				m.noteIO(err)
				return err
			}
			missing = append(missing, f)
			need += f.Size - partBytes(PathOf(m.cfg.Dir, f.Hash)+partExt, f.Size)
		}
	}
	if len(missing) == 0 {
		return nil
	}
	if m.cfg.FreeBytes != nil {

		free, err := m.cfg.FreeBytes(m.cfg.Dir)
		if err != nil || free < m.cfg.MinFree || free-m.cfg.MinFree < need {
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

func partBytes(part string, size uint64) uint64 {
	st, err := os.Lstat(part)
	if err != nil || !st.Mode().IsRegular() || uint64(st.Size()) > size {
		return 0
	}
	return uint64(st.Size())
}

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
			continue
		}
		_ = os.Remove(filepath.Join(m.cfg.Dir, name))

		if len(name) == 2*len([32]byte{}) {
			if b, err := hex.DecodeString(name); err == nil {
				m.mu.Lock()
				delete(m.have, [32]byte(b))
				m.mu.Unlock()
			}
		}
	}
}
