package catalog

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
)

// hub is a fake of the hub's FetchBlob: files by hash, a record of each request, and the faults a
// test turns on.
type hub struct {
	mu    sync.Mutex
	files map[[32]byte][]byte
	opens []opened
	// cutAfter ends a stream with an error after that many bytes of the first request of each file
	// (0 means no cut); cutOnce makes the cut happen once.
	cutAfter int
	cutDone  map[[32]byte]bool
	extra    bool          // sends one byte more than the file
	block    chan struct{} // when set, a request waits for it (or its context)
	inflight atomic.Int32
	maxSeen  atomic.Int32
	failFrom int // the first failFrom opens fail
}

type opened struct {
	h      [32]byte
	offset uint64
	limit  int64
}

func newHub(ws ...*world) *hub {
	h := &hub{files: map[[32]byte][]byte{}, cutDone: map[[32]byte]bool{}}
	for _, w := range ws {
		h.add(w)
	}
	return h
}

func (h *hub) add(w *world) {
	for k, v := range w.files {
		h.files[k] = v
	}
}

func (h *hub) count() int { h.mu.Lock(); defer h.mu.Unlock(); return len(h.opens) }

func (h *hub) OpenAt(ctx context.Context, hash [32]byte, offset uint64, limit int64) (io.ReadCloser, error) {
	h.mu.Lock()
	h.opens = append(h.opens, opened{hash, offset, limit})
	n := len(h.opens)
	data, ok := h.files[hash]
	cut := h.cutAfter > 0 && !h.cutDone[hash]
	if cut {
		h.cutDone[hash] = true
	}
	block, extra, failFrom := h.block, h.extra, h.failFrom
	h.mu.Unlock()
	if n <= failFrom {
		return nil, errors.New("hub down")
	}
	if !ok || offset > uint64(len(data)) {
		return nil, errors.New("not found")
	}
	cur := h.inflight.Add(1)
	for {
		m := h.maxSeen.Load()
		if cur <= m || h.maxSeen.CompareAndSwap(m, cur) {
			break
		}
	}
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
			h.inflight.Add(-1)
			return nil, ctx.Err()
		}
	}
	body := data[offset:]
	if extra {
		body = append(append([]byte(nil), body...), 0)
	}
	var r io.Reader = bytes.NewReader(body)
	if cut {
		r = io.MultiReader(bytes.NewReader(body[:min(h.cutAfter, len(body))]), errReader{errors.New("stream reset")})
	}
	return &closer{r: r, done: func() { h.inflight.Add(-1) }}, nil
}

type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

type closer struct {
	r    io.Reader
	done func()
	once sync.Once
}

func (c *closer) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *closer) Close() error               { c.once.Do(c.done); return nil }

// rig is a manager over a temp directory with recording callbacks.
type rig struct {
	t     *testing.T
	dir   string
	hub   *hub
	m     *Manager
	mu    sync.Mutex
	serve []*policyv1.CatalogRef
	paths [][]string
	quar  []quarantined
	alert []string
	clear []string
	free  uint64
	// serveErr makes Serve refuse every set, as the agent does for a message its socket will not carry.
	serveErr error
}

type quarantined struct {
	file [32]byte
	code reason.Code
}

func newRig(t *testing.T, h *hub, tweak ...func(*Config)) *rig {
	t.Helper()
	r := &rig{t: t, dir: mkdir(t, tmpCatalogDir(t)), hub: h, free: 100 << 30}
	r.build(tweak...)
	return r
}

func (r *rig) build(tweak ...func(*Config)) {
	cfg := Config{
		Dir: r.dir, Source: r.hub,
		Serve: func(ref *policyv1.CatalogRef, paths []string) error {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.serveErr != nil {
				return r.serveErr
			}
			r.serve, r.paths = append(r.serve, ref), append(r.paths, paths)
			return nil
		},
		Quarantine: func(f [32]byte, c reason.Code) {
			r.mu.Lock()
			r.quar = append(r.quar, quarantined{f, c})
			r.mu.Unlock()
		},
		Alert:      func(c, _ string) { r.mu.Lock(); r.alert = append(r.alert, c); r.mu.Unlock() },
		Clear:      func(c string) { r.mu.Lock(); r.clear = append(r.clear, c); r.mu.Unlock() },
		FreeBytes:  func(string) (uint64, error) { r.mu.Lock(); defer r.mu.Unlock(); return r.free, nil },
		BackoffMin: time.Millisecond, BackoffMax: 5 * time.Millisecond,
	}
	for _, f := range tweak {
		f(&cfg)
	}
	r.m = New(cfg)
}

func (r *rig) served() []*policyv1.CatalogRef {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*policyv1.CatalogRef(nil), r.serve...)
}

func (r *rig) alerts() string { r.mu.Lock(); defer r.mu.Unlock(); return strings.Join(r.alert, ",") }

func (r *rig) converge(w *world) error {
	r.t.Helper()
	r.m.SetTarget(w.ref)
	return r.m.Converge(context.Background())
}

func (r *rig) mustServe(w *world) {
	r.t.Helper()
	if err := r.converge(w); err != nil {
		r.t.Fatalf("Converge: %v", err)
	}
	if s := r.m.Serving(); s == nil || s.CatalogVersion != w.ref.CatalogVersion {
		r.t.Fatalf("serving %v, want version %d", s.GetCatalogVersion(), w.ref.CatalogVersion)
	}
}

// The first set: every file is fetched, the set is opened, dns is told with the path of each table,
// the references are kept and the manager says it is ready.
func TestFetchJudgeAndServe(t *testing.T) {
	w1 := newWorld(t, 1, 1)
	r := newRig(t, newHub(w1))
	if r.m.Ready() {
		t.Fatal("ready with nothing served")
	}
	r.mustServe(w1)
	if !r.m.Ready() || len(r.served()) != 1 || !proto.Equal(r.served()[0], w1.ref) {
		t.Fatalf("served %v", r.served())
	}
	for i, tr := range w1.ref.Tables {
		if want := PathOf(r.dir, [32]byte(tr.Hash)); r.paths[0][i] != want {
			t.Errorf("path %d is %s", i, r.paths[0][i])
		}
		if !bytes.Equal(readFile(t, r.paths[0][i]), w1.files[[32]byte(tr.Hash)]) {
			t.Errorf("table %d is not what the hub sent", i)
		}
	}
	if !exists(filepath.Join(r.dir, useFile)) || exists(filepath.Join(r.dir, prevFile)) {
		t.Fatal("the references on disk are wrong after the first set")
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(r.paths[0][0])
		if st.Mode().Perm() != 0o640 {
			t.Errorf("a table is mode %v, dns needs the group to read it", st.Mode().Perm())
		}
	}
	// Nothing more is fetched or served for the same target.
	n := r.hub.count()
	if err := r.m.Converge(context.Background()); err != nil || r.hub.count() != n || len(r.served()) != 1 {
		t.Fatalf("a second pass did work: %v", err)
	}
}

// Four distinct files are fetched two at a time (11.3, Fetch).
func TestFetchesTwoFilesAtOnce(t *testing.T) {
	w := newWorld(t, 1, 1)
	h := newHub(w)
	h.block = make(chan struct{})
	r := newRig(t, h)
	go func() {
		for i := 0; i < 400 && h.inflight.Load() < 2; i++ {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(50 * time.Millisecond) // a third request, if one were allowed, shows now
		close(h.block)
	}()
	r.mustServe(w)
	if got := h.maxSeen.Load(); got != 2 {
		t.Fatalf("at most %d files at once, want 2", got)
	}
}

// A part left by a cut is resumed at its offset, and a stream cut in the middle keeps what it got.
func TestResumeFromAPartAndAfterACut(t *testing.T) {
	w := newWorld(t, 1, 1)
	f := FilesOf(w.ref)[0]
	data := w.files[f.Hash]
	h := newHub(w)
	r := newRig(t, h)
	part := PathOf(r.dir, f.Hash) + partExt
	if err := os.WriteFile(part, data[:len(data)/2], 0o600); err != nil {
		t.Fatal(err)
	}
	r.mustServe(w)
	var seen bool
	for _, o := range h.opens {
		if o.h == f.Hash {
			seen = true
			if o.offset != uint64(len(data)/2) || o.limit != int64(len(data)-len(data)/2)+1 {
				t.Fatalf("resumed at %d with limit %d", o.offset, o.limit)
			}
		}
	}
	if !seen || exists(part) {
		t.Fatalf("the part was not used or was left behind (seen %v)", seen)
	}

	// A cut: the first attempt ends early, keeps the bytes it got, the next one resumes there.
	w2 := newWorld(t, 2, 2)
	h2 := newHub(w2)
	h2.cutAfter = 20
	r2 := newRig(t, h2, func(c *Config) { c.Parallel = 1 })
	r2.m.SetTarget(w2.ref)
	if err := r2.m.Converge(context.Background()); err == nil {
		t.Fatal("a cut stream was taken as a whole file")
	}
	if r2.m.Ready() {
		t.Fatal("served after a failed pass")
	}
	if err := r2.m.Converge(context.Background()); err != nil {
		t.Fatalf("second attempt: %v", err)
	}
	if !r2.m.Ready() {
		t.Fatal("not served after the resume")
	}
	var resumed bool
	for _, o := range h2.opens {
		resumed = resumed || o.offset == 20
	}
	if !resumed {
		t.Fatalf("no request resumed at the 20 bytes already held: %+v", h2.opens)
	}
}

// What is not whole or not right is never kept: more bytes than the file holds, a part that is too
// long, and bytes that do not hash to the name.
func TestWrongBytesAreNeverKept(t *testing.T) {
	w := newWorld(t, 1, 1)
	f := FilesOf(w.ref)[0]

	h := newHub(w)
	h.extra = true
	r := newRig(t, h)
	r.m.SetTarget(w.ref)
	if err := r.m.Converge(context.Background()); err == nil || r.m.Ready() {
		t.Fatalf("a hub that sent one byte too many was taken: %v", err)
	}
	if exists(PathOf(r.dir, f.Hash)) || exists(PathOf(r.dir, f.Hash)+partExt) {
		t.Fatal("the overlong file or its part was kept")
	}

	// The hub sends other bytes of the right size: the hash refuses them and the part goes.
	h2 := newHub(w)
	bad := append([]byte(nil), w.files[f.Hash]...)
	bad[3] ^= 1
	h2.files[f.Hash] = bad
	r2 := newRig(t, h2)
	r2.m.SetTarget(w.ref)
	if err := r2.m.Converge(context.Background()); err == nil || r2.m.Ready() {
		t.Fatalf("bytes of another hash were taken: %v", err)
	}
	if exists(PathOf(r2.dir, f.Hash)) || exists(PathOf(r2.dir, f.Hash)+partExt) {
		t.Fatal("bytes that do not hash to their name were kept")
	}

	// A part longer than the file is thrown away and the file fetched from the start.
	h3 := newHub(w)
	r3 := newRig(t, h3)
	os.WriteFile(PathOf(r3.dir, f.Hash)+partExt, bytes.Repeat([]byte{1}, int(f.Size)+5), 0o600)
	r3.mustServe(w)
	for _, o := range h3.opens {
		if o.h == f.Hash && o.offset != 0 {
			t.Fatalf("resumed at %d from a part that was too long", o.offset)
		}
	}
}

// A file that is on disk and rotted is fetched again, not trusted.
func TestARottedFileIsFetchedAgain(t *testing.T) {
	w := newWorld(t, 1, 1)
	h := newHub(w)
	r := newRig(t, h)
	w.install(t, r.dir)
	f := FilesOf(w.ref)[1]
	b := append([]byte(nil), w.files[f.Hash]...)
	b[len(b)/2] ^= 0xff
	os.WriteFile(PathOf(r.dir, f.Hash), b, 0o640)
	r.mustServe(w)
	if h.count() != 1 || h.opens[0].h != f.Hash {
		t.Fatalf("requests: %+v", h.opens)
	}
}

// A newer reference replaces the target: the pass for the old one ends and its files are not
// fetched for nothing.
func TestANewerTargetReplacesThePass(t *testing.T) {
	w1, w2 := newWorld(t, 1, 1), newWorld(t, 2, 2)
	h := newHub(w1, w2)
	h.block = make(chan struct{})
	r := newRig(t, h)
	r.m.SetTarget(w1.ref)
	done := make(chan error, 1)
	go func() { done <- r.m.Converge(context.Background()) }()
	for i := 0; i < 400 && h.inflight.Load() == 0; i++ {
		time.Sleep(5 * time.Millisecond)
	}
	r.m.SetTarget(w2.ref)
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the replaced pass reported %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the pass for the old reference was not ended")
	}
	if r.m.Ready() {
		t.Fatal("the old set was served")
	}
	close(h.block)
	if err := r.m.Converge(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := r.m.Serving(); s.GetCatalogVersion() != 2 {
		t.Fatalf("serving %v", s.GetCatalogVersion())
	}
	for _, f := range FilesOf(w1.ref) {
		if exists(PathOf(r.dir, f.Hash)) || exists(PathOf(r.dir, f.Hash)+partExt) {
			t.Fatal("a file of the replaced reference was kept")
		}
	}
}

// The set in use and the one before it stay on disk and the rest goes (11.3, Fetch).
func TestTheSetInUseAndThePreviousStay(t *testing.T) {
	ws := []*world{newWorld(t, 1, 1), newWorld(t, 2, 2), newWorld(t, 3, 3)}
	r := newRig(t, newHub(ws...))
	for _, w := range ws[:2] {
		r.mustServe(w)
	}
	has := func(w *world) bool {
		for _, f := range FilesOf(w.ref) {
			if !exists(PathOf(r.dir, f.Hash)) {
				return false
			}
		}
		return true
	}
	if !has(ws[0]) || !has(ws[1]) {
		t.Fatal("the previous or the current set is not on disk")
	}
	r.mustServe(ws[2])
	if has(ws[0]) || exists(PathOf(r.dir, FilesOf(ws[0].ref)[0].Hash)) {
		t.Fatal("the set before the previous one was kept")
	}
	if !has(ws[1]) || !has(ws[2]) {
		t.Fatal("the previous or the current set was removed")
	}
	// Nothing but the tables and the two references is in the directory.
	ents, _ := os.ReadDir(r.dir)
	for _, e := range ents {
		if _, ok := parseName(e.Name()); !ok && e.Name() != useFile && e.Name() != prevFile {
			t.Errorf("stray file %s", e.Name())
		}
	}
}

func parseName(s string) ([32]byte, bool) {
	var h [32]byte
	if len(s) != 64 {
		return h, false
	}
	for i := 0; i < 32; i++ {
		var b byte
		for _, c := range []byte(s[2*i : 2*i+2]) {
			b <<= 4
			switch {
			case c >= '0' && c <= '9':
				b |= c - '0'
			case c >= 'a' && c <= 'f':
				b |= c - 'a' + 10
			default:
				return h, false
			}
		}
		h[i] = b
	}
	return h, true
}

// A restart serves the stored set before anything else, and a fresh manager with nothing on disk
// serves nothing.
func TestStartServesTheStoredSet(t *testing.T) {
	w1, w2 := newWorld(t, 1, 1), newWorld(t, 2, 2)
	h := newHub(w1, w2)
	r := newRig(t, h)
	if r.m.Start() {
		t.Fatal("served with nothing on disk")
	}
	r.mustServe(w1)
	r.mustServe(w2)
	n := h.count()

	r2 := &rig{t: t, dir: r.dir, hub: h, free: 100 << 30}
	r2.build()
	if !r2.m.Start() || !r2.m.Ready() {
		t.Fatal("the stored set was not served at start")
	}
	if s := r2.served(); len(s) != 1 || s[0].CatalogVersion != 2 {
		t.Fatalf("served at start: %v", s)
	}
	// With the target the same, nothing is fetched.
	r2.m.SetTarget(w2.ref)
	if err := r2.m.Converge(context.Background()); err != nil || h.count() != n {
		t.Fatalf("a restart fetched again: %v", err)
	}
}

// A current set that is corrupt on disk falls back to the previous one, whole, and is fetched again.
func TestStartFallsBackToThePreviousSetAndFetchesTheCurrentAgain(t *testing.T) {
	w1, w2 := newWorld(t, 1, 1), newWorld(t, 2, 2)
	h := newHub(w1, w2)
	r := newRig(t, h)
	r.mustServe(w1)
	r.mustServe(w2)
	f := FilesOf(w2.ref)[0]
	b := readFile(t, PathOf(r.dir, f.Hash))
	b[len(b)-2] ^= 0x55
	os.WriteFile(PathOf(r.dir, f.Hash), b, 0o640)

	r2 := &rig{t: t, dir: r.dir, hub: h, free: 100 << 30}
	r2.build()
	if !r2.m.Start() {
		t.Fatal("no set was served although the previous one is whole")
	}
	if s := r2.served(); len(s) != 1 || s[0].CatalogVersion != 1 {
		t.Fatalf("served at start: %v", s)
	}
	if exists(PathOf(r.dir, f.Hash)) {
		t.Fatal("the corrupt file was left in place")
	}
	// The log still wants version 2: it is fetched again and served.
	r2.m.SetTarget(w2.ref)
	if err := r2.m.Converge(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := r2.served(); len(s) != 2 || s[1].CatalogVersion != 2 {
		t.Fatalf("served: %v", s)
	}
}

// Bytes that match their hash and do not open are set aside, reported once, and the reference is not
// fetched again until another one arrives (11.3, Judging).
func TestBytesThatHashRightAndDoNotOpenAreSetAside(t *testing.T) {
	w := newWorld(t, 1, 1)
	// The hub's file for the filter is junk of the right size, and the reference names its hash.
	f := FilesOf(w.ref)[0]
	junk := make([]byte, f.Size)
	copy(junk, "JUNK")
	sum := hashBytes(junk)
	bad := cloneRef(w.ref)
	bad.Tables[0].Hash = sum[:]
	h := newHub(w)
	h.files[sum] = junk
	r := newRig(t, h)
	r.m.SetTarget(bad)
	if err := r.m.Converge(context.Background()); err != nil {
		t.Fatalf("a refused set is not a retry: %v", err)
	}
	if r.m.Ready() || len(r.served()) != 0 {
		t.Fatal("a set that does not open was served")
	}
	r.mu.Lock()
	q := append([]quarantined(nil), r.quar...)
	r.mu.Unlock()
	if len(q) != 1 || q[0].file != sum || q[0].code == "" {
		t.Fatalf("quarantine reports: %+v", q)
	}
	if exists(PathOf(r.dir, sum)) || !exists(PathOf(r.dir, sum)+badExt) {
		t.Fatal("the bytes were not set aside")
	}
	if !strings.Contains(r.alerts(), AlertRefused) {
		t.Fatalf("alerts: %s", r.alerts())
	}
	n := h.count()
	if err := r.m.Converge(context.Background()); err != nil || h.count() != n || len(r.quar) != 1 {
		t.Fatal("the same reference was tried again")
	}
	// Another reference is a new chance.
	r.mustServe(w)
}

// A set that does not make a catalogue (the never-proxied list is empty: the builder fetched
// nothing) is refused and the one in use stays: D42 does not fail open.
func TestAnEmptyNeverProxiedListIsRefusedAndTheOldSetStays(t *testing.T) {
	w1 := newWorld(t, 1, 1)
	w2 := newWorld(t, 2, 2)
	empty := buildEmptyNoRedirect(t, w2)
	h := newHub(w1, w2)
	h.files[empty.hash] = empty.data
	bad := cloneRef(w2.ref)
	bad.Tables[3].Hash, bad.Tables[3].Size = empty.hash[:], uint64(len(empty.data))
	r := newRig(t, h)
	r.mustServe(w1)
	r.m.SetTarget(bad)
	if err := r.m.Converge(context.Background()); err != nil {
		t.Fatal(err)
	}
	if s := r.m.Serving(); s.GetCatalogVersion() != 1 {
		t.Fatalf("serving %d, want the old set", s.GetCatalogVersion())
	}
	if !strings.Contains(r.alerts(), AlertRefused) {
		t.Fatalf("alerts: %s", r.alerts())
	}
}

// With less than 2 GiB free nothing is fetched and the alert says why (11.3, Fetch).
func TestLowDiskFetchesNothing(t *testing.T) {
	w := newWorld(t, 1, 1)
	h := newHub(w)
	r := newRig(t, h)
	r.mu.Lock()
	r.free = 1 << 30
	r.mu.Unlock()
	r.m.SetTarget(w.ref)
	if err := r.m.Converge(context.Background()); !errors.Is(err, errNoSpace) {
		t.Fatalf("%v", err)
	}
	if h.count() != 0 || r.m.Ready() || !strings.Contains(r.alerts(), AlertDisk) {
		t.Fatalf("fetched %d, alerts %s", h.count(), r.alerts())
	}
	r.mu.Lock()
	r.free = 100 << 30
	r.mu.Unlock()
	if err := r.m.Converge(context.Background()); err != nil || !r.m.Ready() {
		t.Fatalf("after space came back: %v", err)
	}
}

// Run retries a failing hub with a growing wait and serves once it answers; a new target wakes it.
func TestRunRetriesAndFollowsTheTarget(t *testing.T) {
	w1, w2 := newWorld(t, 1, 1), newWorld(t, 2, 2)
	h := newHub(w1, w2)
	h.failFrom = 3
	r := newRig(t, h)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.m.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	r.m.SetTarget(w1.ref)
	waitFor(t, "version 1", func() bool { return len(r.served()) == 1 })
	r.m.SetTarget(w2.ref)
	waitFor(t, "version 2", func() bool { return len(r.served()) == 2 })
	if got := len(r.served()); got != 2 {
		t.Fatalf("served %d times", got)
	}
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 1000; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// The hub's reference is data from outside: a file named by a hash that is not a table's own never
// leaves the directory, and the manager never writes outside it.
func TestTheManagerWritesOnlyInsideItsDirectory(t *testing.T) {
	w := newWorld(t, 1, 1)
	parent := t.TempDir()
	dir := mkdir(t, filepath.Join(parent, "catalog"))
	r := &rig{t: t, dir: dir, hub: newHub(w), free: 100 << 30}
	r.build()
	r.mustServe(w)
	ents, _ := os.ReadDir(parent)
	if len(ents) != 1 || ents[0].Name() != "catalog" {
		t.Fatalf("the parent holds %v", ents)
	}
}

// junkWorld is a reference whose filter table is junk of the right size that the hub does have, so
// the bytes hash right and gtable refuses them.
func junkWorld(t *testing.T) (w *world, bad *policyv1.CatalogRef, sum [32]byte, junk []byte) {
	t.Helper()
	w = newWorld(t, 1, 1)
	f := FilesOf(w.ref)[0]
	junk = make([]byte, f.Size)
	copy(junk, "JUNK")
	sum = hashBytes(junk)
	bad = cloneRef(w.ref)
	bad.Tables[0].Hash = sum[:]
	return
}

// A reference the decoder refused is not fetched again after a restart, and not reported again,
// until the decoder (the build) changes (11.3, Judging).
func TestASetAsideReferenceStaysAsideAcrossARestart(t *testing.T) {
	w, bad, sum, junk := junkWorld(t)
	h := newHub(w)
	h.files[sum] = junk
	same := func(c *Config) { c.Decoder = "v1" }
	r := newRig(t, h, same)
	r.m.SetTarget(bad)
	if err := r.m.Converge(context.Background()); err != nil || len(r.quar) != 1 {
		t.Fatalf("first run: %v, reports %d", err, len(r.quar))
	}
	n := h.count()

	r2 := &rig{t: t, dir: r.dir, hub: h, free: 100 << 30}
	r2.build(same)
	r2.m.Start()
	r2.m.SetTarget(bad)
	if err := r2.m.Converge(context.Background()); err != nil || h.count() != n || len(r2.quar) != 0 {
		t.Fatalf("a restart fetched or reported the refused set again (%v, fetches %d, reports %d)", err, h.count()-n, len(r2.quar))
	}
	if !strings.Contains(r2.alerts(), AlertRefused) {
		t.Fatal("the refusal was not shown after the restart")
	}

	// A new build may take what the old one refused: it tries again.
	r3 := &rig{t: t, dir: r.dir, hub: h, free: 100 << 30}
	r3.build(func(c *Config) { c.Decoder = "v2" })
	r3.m.Start()
	r3.m.SetTarget(bad)
	_ = r3.m.Converge(context.Background())
	if h.count() == n || len(r3.quar) != 1 {
		t.Fatalf("a new decoder did not try again (fetches %d, reports %d)", h.count()-n, len(r3.quar))
	}
}

// A stored set that the decoder refuses at start is reported and alerted like any other refusal;
// it is not set aside in silence.
func TestStartReportsAStoredSetThatDoesNotOpen(t *testing.T) {
	w, bad, sum, junk := junkWorld(t)
	r := newRig(t, newHub(w))
	if err := os.WriteFile(PathOf(r.dir, sum), junk, 0o640); err != nil {
		t.Fatal(err)
	}
	for _, f := range FilesOf(bad)[1:] {
		if err := os.WriteFile(PathOf(r.dir, f.Hash), w.files[f.Hash], 0o640); err != nil {
			t.Fatal(err)
		}
	}
	if err := r.m.saveRef(useFile, bad); err != nil {
		t.Fatal(err)
	}
	if r.m.Start() {
		t.Fatal("a refused set was served")
	}
	r.mu.Lock()
	q := append([]quarantined(nil), r.quar...)
	r.mu.Unlock()
	if len(q) != 1 || q[0].file != sum || !strings.Contains(r.alerts(), AlertRefused) {
		t.Fatalf("reports %+v, alerts %q", q, r.alerts())
	}
}

// The agent calls SetTarget after every apply. A call with the reference already held must not wake
// the loop, because a wake resets the backoff of a pass that keeps failing.
func TestSetTargetWakesOnlyForANewReference(t *testing.T) {
	w1, w2 := newWorld(t, 1, 1), newWorld(t, 2, 2)
	m := New(Config{Dir: mkdir(t, tmpCatalogDir(t)), Source: newHub(w1)})
	woke := func() bool {
		select {
		case <-m.wake:
			return true
		default:
			return false
		}
	}
	m.SetTarget(w1.ref)
	if !woke() {
		t.Fatal("a new reference did not wake the loop")
	}
	m.SetTarget(cloneRef(w1.ref))
	if woke() {
		t.Fatal("the same reference woke the loop")
	}
	m.SetTarget(w2.ref)
	if !woke() {
		t.Fatal("another reference did not wake the loop")
	}
}

// A file that cannot be read through is taken for one that does not hash.
func TestVerifyReadsThroughTheDescriptor(t *testing.T) {
	w := newWorld(t, 1, 1)
	dir := mkdir(t, tmpCatalogDir(t))
	w.install(t, dir)
	for _, f := range FilesOf(w.ref) {
		if err := Verify(PathOf(dir, f.Hash), f); err != nil {
			t.Fatalf("a whole file did not verify: %v", err)
		}
	}
	f := FilesOf(w.ref)[0]
	b := readFile(t, PathOf(dir, f.Hash))
	b[0] ^= 1
	if err := os.WriteFile(PathOf(dir, f.Hash), b, 0o640); err != nil {
		t.Fatal(err)
	}
	var ce *Error
	if err := Verify(PathOf(dir, f.Hash), f); !errors.As(err, &ce) || ce.Code != CodeHash {
		t.Fatalf("a changed file verified: %v", err)
	}
	// Open still maps the file after Verify read it (the offset is back at the start).
	w.install(t, dir)
	set, err := Open(dir, w.ref, OpenOptions{VerifyHash: true})
	if err != nil {
		t.Fatalf("Open with the hash check: %v", err)
	}
	_ = set.Close()
}

type addrErr struct{}

func (addrErr) Error() string { return "fault" }
func (addrErr) Addr() uintptr { return 1 }

func TestOnlyAnAddressFaultIsAFault(t *testing.T) {
	if !isFault(addrErr{}) || isFault(errors.New("x")) || isFault("boom") {
		t.Fatal("isFault told a decoder bug from a disk fault wrongly")
	}
}
