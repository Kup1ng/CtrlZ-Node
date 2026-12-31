package apply

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/quarantine"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
	"github.com/Kup1ng/CtrlZ-Shared/zone"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/push"
)

const DefaultLogKeep = 2000

const DefaultFailedFetchBudget = 60 * time.Second

var ErrGap = errors.New("apply: gap in the log and no snapshot source")

var ErrStaleSnapshot = errors.New("apply: snapshot is not ahead of applied_seq")

type SnapshotSource interface {
	GetSnapshot(ctx context.Context, atLeastSeq uint64) (*signv1.Snapshot, error)
}

type Tables interface {
	Load(member *policyv1.PairTable, now int64) push.LoadResult
	CheckMembership(pt *policyv1.PairTable) error
	SetMembership(pt *policyv1.PairTable) (undo func(), err error)
}

var _ Tables = (*push.Writer)(nil)

type Config struct {
	Root      *store.Root
	Fetcher   quarantine.Fetcher
	Tables    Tables
	Snapshots SnapshotSource

	Head    func(ctx context.Context) (seq uint64, entryHash [32]byte, err error)
	LogKeep uint64

	FailedFetchBudget time.Duration

	Now func() int64
}

type Applier struct {
	cfg Config

	mu         sync.Mutex
	cur        *store.Applied
	imageStale bool

	floor      atomic.Uint64
	floorBlobs [][32]byte

	floorSet   map[[32]byte]struct{}
	deferredGC map[[32]byte]struct{}

	pm          sync.Mutex
	entriesWait int
	retryCancel func()

	appliedSeq atomic.Uint64
}

type OpenReport struct {
	Load  store.LoadReport
	Push  push.LoadResult
	Image ImageAtStart

	Swept int
}

type ImageAtStart uint8

const (
	ImageOK ImageAtStart = iota + 1
	ImageRebuilt
	ImageNone
)

func Open(cfg Config) (*Applier, OpenReport, error) {
	if cfg.Root == nil || cfg.Fetcher == nil || cfg.Tables == nil {
		return nil, OpenReport{}, errors.New("apply: Root, Fetcher and Tables are required")
	}
	if cfg.LogKeep == 0 {
		cfg.LogKeep = DefaultLogKeep
	}
	if cfg.FailedFetchBudget == 0 {
		cfg.FailedFetchBudget = DefaultFailedFetchBudget
	}
	if cfg.Now == nil {
		cfg.Now = func() int64 { return time.Now().Unix() }
	}
	a := &Applier{cfg: cfg, deferredGC: map[[32]byte]struct{}{}}
	var rep OpenReport
	cur, lrep, err := cfg.Root.LoadApplied()
	if err != nil {
		return nil, rep, err
	}
	rep.Load, a.cur = lrep, cur
	a.adoptServedImage()
	a.appliedSeq.Store(cur.Q.AppliedSeq)
	if len(lrep.Lost) > 0 {

		if err := cfg.Root.SaveApplied(cur); err != nil {
			return nil, rep, fmt.Errorf("apply: save repaired state: %w", err)
		}
	}
	rep.Push = cfg.Tables.Load(cur.Member, cfg.Now())
	rep.Image = ImageNone
	if a.floor.Load() > 0 {

		rep.Image = ImageOK
	} else if cur.Q.AppliedSeq > 0 {
		ok, err := a.imageMatches()
		if err != nil {
			return nil, rep, err
		}
		rep.Image = ImageOK
		if !ok {
			if _, err := a.publishImage(a.cur); err != nil {
				return nil, rep, fmt.Errorf("apply: build the image at start: %w", err)
			}
			rep.Image = ImageRebuilt
		}
	}

	if cn, err := image.CurrentName(cfg.Root.Path(store.DirImage)); err == nil {
		_ = image.Prune(cfg.Root.Path(store.DirImage), cn)
	}
	rep.Swept = a.sweepBlobs()
	a.trimQuarantine()
	return a, rep, nil
}

func (a *Applier) adoptServedImage() {
	im, err := image.OpenCurrent(a.cfg.Root.Path(store.DirImage))
	if err != nil || im.Seq() <= a.cur.Q.AppliedSeq {
		return
	}
	a.floor.Store(im.Seq())
	a.floorBlobs = im.Blobs()
	a.floorSet = make(map[[32]byte]struct{}, len(a.floorBlobs))
	for _, h := range a.floorBlobs {
		a.floorSet[h] = struct{}{}
	}
	a.cur.Member = im.PairTable()
	a.cur.FreeDNS = nil
	if enabled, qps, version, ok := im.FreeDNS(); ok {
		a.cur.FreeDNS = &policyv1.FreeDns{Enabled: enabled, Qps: qps, Version: version}
	}
}

func (a *Applier) newRec(ctx context.Context, budget time.Duration) *recorder {
	r := newRecorder(ctx, a.cfg.Root, a.cfg.Fetcher, budget)
	r.held = a.floorSet
	return r
}

func (a *Applier) Floor() uint64 { return a.floor.Load() }

func (a *Applier) AppliedSeq() uint64 { return a.appliedSeq.Load() }

func (a *Applier) Inspect(fn func(*store.Applied)) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fn(a.cur)
}

type Result struct {
	Report quarantine.Report

	Skipped bool

	Err error

	ImageErr error

	Image string
}

func entryFailure(seq uint64, err error) *quarantine.Failure {
	f := &quarantine.Failure{Scope: quarantine.ScopeEntry, Seq: seq, Reason: reason.Panic, Section: "pair_table"}
	var be *zone.BuildError
	if errors.As(err, &be) {
		f.Reason = reason.BadSection
	}
	return f
}

func (a *Applier) ApplyEntry(ctx context.Context, stored []byte) (res Result) {
	defer a.beginEntry()()
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			res = Result{Err: errors.New("apply: panic while applying an entry")}
		}
	}()
	a.fixImage(&res)

	entry, derr := wire.DecodeEntry(stored)
	if derr == nil && entry.Seq <= a.cur.Q.AppliedSeq {

		res.Skipped = true
		return res
	}
	if derr == nil && entry.Seq == a.cur.Q.AppliedSeq+1 && entry.PairTable != nil {

		if err := a.cfg.Tables.CheckMembership(entry.PairTable); err != nil {
			res.Report = quarantine.Report{Seq: entry.Seq, Entry: entryFailure(entry.Seq, err)}
			return res
		}
	}
	work := a.cur.Clone()
	rec := a.newRec(ctx, a.cfg.FailedFetchBudget)
	defer rec.cleanup()
	rep := quarantine.Apply(work.Q, stored, rec)
	if !rep.Advanced {
		res.Report = rep
		return res
	}
	reconcileDegraded(work.Q)
	if entry.PairTable != nil {
		work.Member = entry.PairTable
	}
	if entry.FreeDns != nil {
		work.FreeDNS = entry.FreeDns
	}
	if entry.Catalog != nil {

		work.Catalog = entry.Catalog
	}
	return a.commit(commitArgs{work: work, rep: rep, rec: rec, stored: stored, seq: entry.Seq, pt: entry.PairTable, res: res})
}

type commitArgs struct {
	work   *store.Applied
	rep    quarantine.Report
	rec    *recorder
	stored []byte
	seq    uint64
	pt     *policyv1.PairTable

	resetLogTo uint64
	res        Result
}

func (a *Applier) commit(c commitArgs) Result {
	old, work, res := a.cur, c.work, c.res

	for i, id := range image.RIDCollisions(work.Q.Endpoints) {
		if i == 64 {
			break
		}
		c.rep.Quarantined = append(c.rep.Quarantined, quarantine.Failure{
			Scope: quarantine.ScopeRecord, Seq: c.rep.Seq, Item: append([]byte(nil), id[:]...),
			Reason: reason.BadSection, Section: "rid_hash"})
	}

	below := a.floor.Load() > work.Q.AppliedSeq
	if below {
		work.Member, work.FreeDNS, c.pt = old.Member, old.FreeDNS, nil
	}
	fail := func(err error, undo func()) Result {
		if undo != nil {
			undo()
		}
		c.rec.cleanup()
		res.Report = quarantine.Report{Seq: c.rep.Seq}
		res.Err = err
		return res
	}
	var undo func()
	if c.pt != nil {
		u, err := a.cfg.Tables.SetMembership(c.pt)
		if err != nil {

			c.rec.cleanup()
			res.Report = quarantine.Report{Seq: c.rep.Seq, Entry: entryFailure(c.rep.Seq, err)}
			return res
		}
		undo = u
	}
	if err := c.rec.persist(old.Q, work.Q); err != nil {
		return fail(fmt.Errorf("apply: persist blobs: %w", err), undo)
	}
	if c.stored != nil {
		if err := a.cfg.Root.AppendEntry(c.seq, c.stored); err != nil {
			return fail(fmt.Errorf("apply: store entry: %w", err), undo)
		}
	}
	stateBytes, err := store.EncodeApplied(work)
	if err != nil {
		return fail(fmt.Errorf("apply: encode state: %w", err), undo)
	}
	var imgName string
	if !below {
		imgName, err = image.Build(a.cfg.Root.W, a.cfg.Root.Path(store.DirImage), inputOf(work, tagOf(stateBytes)))
		if err != nil {
			return fail(fmt.Errorf("apply: build image: %w", err), undo)
		}
	}
	if err := a.cfg.Root.WriteApplied(stateBytes); err != nil {
		if imgName != "" {
			_ = os.RemoveAll(a.cfg.Root.Path(store.DirImage, imgName))
		}
		return fail(fmt.Errorf("apply: write state: %w", err), undo)
	}

	a.cur = work
	a.appliedSeq.Store(work.Q.AppliedSeq)
	res.Report = c.rep
	if below {
		res.Image, _ = image.CurrentName(a.cfg.Root.Path(store.DirImage))
		a.after(old, work, c.resetLogTo, a.floorBlobs)
		return res
	}
	var floorBlobs [][32]byte
	if a.floor.Load() != 0 {

		a.floor.Store(0)
		floorBlobs, a.floorBlobs, a.floorSet = a.floorBlobs, nil, nil
	}
	if err := a.swapImage(imgName); err != nil {
		a.imageStale = true
		res.ImageErr = err
	} else {
		a.imageStale = false
		res.Image = imgName
	}
	a.after(old, work, c.resetLogTo, nil)
	if res.ImageErr == nil {
		for _, h := range floorBlobs {
			a.deferredGC[h] = struct{}{}
		}
	}
	return res
}

func (a *Applier) after(old, work *store.Applied, resetLogTo uint64, keep [][32]byte) {
	if resetLogTo != 0 {
		_, _ = a.cfg.Root.PruneLog(resetLogTo)
	} else if k := a.cfg.LogKeep; work.Q.AppliedSeq > k {
		_, _ = a.cfg.Root.PruneLog(work.Q.AppliedSeq - k)
	}

	now := map[[32]byte]struct{}{}
	collect := func(q *quarantine.State, into map[[32]byte]struct{}) {
		for h := range q.Profiles {
			into[h] = struct{}{}
		}
		for h, ok := range q.BlockPages {
			if ok {
				into[h] = struct{}{}
			}
		}
	}

	if quarantineChanged(old.Q, work.Q) {
		a.trimQuarantine()
	}
	collect(work.Q, now)
	for _, h := range keep {
		now[h] = struct{}{}
	}
	oldSet := map[[32]byte]struct{}{}
	collect(old.Q, oldSet)
	for h := range a.deferredGC {
		if _, inNew := now[h]; inNew {
			continue
		}
		if _, inOld := oldSet[h]; inOld {
			continue
		}
		_ = a.cfg.Root.DeleteBlob(h)
	}
	a.deferredGC = map[[32]byte]struct{}{}
	for h := range oldSet {
		if _, ok := now[h]; !ok {
			a.deferredGC[h] = struct{}{}
		}
	}
}

func tagOf(stateBytes []byte) string {
	s := sha256.Sum256(stateBytes)
	return hex.EncodeToString(s[:])
}

func inputOf(w *store.Applied, tag string) image.Input {
	q := w.Q
	in := image.Input{
		Seq: q.AppliedSeq, Head: q.Head, Endpoints: q.Endpoints, Claims: q.Claims, Degraded: q.Degraded,
		Profiles: make(map[[32]byte]bool, len(q.Profiles)), BlockPages: q.BlockPages,
		Member: w.Member, FreeDNS: w.FreeDNS, Tag: tag,
	}
	for h := range q.Profiles {
		in.Profiles[h] = true
	}
	return in
}

func (a *Applier) swapImage(name string) error {
	dir := a.cfg.Root.Path(store.DirImage)
	prev, _ := image.CurrentName(dir)
	if err := image.SetCurrent(a.cfg.Root.W, dir, name); err != nil {
		return err
	}
	keep := []string{name}
	if prev != "" {
		keep = append(keep, prev)
	}
	_ = image.Prune(dir, keep...)
	return nil
}

func (a *Applier) publishImage(w *store.Applied) (string, error) {
	sb, err := store.EncodeApplied(w)
	if err != nil {
		return "", err
	}
	name, err := image.Build(a.cfg.Root.W, a.cfg.Root.Path(store.DirImage), inputOf(w, tagOf(sb)))
	if err != nil {
		return "", err
	}
	if err := a.swapImage(name); err != nil {
		return "", err
	}
	return name, nil
}

func (a *Applier) imageMatches() (bool, error) {
	im, err := image.OpenCurrent(a.cfg.Root.Path(store.DirImage))
	if err != nil {
		return false, nil
	}
	sb, err := store.EncodeApplied(a.cur)
	if err != nil {
		return false, err
	}
	return im.Meta().Tag == tagOf(sb) && im.Seq() == a.cur.Q.AppliedSeq, nil
}

func (a *Applier) fixImage(res *Result) {
	if !a.imageStale || a.floor.Load() != 0 {
		return
	}
	name, err := a.publishImage(a.cur)
	if err != nil {
		res.ImageErr = err
		return
	}
	a.imageStale = false
	res.Image = name
}

func (a *Applier) sweepBlobs() int {
	files, err := a.cfg.Root.ListBlobs()
	if err != nil {
		return 0
	}
	keep := map[[32]byte]bool{}
	for h := range a.cur.Q.Profiles {
		keep[h] = true
	}
	for h, ok := range a.cur.Q.BlockPages {
		if ok {
			keep[h] = true
		}
	}
	if im, err := image.OpenCurrent(a.cfg.Root.Path(store.DirImage)); err == nil {
		for _, h := range im.Blobs() {
			keep[h] = true
		}
	}
	n := 0
	for _, h := range files {
		if !keep[h] {
			if a.cfg.Root.DeleteBlob(h) == nil {
				n++
			}
		}
	}
	return n
}

func (a *Applier) beginEntry() (end func()) {
	a.pm.Lock()
	a.entriesWait++
	if a.retryCancel != nil {
		a.retryCancel()
	}
	a.pm.Unlock()
	return func() {
		a.pm.Lock()
		a.entriesWait--
		a.pm.Unlock()
	}
}

func (a *Applier) retryContext(ctx context.Context) (context.Context, func()) {
	ctx, cancel := context.WithCancel(ctx)
	a.pm.Lock()
	a.retryCancel = cancel
	if a.entriesWait > 0 {
		cancel()
	}
	a.pm.Unlock()
	return ctx, func() {
		a.pm.Lock()
		a.retryCancel = nil
		a.pm.Unlock()
		cancel()
	}
}

func (a *Applier) Retry(ctx context.Context) (res Result) {
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			res = Result{Err: errors.New("apply: panic during retry")}
		}
	}()
	a.fixImage(&res)
	if len(a.cur.Q.Wanted) == 0 && len(a.cur.Q.Pending) == 0 {
		return res
	}
	ctx, done := a.retryContext(ctx)
	defer done()
	work := a.cur.Clone()
	rec := a.newRec(ctx, 0)
	defer rec.cleanup()
	var rep quarantine.Report
	if !recovered(func() { rep = quarantine.Retry(work.Q, rec) }) {
		return Result{Err: errors.New("apply: panic inside retry"), Image: res.Image}
	}
	if rec.stopped {

		if rec.done {
			work.Q.WantedCursor = rec.lastDone
		} else {
			work.Q.WantedCursor = a.cur.Q.WantedCursor
		}
	}
	reconcileDegraded(work.Q)
	if !changed(a.cur.Q, work.Q, rep) {
		res.Report = rep
		return res
	}
	rep.Advanced = false
	return a.commit(commitArgs{work: work, rep: rep, rec: rec, seq: rep.Seq, res: res})
}

func reconcileDegraded(q *quarantine.State) {
	var next map[[16]byte]bool
	for id, deg := range q.Degraded {
		ep := q.Endpoints[id]
		if !deg || ep == nil || !bindsOnly(ep, q.Profiles) {
			continue
		}
		if next == nil {
			next = make(map[[16]byte]bool, len(q.Degraded))
			for k, v := range q.Degraded {
				next[k] = v
			}
		}
		delete(next, id)
	}
	if next != nil {
		q.Degraded = next
	}
}

func recovered(fn func()) (ok bool) {
	defer func() {
		if p := recover(); p != nil {
			ok = false
		}
	}()
	fn()
	return true
}

func changed(old, work *quarantine.State, rep quarantine.Report) bool {
	return len(rep.Promoted) > 0 || len(rep.Quarantined) > 0 ||
		len(work.Profiles) != len(old.Profiles) || len(work.BlockPages) != len(old.BlockPages) ||
		len(work.Quarantined) != len(old.Quarantined) || len(work.Wanted) != len(old.Wanted) ||
		len(work.Pending) != len(old.Pending) || len(work.Degraded) != len(old.Degraded) || work.WantedCursor != old.WantedCursor
}

type Stored struct {
	Seq   uint64
	Bytes []byte
}

var ErrSnapshotAheadOfHead = errors.New("apply: snapshot does not match the signed head")

func (a *Applier) ApplyEntries(ctx context.Context, entries []Stored) ([]Result, error) {
	var out []Result
	shortcutTried := false
	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		applied := a.AppliedSeq()
		if e.Seq <= applied {
			out = append(out, Result{Skipped: true})
			continue
		}
		if e.Seq > applied+1 {

			if a.cfg.Snapshots == nil {
				return out, ErrGap
			}
			snap, err := a.cfg.Snapshots.GetSnapshot(ctx, e.Seq-1)
			if err != nil {
				return out, fmt.Errorf("apply: get snapshot: %w", err)
			}
			if err := a.checkHead(ctx, snap); err != nil {
				return out, err
			}
			r := a.ApplySnapshot(ctx, snap)
			out = append(out, r)
			if r.Err != nil {
				return out, r.Err
			}
			if applied = a.AppliedSeq(); e.Seq <= applied {
				out = append(out, Result{Skipped: true})
				continue
			}
			if e.Seq != applied+1 {
				return out, ErrGap
			}
		} else if fl := a.floor.Load(); fl > applied && a.cfg.Snapshots != nil && !shortcutTried {
			shortcutTried = true
			if r, ok := a.floorShortcut(ctx, fl); ok {
				out = append(out, r)
				if applied = a.AppliedSeq(); e.Seq <= applied {
					out = append(out, Result{Skipped: true})
					continue
				}
			}
		}
		r := a.ApplyEntry(ctx, e.Bytes)
		out = append(out, r)
		if r.Err != nil {
			return out, r.Err
		}
		if !r.Report.Advanced {
			return out, nil
		}
	}
	return out, nil
}

func (a *Applier) floorShortcut(ctx context.Context, floor uint64) (Result, bool) {
	snap, err := a.cfg.Snapshots.GetSnapshot(ctx, floor)
	if err != nil || a.checkHead(ctx, snap) != nil {
		return Result{}, false
	}
	r := a.ApplySnapshot(ctx, snap)
	if r.Err != nil || !r.Report.Advanced {
		return Result{}, false
	}
	return r, true
}

func (a *Applier) checkHead(ctx context.Context, snap *signv1.Snapshot) error {
	if a.cfg.Head == nil || snap == nil {
		return nil
	}
	seq, hash, err := a.cfg.Head(ctx)
	if err != nil {
		return fmt.Errorf("apply: signed head: %w", err)
	}
	if snap.Seq > seq || (snap.Seq == seq && !bytes.Equal(snap.EntryHash, hash[:])) {
		return ErrSnapshotAheadOfHead
	}
	return nil
}

func (a *Applier) ApplySnapshot(ctx context.Context, snap *signv1.Snapshot) (res Result) {
	defer a.beginEntry()()
	a.mu.Lock()
	defer a.mu.Unlock()
	defer func() {
		if r := recover(); r != nil {
			res = Result{Err: errors.New("apply: panic while applying a snapshot")}
		}
	}()
	if err := validateSnapshot(snap); err != nil {
		res.Report = quarantine.Report{Seq: snap.GetSeq(), Entry: &quarantine.Failure{Scope: quarantine.ScopeEntry, Seq: snap.GetSeq(), Reason: reason.BadSection, Section: "snapshot"}}
		res.Err = err
		return res
	}
	if snap.Seq <= a.cur.Q.AppliedSeq {
		res.Err = ErrStaleSnapshot
		return res
	}
	if snap.PairTable != nil {
		if err := a.cfg.Tables.CheckMembership(snap.PairTable); err != nil {
			res.Report = quarantine.Report{Seq: snap.Seq, Entry: entryFailure(snap.Seq, err)}
			return res
		}
	}
	work := fromSnapshot(snap, a.cur)
	if snap.PairTable == nil {

		work.Member = a.cur.Member
	}
	if snap.Catalog == nil {
		work.Catalog = a.cur.Catalog
	}
	rec := a.newRec(ctx, a.cfg.FailedFetchBudget)
	defer rec.cleanup()

	rep := quarantine.Report{Seq: snap.Seq}
	if !settleWanted(ctx, work.Q, rec, &rep) {
		res.Err = errors.New("apply: panic inside retry")
		return res
	}
	rep.Advanced = true
	reconcileDegraded(work.Q)
	for k, ok := range work.Q.Degraded {
		if ok {
			rep.Degraded = append(rep.Degraded, k)
		}
	}
	return a.commit(commitArgs{work: work, rep: rep, rec: rec, seq: snap.Seq, pt: snap.PairTable, resetLogTo: snap.Seq + 1, res: res})
}

func validateSnapshot(s *signv1.Snapshot) error {
	if s == nil || s.Seq == 0 || len(s.EntryHash) != 32 {
		return errors.New("apply: snapshot without a seq or an entry hash")
	}
	if len(s.Blobs)+len(s.Endpoints)+len(s.Claims) > 4*wire.MaxRecordsPerEntry {
		return errors.New("apply: snapshot over the record cap")
	}
	seen := map[string]bool{}
	for _, b := range s.Blobs {
		if err := wire.ValidateBlobRef(b); err != nil {
			return err
		}
		if seen[string(b.Hash)] {
			return errors.New("apply: snapshot lists a blob twice")
		}
		seen[string(b.Hash)] = true
	}
	seen = map[string]bool{}
	for _, e := range s.Endpoints {
		if err := wire.ValidateEndpoint(e); err != nil {
			return err
		}
		if seen[string(e.EndpointId)] {
			return errors.New("apply: snapshot lists an endpoint twice")
		}
		seen[string(e.EndpointId)] = true
	}
	seen = map[string]bool{}
	for _, c := range s.Claims {
		if err := wire.ValidateClaim(c); err != nil {
			return err
		}
		if seen[string(c.ClaimId)] {
			return errors.New("apply: snapshot lists a claim twice")
		}
		seen[string(c.ClaimId)] = true
	}
	if err := wire.ValidatePairTable(s.PairTable); err != nil {
		return err
	}

	if err := wire.ValidateCatalog(s.Catalog); err != nil {
		return err
	}
	return wire.ValidateFreeDns(s.FreeDns)
}

func fromSnapshot(s *signv1.Snapshot, cur *store.Applied) *store.Applied {
	w := store.NewApplied()
	q := w.Q
	q.AppliedSeq = s.Seq
	copy(q.Head[:], s.EntryHash)

	carry := func(h [32]byte, kind policyv1.BlobKind) {
		if kind == policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE {
			if cur.Q.BlockPages[h] {
				q.BlockPages[h] = true
			}
		} else if p, ok := cur.Q.Profiles[h]; ok {
			q.Profiles[h] = p
		}

		if why, bad := cur.Q.Quarantined[h]; bad {
			q.Quarantined[h] = why
		}
	}
	settled := func(h [32]byte) bool {
		_, p := q.Profiles[h]
		_, bad := q.Quarantined[h]
		return p || q.BlockPages[h] || bad
	}
	refs := map[[32]byte]*policyv1.BlobRef{}
	for _, b := range s.Blobs {
		h := [32]byte(b.Hash)
		refs[h] = b
		carry(h, b.Kind)
		if !settled(h) {
			q.Wanted[h] = b
		}
	}
	for _, e := range s.Endpoints {
		id := [16]byte(e.EndpointId)
		wants := map[[32]byte]*policyv1.BlobRef{}
		bad := false
		for _, hb := range bindingHashes(e) {
			h := [32]byte(hb)
			ref := refs[h]
			if ref == nil {
				ref = &policyv1.BlobRef{Hash: hb, Kind: policyv1.BlobKind_BLOB_KIND_PROFILE}
				carry(h, ref.Kind)
			}
			if _, ok := q.Profiles[h]; ok {
				continue
			}
			if _, isBad := q.Quarantined[h]; isBad {
				bad = true
				continue
			}
			wants[h] = ref
			if q.Wanted[h] == nil {
				q.Wanted[h] = ref
			}
		}
		if len(wants) == 0 && !bad {
			q.Endpoints[id] = e
			continue
		}
		if prev, ok := cur.Q.Endpoints[id]; ok && !cur.Q.Degraded[id] && bindsOnly(prev, cur.Q.Profiles) {
			merged := proto.Clone(e).(*policyv1.EndpointRecord)
			merged.Base, merged.Schedule, merged.Clients = prev.Base, prev.Schedule, prev.Clients
			for _, hb := range bindingHashes(prev) {
				carry([32]byte(hb), policyv1.BlobKind_BLOB_KIND_PROFILE)
			}
			q.Endpoints[id] = merged
		} else {
			q.Endpoints[id] = e
			q.Degraded[id] = true
		}

		if len(wants) > 0 && !bad {
			q.Pending[id] = &quarantine.Pending{Record: e, Wants: wants}
		}
	}
	for _, c := range s.Claims {
		q.Claims[[16]byte(c.ClaimId)] = c
	}
	capWanted(q)
	w.Member = s.PairTable
	w.FreeDNS = s.FreeDns
	w.Catalog = s.Catalog
	return w
}

func bindsOnly(ep *policyv1.EndpointRecord, profiles map[[32]byte]*blob.Profile) bool {
	for _, hb := range bindingHashes(ep) {
		if _, ok := profiles[[32]byte(hb)]; !ok {
			return false
		}
	}
	return true
}

func bindingHashes(ep *policyv1.EndpointRecord) [][]byte {
	var out [][]byte
	add := func(s *policyv1.StackRecord) {
		if s == nil {
			return
		}
		out = append(out, s.Profile1Hash)
		if len(s.Profile2Hash) != 0 {
			out = append(out, s.Profile2Hash)
		}
	}
	add(ep.Base)
	if ep.Schedule != nil {
		for _, w := range ep.Schedule.Windows {
			add(w.Stack)
		}
	}
	for _, c := range ep.Clients {
		add(c.Stack)
	}
	return out
}

func capWanted(q *quarantine.State) {
	excess := len(q.Wanted) - quarantine.MaxWanted
	if excess <= 0 {
		return
	}
	needed := map[[32]byte]bool{}
	for _, ep := range q.Endpoints {
		for _, hb := range bindingHashes(ep) {
			needed[[32]byte(hb)] = true
		}
	}
	for _, p := range q.Pending {
		for h := range p.Wants {
			needed[h] = true
		}
	}
	var profiles, pages [][32]byte
	for h, ref := range q.Wanted {
		switch {
		case needed[h]:
		case ref.Kind == policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE:
			pages = append(pages, h)
		default:
			profiles = append(profiles, h)
		}
	}
	byHash := func(s [][32]byte) {
		sort.Slice(s, func(i, j int) bool { return bytes.Compare(s[i][:], s[j][:]) < 0 })
	}
	byHash(profiles)
	byHash(pages)
	for _, h := range append(profiles, pages...) {
		if excess == 0 {
			return
		}
		delete(q.Wanted, h)
		excess--
	}
}

func settleWanted(ctx context.Context, q *quarantine.State, rec *recorder, rep *quarantine.Report) bool {
	settled := func() int { return len(q.Profiles) + len(q.BlockPages) + len(q.Quarantined) }
	idle := 0
	for ctx.Err() == nil && len(q.Wanted) > 0 {
		before := settled()
		var r quarantine.Report
		if !recovered(func() { r = quarantine.Retry(q, rec) }) {
			return false
		}
		rep.Promoted = append(rep.Promoted, r.Promoted...)
		rep.Quarantined = append(rep.Quarantined, r.Quarantined...)
		rep.Failed, rep.Missing = r.Failed, r.Missing
		if rec.exhausted() {
			break
		}
		if settled() == before {
			idle++
			if idle*quarantine.MaxWantedPerRetry >= len(q.Wanted)+quarantine.MaxWantedPerRetry {
				break
			}
		} else {
			idle = 0
		}
	}
	return true
}

func quarantineChanged(old, work *quarantine.State) bool {
	if len(old.Quarantined) != len(work.Quarantined) {
		return true
	}
	for h := range work.Quarantined {
		if _, ok := old.Quarantined[h]; !ok {
			return true
		}
	}
	return false
}

func (a *Applier) trimQuarantine() {
	a.cfg.Root.TrimQuarantine(func(h [32]byte) bool {
		_, ok := a.cur.Q.Quarantined[h]
		return ok
	}, store.MaxQuarantineBytes)
}
