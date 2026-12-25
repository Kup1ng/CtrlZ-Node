package apply

import (
	"context"
	"crypto/sha256"
	"errors"
	"io/fs"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/quarantine"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
)

type recorder struct {
	root   *store.Root
	inner  quarantine.Fetcher
	ctx    context.Context
	staged map[[32]byte]struct{}

	stopped  bool
	lastDone [32]byte
	done     bool

	budget    time.Duration
	failedFor time.Duration

	refused int

	held map[[32]byte]struct{}
}

func (r *recorder) fromHeld(h [32]byte, size uint64) ([]byte, bool) {
	if _, ok := r.held[h]; !ok {
		return nil, false
	}
	data, err := r.root.ReadBlob(h)
	if err != nil || (size != 0 && uint64(len(data)) != size) {
		return nil, false
	}
	return data, true
}

type contextFetcher interface {
	FetchContext(ctx context.Context, hash [32]byte, kind policyv1.BlobKind, size uint64) ([]byte, bool)
}

func newRecorder(ctx context.Context, root *store.Root, inner quarantine.Fetcher, budget time.Duration) *recorder {
	return &recorder{root: root, inner: inner, ctx: ctx, budget: budget, staged: map[[32]byte]struct{}{}}
}

func (r *recorder) Fetch(h [32]byte, kind policyv1.BlobKind, size uint64) ([]byte, bool) {
	if r.exhausted() {
		r.stopped = true
		r.refused++
		return nil, false
	}
	if data, ok := r.fromHeld(h, size); ok {
		r.lastDone, r.done = h, true
		return data, true
	}
	start := time.Now()
	var (
		data []byte
		ok   bool
	)
	if cf, isCtx := r.inner.(contextFetcher); isCtx {
		data, ok = cf.FetchContext(r.ctx, h, kind, size)
	} else {
		data, ok = r.inner.Fetch(h, kind, size)
	}
	if r.ctx.Err() == nil {
		r.lastDone, r.done = h, true
	}
	if !ok {
		r.failedFor += time.Since(start)
		if r.ctx.Err() != nil {
			r.stopped = true
		}
		return nil, false
	}
	if (size != 0 && uint64(len(data)) != size) || sha256.Sum256(data) != h {

		r.failedFor += time.Since(start)
		return []byte{}, true
	}
	if err := r.root.StageBlob(h, data); err != nil {

		return nil, false
	}
	r.staged[h] = struct{}{}
	return data, true
}

func (r *recorder) persist(old, work *quarantine.State) error {
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for h := range r.staged {
		_, isProfile := work.Profiles[h]
		isPage := work.BlockPages[h]
		_, bad := work.Quarantined[h]
		_, wasBad := old.Quarantined[h]
		switch {
		case (isProfile || isPage) && !r.root.BlobIntact(h):
			note(r.root.PromoteBlob(h))
		case bad && !wasBad:
			if err := r.root.SetAsideStaged(h); err != nil && !errors.Is(err, fs.ErrNotExist) {
				note(err)
			}
		default:
			r.root.DropStaged(h)
		}
		delete(r.staged, h)
	}
	return firstErr
}

func (r *recorder) cleanup() {
	for h := range r.staged {
		r.root.DropStaged(h)
		delete(r.staged, h)
	}
}

func (r *recorder) exhausted() bool {
	return r.ctx.Err() != nil || (r.budget > 0 && r.failedFor >= r.budget)
}
