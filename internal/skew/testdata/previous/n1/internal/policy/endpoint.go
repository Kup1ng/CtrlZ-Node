package policy

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"
	"weak"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/schedule"

	"github.com/Kup1ng/CtrlZ-Node/internal/lru"
)

var ErrBlobMissing = errors.New("policy: profile blob missing or damaged")

var ErrBlobUnreadable = errors.New("policy: profile blob unreadable")

type ProfileLoader interface {
	Profile(hash [32]byte) (*blob.Profile, error)
}

type Profiles struct {
	mu   sync.Mutex
	l    *lru.Cache[[32]byte, *blob.Profile]
	live map[[32]byte]weak.Pointer[blob.Profile]

	loading map[[32]byte]*profLoad

	read func(string) ([]byte, error)

	sweepAt int
}

func NewProfiles(budget int) *Profiles {
	return &Profiles{
		l:       lru.New[[32]byte, *blob.Profile](int64(budget)),
		live:    map[[32]byte]weak.Pointer[blob.Profile]{},
		loading: map[[32]byte]*profLoad{},
		read:    os.ReadFile,
		sweepAt: 2*budget + 64,
	}
}

type boundProfiles struct {
	p    *Profiles
	path func(hash [32]byte) (string, bool)
}

func (p *Profiles) Bind(path func(hash [32]byte) (string, bool)) ProfileLoader {
	return boundProfiles{p: p, path: path}
}

func (b boundProfiles) Profile(h [32]byte) (*blob.Profile, error) {
	p := b.p
	for {
		p.mu.Lock()
		pr := p.getLocked(h)
		p.mu.Unlock()
		if pr != nil {
			return pr, nil
		}
		file, ok := b.path(h)
		if !ok {
			return nil, ErrBlobMissing
		}
		p.mu.Lock()

		if pr := p.getLocked(h); pr != nil {
			p.mu.Unlock()
			return pr, nil
		}
		if c, busy := p.loading[h]; busy {
			p.mu.Unlock()
			<-c.done
			if c.err == nil {
				return c.pr, nil
			}
			if c.file == file {
				return nil, c.err
			}

			continue
		}
		c := &profLoad{file: file, done: make(chan struct{})}
		p.loading[h] = c
		p.mu.Unlock()
		return p.lead(h, c)
	}
}

type profLoad struct {
	file string
	done chan struct{}
	pr   *blob.Profile
	err  error
}

func (p *Profiles) lead(h [32]byte, c *profLoad) (*blob.Profile, error) {
	c.err = ErrBlobMissing
	defer func() {
		p.mu.Lock()
		if p.loading[h] == c {
			delete(p.loading, h)
		}
		p.mu.Unlock()
		close(c.done)
	}()
	pr, err := readProfile(p.read, c.file, h)
	if err != nil {
		c.err = err
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if cur := p.liveLocked(h); cur != nil {
		pr = cur
	} else {
		p.live[h] = weak.Make(pr)
		if len(p.live) > p.sweepAt {
			p.sweepLocked()
		}
	}
	p.l.Add(h, pr, 1)
	c.pr, c.err = pr, nil
	return pr, nil
}

func readProfile(read func(string) ([]byte, error), file string, h [32]byte) (*blob.Profile, error) {
	raw, err := read(file)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, ErrBlobMissing
		}
		return nil, ErrBlobUnreadable
	}
	pr, err := blob.Open(raw)
	if err != nil || pr.Hash() != h {
		return nil, ErrBlobMissing
	}
	return pr, nil
}

func (p *Profiles) getLocked(h [32]byte) *blob.Profile {
	if pr, ok := p.l.Get(h); ok {
		return pr
	}
	if pr := p.liveLocked(h); pr != nil {
		p.l.Add(h, pr, 1)
		return pr
	}
	return nil
}

func (p *Profiles) liveLocked(h [32]byte) *blob.Profile {
	if w, ok := p.live[h]; ok {
		if pr := w.Value(); pr != nil {
			return pr
		}
		delete(p.live, h)
	}
	return nil
}

func (p *Profiles) sweepLocked() {
	for h, w := range p.live {
		if w.Value() == nil {
			delete(p.live, h)
		}
	}
	p.sweepAt = 2*len(p.live) + 64
}

func CompileEndpoint(rec *policyv1.EndpointRecord, profiles ProfileLoader) (*sharedpolicy.EndpointView, error) {
	return CompileEndpointPair(rec, profiles, nil)
}

func CompileEndpointPair(rec *policyv1.EndpointRecord, profiles ProfileLoader, pairLocs []uint64) (*sharedpolicy.EndpointView, error) {
	if len(rec.GetEndpointId()) != 16 {
		return nil, errors.New("policy: endpoint id")
	}
	ev := &sharedpolicy.EndpointView{Clients: map[[16]byte]*sharedpolicy.Stack{}}
	copy(ev.ID[:], rec.EndpointId)
	var err error
	if ev.Base, err = stackOf(rec.GetBase(), profiles, pairLocs); err != nil {
		return nil, err
	}
	for _, c := range rec.GetClients() {
		if len(c.GetClientHash()) != 16 || c.GetStack() == nil {
			continue
		}
		s, err := stackOf(c.Stack, profiles, pairLocs)
		if err != nil {
			return nil, err
		}
		ev.Clients[[16]byte(c.ClientHash)] = s
	}
	if sr := rec.GetSchedule(); sr != nil {
		trs := make([]schedule.Transition, 0, len(sr.Transitions))
		for _, t := range sr.Transitions {
			trs = append(trs, schedule.Transition{At: t.At, Offset: t.Offset})
		}
		sc, err := schedule.New(sr.BaseOffset, trs, sr.Grid, len(sr.Windows))
		if err != nil {
			return nil, fmt.Errorf("policy: schedule: %w", err)
		}
		ev.Sched = sc
		for _, w := range sr.Windows {
			s, err := stackOf(w.GetStack(), profiles, pairLocs)
			if err != nil {
				return nil, err
			}
			ev.Windows = append(ev.Windows, s)
			var id [16]byte
			copy(id[:], w.GetWindowId())
			ev.WindowIDs = append(ev.WindowIDs, id)
		}
	}
	return ev, nil
}

func stackOf(sr *policyv1.StackRecord, profiles ProfileLoader, pairLocs []uint64) (*sharedpolicy.Stack, error) {
	var p [2]*blob.Profile
	var ids [2][16]byte
	for i, h := range [][]byte{sr.GetProfile1Hash(), sr.GetProfile2Hash()} {
		if len(h) == 0 {
			continue
		}
		if len(h) != 32 {
			return nil, errors.New("policy: profile hash")
		}
		pr, err := profiles.Profile([32]byte(h))
		if err != nil {
			return nil, err
		}
		p[i] = pr
	}

	for i, id := range [][]byte{sr.GetProfile1Id(), sr.GetProfile2Id()} {
		if len(id) == 16 && p[i] != nil {
			copy(ids[i][:], id)
		}
	}
	st := sharedpolicy.NewStack(p[0], p[1], pairLocs)
	st.ProfileIDs = ids
	return st, nil
}

func ClientHash(label string) [16]byte {
	if label == "" {
		return [16]byte{}
	}
	return identity.ClientHash(label)
}

func (p *Profiles) Purge() {
	p.mu.Lock()
	p.l.Clear()
	p.live = map[[32]byte]weak.Pointer[blob.Profile]{}
	p.mu.Unlock()
}
