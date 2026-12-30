package rolehold

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
)

const (
	file  = "role-hold"
	magic = "CZRH"

	bodyLen = 1 + 32
)

type Record struct {
	Held bool

	Digest []byte
}

type Store struct {
	dir string
	w   *fsx.Writer
}

func New(dir string, w *fsx.Writer) *Store {
	if w == nil {
		w = &fsx.Writer{}
	}
	return &Store{dir: dir, w: w}
}

func (s *Store) Load() (*Record, error) {
	b, err := os.ReadFile(filepath.Join(s.dir, file))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return &Record{Held: true}, err
	}
	body, err := fsx.Unseal(magic, b)
	if err != nil || len(body) != bodyLen || body[0] > 1 {
		if err == nil {
			err = errors.New("rolehold: bad record")
		}
		return &Record{Held: true}, err
	}
	return &Record{Held: body[0] == 1, Digest: append([]byte(nil), body[1:]...)}, nil
}

func (s *Store) Remove() error {
	err := os.Remove(filepath.Join(s.dir, file))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func (s *Store) Save(r Record) error {
	if len(r.Digest) != 32 {
		return errors.New("rolehold: a record needs the 32-byte digest of its config")
	}
	body := make([]byte, 0, bodyLen)
	if r.Held {
		body = append(body, 1)
	} else {
		body = append(body, 0)
	}
	body = append(body, r.Digest...)
	return s.w.WriteFile(filepath.Join(s.dir, file), fsx.Seal(magic, body), 0o640)
}

func Held(rec *Record, cfg *hubv1.NodeConfig) bool {
	switch {
	case rec != nil && rec.Held:

		return true
	case cfg == nil:
		return false
	case rec == nil:
		return len(cfg.GetFreeBindIp()) != 0
	}
	return !bytes.Equal(rec.Digest, wire.RoleAddrsDigest(cfg))
}

func OnApply(rec *Record, prev, next *hubv1.NodeConfig) (Record, bool) {
	held := Held(rec, prev)
	if wire.RoleAddrsChanged(prev, next) {
		hasFree := len(prev.GetFreeBindIp()) != 0 || len(next.GetFreeBindIp()) != 0
		if rec != nil || hasFree {
			held = true
		}
	}
	out := Record{Held: held, Digest: wire.RoleAddrsDigest(next)}
	if rec == nil && !held {
		return out, false
	}
	return out, rec == nil || rec.Held != out.Held || !bytes.Equal(rec.Digest, out.Digest)
}

func Hold(cfg *hubv1.NodeConfig) Record {
	return Record{Held: true, Digest: wire.RoleAddrsDigest(cfg)}
}

func Clear(m *hubv1.RoleHold, cfg *hubv1.NodeConfig) (Record, bool) {
	if !wire.RoleClearApplies(m, cfg) {
		return Record{}, false
	}
	return Record{Held: false, Digest: wire.RoleAddrsDigest(cfg)}, true
}
