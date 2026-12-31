// Package rolehold keeps the node's role-check hold on disk, next to the NodeConfig
// it was decided for (SC 5.2b, Role check; p4-nodes 7.2 and 7.9a).
//
// A node holds its two Plain listeners (they answer only the role TXT and REFUSED)
// while it cannot trust that its public DNS_IP and FREE_IP reach the listeners they
// are named for. The hub decides that by probing, and says it with RoleHold. A stored
// "not held" is only true of the four addresses it was decided for: the record keeps
// wire.RoleAddrsDigest of the config it belongs to, and Held ignores a "not held"
// whose digest is not the digest of the config the node serves (S-r2-4). That is what
// keeps a node safe when an address edit reaches it with the control stream cut and
// the hub silent: nothing has to arrive for the node to hold.
//
// The agent writes the record and dns reads it at start, so both processes start from
// the same value (the agent then tells dns every change over agent.sock). The file is
// not secret: it holds one bit and a hash of addresses the node publishes anyway.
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
	// bodyLen is one byte of held and the 32-byte digest.
	bodyLen = 1 + 32
)

// Record is what the file holds.
type Record struct {
	Held bool
	// Digest is wire.RoleAddrsDigest of the NodeConfig the value was decided for.
	Digest []byte
}

// Store is the config/ directory.
type Store struct {
	dir string
	w   *fsx.Writer
}

// New returns the store for dir (the config/ directory of the root).
func New(dir string, w *fsx.Writer) *Store {
	if w == nil {
		w = &fsx.Writer{}
	}
	return &Store{dir: dir, w: w}
}

// Load reads the record. A missing file is (nil, nil): nothing was stored. A file
// that cannot be read or does not parse is a record that holds, with no digest, and
// an error for the caller to alert on: a node that cannot tell what it was told
// refuses Plain DNS until the hub speaks, which is the safe answer.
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

// Remove deletes the record, so that the next start reads nothing stored. It is the
// best effort left to a hold that could not be written over an older "not held": the
// old record would be read as a clear for the same addresses (N-r2-3).
func (s *Store) Remove() error {
	err := os.Remove(filepath.Join(s.dir, file))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// Save writes the record atomically. A record with no digest of 32 bytes is refused.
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

// Held says whether a node that stored rec and serves cfg holds its Plain listeners.
//
//   - A stored hold stands, with or without a config.
//   - No config (and no stored hold): nothing but the Plain-only fallback runs, which
//     has no second role to cross, so no hold.
//   - Nothing stored: held only when cfg carries a free_bind_ip. A node with no third
//     address has no second role to cross, and a hub from before D82 never sends
//     RoleHold, so holding such a node would refuse all Plain DNS while the nodes are
//     upgraded before the panel (S-r1-5).
//   - A stored "not held" stands only for the config it was decided for.
func Held(rec *Record, cfg *hubv1.NodeConfig) bool {
	switch {
	case rec != nil && rec.Held:
		// First, whatever the config: a hold the hub put, or a record that did not read,
		// stands when the config cannot be read too (N-r2-2).
		return true
	case cfg == nil:
		return false
	case rec == nil:
		return len(cfg.GetFreeBindIp()) != 0
	}
	return !bytes.Equal(rec.Digest, wire.RoleAddrsDigest(cfg))
}

// OnApply is the record to keep when next replaces prev, given the record kept so far
// (nil for none), and whether it differs from the old one. The node holds itself, at
// once, when any of the four addresses changes (wire.RoleAddrsChanged) and clears the
// hold only by a RoleHold of the hub (Clear), never because time passed or a config
// arrived. The one exception is the node that has never heard a hold and has no free
// address before or after: it has no second role to cross, and the hub of its
// version may not speak RoleHold at all.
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
		return out, false // nothing to remember: the default is the same
	}
	return out, rec == nil || rec.Held != out.Held || !bytes.Equal(rec.Digest, out.Digest)
}

// Hold is the record of a RoleHold{held:true} for cfg.
func Hold(cfg *hubv1.NodeConfig) Record {
	return Record{Held: true, Digest: wire.RoleAddrsDigest(cfg)}
}

// Clear is the record of a RoleHold{held:false} for cfg, and false when the message
// does not lift the hold of a node that serves cfg (a stale digest, a hold, no config).
func Clear(m *hubv1.RoleHold, cfg *hubv1.NodeConfig) (Record, bool) {
	if !wire.RoleClearApplies(m, cfg) {
		return Record{}, false
	}
	return Record{Held: false, Digest: wire.RoleAddrsDigest(cfg)}, true
}
