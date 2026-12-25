package store

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func HashHex(h [32]byte) string { return hex.EncodeToString(h[:]) }

func ParseHashHex(s string) ([32]byte, bool) {
	var h [32]byte
	if len(s) != 64 {
		return h, false
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return h, false
	}
	copy(h[:], b)
	return h, true
}

func (r *Root) BlobPath(h [32]byte) string { return r.Path(DirBlobs, HashHex(h)) }

func (r *Root) QuarantinePath(h [32]byte) string { return r.Path(DirQuarantine, HashHex(h)) }

func (r *Root) incomingPath(h [32]byte) string { return filepath.Join(r.IncomingDir(), HashHex(h)) }

func (r *Root) ReadBlob(h [32]byte) ([]byte, error) {
	b, err := os.ReadFile(r.BlobPath(h))
	if err != nil {
		return nil, err
	}
	if sha256.Sum256(b) != h {
		return nil, fmt.Errorf("store: blob %s does not hash to its name", HashHex(h)[:12])
	}
	return b, nil
}

func (r *Root) HasBlob(h [32]byte) bool {
	_, err := os.Stat(r.BlobPath(h))
	return err == nil
}

func (r *Root) BlobIntact(h [32]byte) bool {
	_, err := r.ReadBlob(h)
	return err == nil
}

func (r *Root) StageBlob(h [32]byte, data []byte) error {
	return r.W.WriteFile(r.incomingPath(h), data, ModePrivate)
}

func (r *Root) PromoteBlob(h [32]byte) error {
	src := r.incomingPath(h)
	if err := os.Chmod(src, ModeShared); err != nil {
		return err
	}
	return r.W.RenameFile(src, r.BlobPath(h))
}

func (r *Root) SetAsideStaged(h [32]byte) error {
	return r.W.RenameFile(r.incomingPath(h), r.QuarantinePath(h))
}

func (r *Root) DropStaged(h [32]byte) {
	_ = os.Remove(r.incomingPath(h))
}

func (r *Root) PutBlob(h [32]byte, data []byte) error {
	if sha256.Sum256(data) != h {
		return errors.New("store: blob bytes do not hash to the name")
	}
	if r.HasBlob(h) {
		return nil
	}
	return r.W.WriteFile(r.BlobPath(h), data, ModeShared)
}

func (r *Root) DeleteBlob(h [32]byte) error {
	err := os.Remove(r.BlobPath(h))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (r *Root) ListBlobs() ([][32]byte, error) {
	ents, err := os.ReadDir(r.Path(DirBlobs))
	if err != nil {
		return nil, err
	}
	var out [][32]byte
	for _, e := range ents {
		if h, ok := ParseHashHex(e.Name()); ok && !e.IsDir() {
			out = append(out, h)
		}
	}
	return out, nil
}

func logName(seq uint64) string { return fmt.Sprintf("%020d.entry", seq) }

func (r *Root) AppendEntry(seq uint64, stored []byte) error {
	return r.W.WriteFile(r.Path(DirLog, logName(seq)), stored, ModePrivate)
}

func (r *Root) ReadEntry(seq uint64) ([]byte, error) {
	return os.ReadFile(r.Path(DirLog, logName(seq)))
}

func (r *Root) LogSeqs() ([]uint64, error) {
	ents, err := os.ReadDir(r.Path(DirLog))
	if err != nil {
		return nil, err
	}
	var out []uint64
	for _, e := range ents {
		n, ok := strings.CutSuffix(e.Name(), ".entry")
		if !ok {
			continue
		}
		if seq, err := strconv.ParseUint(n, 10, 64); err == nil {
			out = append(out, seq)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func (r *Root) PruneLog(below uint64) (int, error) {
	seqs, err := r.LogSeqs()
	if err != nil {
		return 0, err
	}
	n := 0
	for _, s := range seqs {
		if s >= below {
			break
		}
		if err := os.Remove(r.Path(DirLog, logName(s))); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return n, err
		}
		n++
	}
	return n, nil
}

const MaxQuarantineBytes int64 = 512 << 20

func (r *Root) DeleteQuarantined(h [32]byte) error {
	err := os.Remove(r.QuarantinePath(h))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}

func (r *Root) TrimQuarantine(keep func([32]byte) bool, limit int64) int {
	ents, err := os.ReadDir(r.Path(DirQuarantine))
	if err != nil {
		return 0
	}
	type file struct {
		h    [32]byte
		size int64
		mod  time.Time
	}
	var kept []file
	var total int64
	n := 0
	for _, e := range ents {
		h, ok := ParseHashHex(e.Name())
		if !ok || e.IsDir() {
			continue
		}
		if !keep(h) {
			if r.DeleteQuarantined(h) == nil {
				n++
			}
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		kept = append(kept, file{h, info.Size(), info.ModTime()})
		total += info.Size()
	}
	sort.Slice(kept, func(i, j int) bool { return kept[i].mod.Before(kept[j].mod) })
	for _, f := range kept {
		if total <= limit {
			break
		}
		if r.DeleteQuarantined(f.h) == nil {
			total -= f.size
			n++
		}
	}
	return n
}
