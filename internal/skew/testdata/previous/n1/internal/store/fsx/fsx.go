package fsx

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type Step uint8

const (
	StepCreate Step = iota + 1
	StepWrite
	StepSync
	StepRename
	StepSyncDir
)

func (s Step) String() string {
	switch s {
	case StepCreate:
		return "create"
	case StepWrite:
		return "write"
	case StepSync:
		return "sync"
	case StepRename:
		return "rename"
	case StepSyncDir:
		return "syncdir"
	}
	return "step?"
}

func Steps() []Step { return []Step{StepCreate, StepWrite, StepSync, StepRename, StepSyncDir} }

var ErrInjected = errors.New("fsx: injected failure")

const tempMarker = ".tmp-"

type Writer struct {
	Hook func(path string, s Step) error
}

func (w *Writer) step(path string, s Step) error {
	if w != nil && w.Hook != nil {
		return w.Hook(path, s)
	}
	return nil
}

func (w *Writer) WriteFile(path string, data []byte, mode fs.FileMode) error {
	dir := filepath.Dir(path)
	if err := w.step(path, StepCreate); err != nil {
		return err
	}
	tmp, err := createTemp(dir, filepath.Base(path))
	if err != nil {
		return err
	}
	name := tmp.Name()

	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return err
	}
	if err := w.step(path, StepWrite); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Chmod(mode); err != nil && runtime.GOOS != "windows" {
		return fail(err)
	}
	if err := w.step(path, StepSync); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return err
	}
	if err := w.step(path, StepRename); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		os.Remove(name)
		return err
	}
	if err := w.step(path, StepSyncDir); err != nil {
		return err
	}
	return SyncDir(dir)
}

func (w *Writer) RenameFile(from, to string) error {
	if err := w.step(to, StepRename); err != nil {
		return err
	}
	if err := os.Rename(from, to); err != nil {
		return err
	}
	if err := w.step(to, StepSyncDir); err != nil {
		return err
	}
	if err := SyncDir(filepath.Dir(to)); err != nil {
		return err
	}
	if filepath.Dir(from) != filepath.Dir(to) {
		return SyncDir(filepath.Dir(from))
	}
	return nil
}

func (w *Writer) RenameDir(from, to string) error {
	if err := w.step(to, StepRename); err != nil {
		return err
	}
	if err := os.Rename(from, to); err != nil {
		return err
	}
	if err := w.step(to, StepSyncDir); err != nil {
		return err
	}
	return SyncDir(filepath.Dir(to))
}

func (w *Writer) ReplaceSymlink(link, target string) error {
	dir := filepath.Dir(link)
	if err := w.step(link, StepCreate); err != nil {
		return err
	}
	tmp := filepath.Join(dir, "."+filepath.Base(link)+tempMarker+randSuffix())
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	if err := w.step(link, StepRename); err != nil {
		return err
	}
	if err := os.Rename(tmp, link); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := w.step(link, StepSyncDir); err != nil {
		return err
	}
	return SyncDir(dir)
}

func SyncDir(dir string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func CleanTemps(dir string, recurse bool) (int, error) {
	n := 0
	entries, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, err
	}
	for _, e := range entries {
		p := filepath.Join(dir, e.Name())
		if strings.HasPrefix(e.Name(), ".") && strings.Contains(e.Name(), tempMarker) {
			if err := os.RemoveAll(p); err != nil {
				return n, err
			}
			n++
			continue
		}
		if recurse && e.IsDir() {
			m, err := CleanTemps(p, true)
			n += m
			if err != nil {
				return n, err
			}
		}
	}
	return n, nil
}

func TempDir(final string) string {
	return filepath.Join(filepath.Dir(final), "."+filepath.Base(final)+tempMarker+randSuffix())
}

func createTemp(dir, base string) (*os.File, error) {
	for i := 0; i < 8; i++ {
		name := filepath.Join(dir, "."+base+tempMarker+randSuffix())
		f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err == nil {
			return f, nil
		}
		if !errors.Is(err, fs.ErrExist) {
			return nil, err
		}
	}
	return nil, errors.New("fsx: cannot find a free temporary name")
}

func randSuffix() string {
	var b [6]byte
	if _, err := rand.Read(b[:]); err != nil {

		return "000000000000"
	}
	return hex.EncodeToString(b[:])
}

var ErrCorrupt = errors.New("fsx: sealed file is corrupt")

func Seal(magic string, body []byte) []byte {
	if len(magic) != 4 {
		panic("fsx: magic must be 4 bytes")
	}
	sum := sha256.Sum256(body)
	out := make([]byte, 0, 4+32+len(body))
	out = append(out, magic...)
	out = append(out, sum[:]...)
	return append(out, body...)
}

func Unseal(magic string, data []byte) ([]byte, error) {
	if len(data) < 36 || string(data[:4]) != magic {
		return nil, fmt.Errorf("%w: bad frame", ErrCorrupt)
	}
	body := data[36:]
	sum := sha256.Sum256(body)
	if !bytes.Equal(sum[:], data[4:36]) {
		return nil, fmt.Errorf("%w: checksum", ErrCorrupt)
	}
	return body, nil
}

func KeepSetgid(path string) fs.FileMode {
	if st, err := os.Stat(path); err == nil {
		return st.Mode() & fs.ModeSetgid
	}
	return 0
}
