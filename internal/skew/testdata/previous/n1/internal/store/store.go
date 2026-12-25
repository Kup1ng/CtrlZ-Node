package store

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
)

const (
	DirState      = "state"
	DirLog        = "log"
	DirBlobs      = "blobs"
	DirQuarantine = "quarantine"
	DirImage      = "image"
	DirPush       = "push"
	DirKeys       = "keys"
	DirConfig     = "config"

	DirCatalog = "catalog"
)

const ImageServedFile = "image_served"

const GateEraFile = "catalog_gate"

const (
	ModeShared  fs.FileMode = 0o640
	ModePrivate fs.FileMode = 0o600
)

var layout = []struct {
	name string
	mode fs.FileMode
}{
	{"", 0o750},
	{DirState, 0o700},
	{DirLog, 0o700},
	{DirBlobs, 0o750},
	{DirQuarantine, 0o700},
	{DirImage, 0o750},
	{DirPush, 0o700},
	{DirKeys, 0o700},
	{DirConfig, 0o750},
	{DirCatalog, 0o750},
}

type Root struct {
	dir string

	W *fsx.Writer
}

func Open(dir string, w *fsx.Writer) (*Root, error) {
	if dir == "" {
		return nil, errors.New("store: empty root directory")
	}
	if w == nil {
		w = &fsx.Writer{}
	}
	r := &Root{dir: dir, W: w}
	for _, l := range layout {
		p := filepath.Join(dir, l.name)
		if err := os.MkdirAll(p, l.mode); err != nil {
			return nil, fmt.Errorf("store: create %s: %w", l.name, err)
		}

		if err := os.Chmod(p, l.mode|fsx.KeepSetgid(p)); err != nil {
			return nil, fmt.Errorf("store: chmod %s: %w", l.name, err)
		}
	}
	if _, err := fsx.CleanTemps(dir, true); err != nil {
		return nil, fmt.Errorf("store: clean temporary files: %w", err)
	}

	if err := os.RemoveAll(r.IncomingDir()); err != nil {
		return nil, fmt.Errorf("store: clear incoming: %w", err)
	}
	if err := os.MkdirAll(r.IncomingDir(), 0o700); err != nil {
		return nil, fmt.Errorf("store: create incoming: %w", err)
	}
	return r, nil
}

func (r *Root) Dir() string { return r.dir }

func (r *Root) Path(elem ...string) string {
	return filepath.Join(append([]string{r.dir}, elem...)...)
}

func (r *Root) IncomingDir() string { return r.Path(DirQuarantine, "incoming") }

func (r *Root) KeyPath(name string) string { return r.Path(DirKeys, name) }

func (r *Root) WriteKey(name string, data []byte) error {
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." {
		return fmt.Errorf("store: %q is not a plain file name", name)
	}
	return r.W.WriteFile(r.KeyPath(name), data, ModePrivate)
}
