//go:build unix

package verify

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
)

// keptOwnership holds the copy and the two directories above it (the kept-node directory and the
// upgrade directory) to one rule: a plain directory or file, never a link, owned by owner, and
// writable by owner alone. The agent's group has traverse right on the upgrade directory so that it can
// read result.json, and no write right anywhere; a mode that let the group or others write would
// show here. Directories further up are the operating system's and are not judged.
func keptOwnership(dir string, owner uint32) error {
	clean := filepath.Clean(dir)
	for _, d := range []string{clean, filepath.Dir(clean), filepath.Dir(filepath.Dir(clean))} {
		if err := keptEntry(d, owner, true); err != nil {
			return err
		}
	}
	return filepath.WalkDir(clean, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == clean {
			return nil
		}
		return keptEntry(p, owner, d.IsDir())
	})
}

func keptEntry(p string, owner uint32, wantDir bool) error {
	fi, err := os.Lstat(p)
	if err != nil {
		return errors.New("an entry cannot be read")
	}
	m := fi.Mode()
	if m&os.ModeSymlink != 0 || (wantDir && !m.IsDir()) || (!wantDir && !m.IsRegular()) {
		return errors.New("an entry is a link or not a plain file or directory")
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok || st.Uid != owner {
		return errors.New("an entry is not owned by root")
	}
	if m.Perm()&0o022 != 0 {
		return errors.New("an entry can be written by a group or others")
	}
	return nil
}
