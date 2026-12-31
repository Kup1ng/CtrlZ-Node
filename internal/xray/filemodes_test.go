package xray

import (
	"io/fs"
	"maps"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// modeFiles records the mode each file is written with. The mode asked for is what is
// checked, not the one on disk, so the test says the same on every system.
type modeFiles struct {
	fileStore
	mu    sync.Mutex
	modes map[string]fs.FileMode
}

func (f *modeFiles) write(path string, data []byte, mode fs.FileMode) error {
	f.mu.Lock()
	f.modes[path] = mode
	f.mu.Unlock()
	return f.fileStore.write(path, data, mode)
}

func (f *modeFiles) seen() map[string]fs.FileMode {
	f.mu.Lock()
	defer f.mu.Unlock()
	return maps.Clone(f.modes)
}

// The fragments hold the credentials of the exits (7.5): the agent's own files are for the
// agent alone, and the slot file is for it and the group Xray runs in, never for others.
func TestEveryFileWithACredentialIsClosedToOthers(t *testing.T) {
	r := newRig(t, func(tm *Timing) { tm.QuietHour = 300 * time.Millisecond })
	f := &modeFiles{fileStore: r.m.files, modes: map[string]fs.FileMode{}}
	r.m.files = f
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied)
	good := r.m.goodPath(hexID(1))
	r.eventually("a good file", func() bool { _, ok := f.seen()[good]; return ok })
	want := map[string]fs.FileMode{
		filepath.Join(r.opts.StateDir, "state.json"):  0o600,
		filepath.Join(r.opts.StateDir, "wanted.json"): 0o600,
		good:                   0o600,
		r.layout.SlotJSON("a"): 0o640,
	}
	got := f.seen()
	for path, mode := range want {
		if got[path] != mode {
			t.Errorf("%s written with mode %o, want %o", filepath.Base(path), got[path], mode)
		}
	}
}
