//go:build unix

package upgrade

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A SIGKILL skips the deferred RemoveAll, so a staging directory an earlier run left behind is
// removed by the next one. Only an old directory named as MkdirTemp names it goes: a recent one
// (a run in progress), a name of another shape and a file stay.
func TestUpgradeXraySweepsStaleStagingDirectories(t *testing.T) {
	h := newXrayHost(t, "ok.example")
	old := time.Now().Add(-3 * time.Hour)
	mk := func(name string, age time.Time) string {
		p := filepath.Join(h.d, name)
		if err := os.MkdirAll(filepath.Join(p, "bin"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "bin", "xray"), []byte("half a bundle"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(p, age, age); err != nil {
			t.Fatal(err)
		}
		return p
	}
	stale := mk("ctrlz-upgrade-123456789", old)
	live := mk("ctrlz-upgrade-987654321", time.Now())
	otherName := mk("ctrlz-upgrade-notdigits", old)
	foreign := mk("other-123456789", old)

	if err := h.env.DoXray(context.Background(), xrayTag); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(stale); err == nil {
		t.Error("a stale staging directory was left")
	}
	for _, p := range []string{live, otherName, foreign} {
		if _, err := os.Lstat(p); err != nil {
			t.Errorf("%s was removed", filepath.Base(p))
		}
	}
}
