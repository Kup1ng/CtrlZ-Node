package xray

import (
	"os"
	"path/filepath"
	"testing"
)

// A write of a slot file that was cut off leaves its temporary file beside the target, with every
// credential in it. Nothing else would ever name it again, so a removed exit stayed in it for good.
func TestAgentStartSweepsTheLeftoversBesideTheSlotFiles(t *testing.T) {
	r := newRig(t, nil)
	dir := filepath.Dir(r.layout.SlotJSON("a"))
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	left, other := filepath.Join(dir, ".tmp-123"), filepath.Join(dir, "keep")
	for _, p := range []string{left, other} {
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.start()
	r.config(xc(1, 7, 1, vless("198.51.100.7")))
	r.waitState(1, kApplied) // the loop runs, so the start is behind it
	if _, err := os.Stat(left); !os.IsNotExist(err) {
		t.Errorf("the leftover of a cut write stayed: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a file that is no leftover was removed: %v", err)
	}
}
