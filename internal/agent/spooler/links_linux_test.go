//go:build linux

package spooler

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// This file is Linux only, like the node: a symlink and a FIFO planted by a dns that was taken
// over, which the agent must neither follow nor block on. It is a file of its own, with no
// non-Linux twin, so that every test file is built on the runner that runs it.
func mkfifo(p string) error { return syscall.Mkfifo(p, 0o600) }

func TestLinksAndPipesAreNotFollowed(t *testing.T) {
	w := newWorld(t, nil)
	secret := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(secret, []byte("do not read"), 0o600); err != nil {
		t.Fatal(err)
	}
	name := fmt.Sprintf("%013d-%016x-1.lb", ms(t0), 1)
	if err := os.Symlink(secret, filepath.Join(w.dir, "log", name)); err != nil {
		t.Fatal(err)
	}
	name2 := fmt.Sprintf("%013d-%016x-1.lb", ms(t0), 2)
	if err := mkfifo(filepath.Join(w.dir, "log", name2)); err != nil {
		t.Fatal(err)
	}
	w.s.Scan()
	done := make(chan []*Item, 1)
	go func() { done <- w.s.TakeLogs(8) }()
	select {
	case got := <-done:
		if len(got) != 0 {
			t.Fatalf("%+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a FIFO blocked the agent")
	}
	if b, _ := os.ReadFile(secret); string(b) != "do not read" {
		t.Fatal("the target was touched")
	}
	if len(w.ls("log")) != 0 {
		t.Fatalf("left: %v", w.ls("log"))
	}
}
