//go:build linux

package spooler

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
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

// Links and pipes under dot names, a link to a directory and names no tool expects: all go,
// at once and however young, and nothing a link points at is touched. Mutations caught: dot
// entries judged by age before their kind, and a removal that follows a link.
func TestForeignKindsAndOddNamesGo(t *testing.T) {
	w := newWorld(t, nil)
	outside := t.TempDir()
	kept := filepath.Join(outside, "kept")
	if err := os.WriteFile(kept, []byte("kept"), 0o600); err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(w.dir, "log")
	for name, target := range map[string]string{".to-dir.tmp": outside, "to-dir": outside, ".to-file.tmp": kept, "dangling": "/nonexistent"} {
		if err := os.Symlink(target, filepath.Join(log, name)); err != nil {
			t.Fatal(err)
		}
	}
	if err := mkfifo(filepath.Join(log, ".pipe.tmp")); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"new\nline", "tab\there", "back\\slash", "\xff\xfe", "star*?"} {
		w.put("log", n, []byte("x"))
	}
	w.s.Scan()
	if l := w.ls("log"); len(l) != 0 {
		t.Fatalf("left: %q", l)
	}
	if b, _ := os.ReadFile(kept); string(b) != "kept" {
		t.Fatal("the target of a link was touched")
	}
}

// Blocks reserved past the end of a file are on the disk and not in its length. Mutations
// caught: files judged and counted by length alone.
func TestReservedBlocksAreCounted(t *testing.T) {
	w := newWorld(t, nil)
	reserve := func(name string, n int64) {
		t.Helper()
		f, err := os.OpenFile(filepath.Join(w.dir, "log", name), os.O_WRONLY|os.O_CREATE, 0o640)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if _, err := f.Write([]byte("x")); err != nil {
			t.Fatal(err)
		}
		if err := unix.Fallocate(int(f.Fd()), unix.FALLOC_FL_KEEP_SIZE, 0, n); err != nil {
			t.Fatal(err)
		}
	}
	small := fmt.Sprintf("%013d-%016x-1.lb", ms(t0), 1)
	reserve(small, 2<<20)
	reserve(fmt.Sprintf("%013d-%016x-1.lb", ms(t0), 2), 16<<20)
	reserve(".huge.tmp", 16<<20)
	w.s.Scan()
	if l := w.ls("log"); len(l) != 1 || l[0] != small {
		t.Fatalf("left: %v", l)
	}
	if st := w.s.Stats(); st.Bytes < 2<<20 {
		t.Fatalf("a file holding 2 MiB is counted as %d bytes", st.Bytes)
	}
}

// Short asks what the listed files hold on the disk. A sparse file costs dns nothing and a second
// name costs nothing either, so neither may make the spool look like the cause of a full disk
// (NUNITS-S2-2). Mutations caught: lengths summed for Short, and a file counted once for each of
// its names, in bytes or in number. The caps still count lengths.
func TestShortCountsWhatTheFilesHold(t *testing.T) {
	const mib = 1 << 20
	var room Room
	w := newWorld(t, func(c *Config) {
		c.MaxLogBytes = 1 << 30
		c.FS = func(string) (Room, error) { return room, nil }
	})
	name := func(i int) string { return fmt.Sprintf("%013d-%016x-1.lb", ms(t0), i) }
	for i := range 8 {
		w.put("log", name(i), nil)
		if err := os.Truncate(filepath.Join(w.dir, "log", name(i)), 4*mib); err != nil {
			t.Fatal(err)
		}
	}
	w.s.Scan()
	room = Room{Free: 0, Total: 40 * mib}
	if st := w.s.Stats(); st.Bytes != 32*mib {
		t.Fatalf("the caps count %d bytes, want the lengths", st.Bytes)
	}
	if !w.s.Short() {
		t.Fatal("sparse files account for a full disk")
	}

	for i := range 8 {
		if err := os.Remove(filepath.Join(w.dir, "log", name(i))); err != nil {
			t.Fatal(err)
		}
	}
	one := filepath.Join(w.dir, "log", name(100))
	w.put("log", name(100), make([]byte, 4*mib))
	for i := range 6 {
		if err := os.Link(one, filepath.Join(w.dir, "log", name(101+i))); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(one, filepath.Join(w.dir, "cnt", fmt.Sprintf("%013d-0300-%016x.cb", t0.Unix(), i+1))); err != nil {
			t.Fatal(err)
		}
	}
	w.s.Scan()
	room = Room{Free: 0, Total: 20 * mib}
	if !w.s.Short() {
		t.Fatal("one file of 4 MiB under thirteen names accounts for 20 MiB")
	}
	room = Room{Free: 1 << 30, Total: 2 << 30, FreeFiles: 0, Files: 20}
	if !w.s.Short() {
		t.Fatal("thirteen names of one inode account for twenty inodes")
	}
}

// The real form of a directory the agent cannot empty (another user's, mode 0700), made here
// by taking the owner's own rights away. Root ignores them, so there is nothing to see as root.
func TestARealDirectoryTheAgentCannotEmpty(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Log("running as root, which no mode stops")
		return
	}
	w := newWorld(t, nil)
	d := filepath.Join(w.dir, "log", "theirs")
	if err := os.Mkdir(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "x"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(d, 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(d, 0o700) })
	w.s.Scan()
	if n := w.al.Count(alert.SpoolStuck); n != 1 {
		t.Fatalf("%d spool_stuck, want 1", n)
	}
}
