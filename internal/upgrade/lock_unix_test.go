//go:build unix

package upgrade

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// A second `upgrade unbound` while one runs is refused before it touches the stage directory or the
// install record, which the first one's rollback depends on (O7-r3-2). A run that finished leaves
// the lock free for the next one.
func TestUpgradeUnboundRefusesASecondRunAtTheSameTime(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	if err := os.MkdirAll(h.env.KeepDir, 0o700); err != nil {
		t.Fatal(err)
	}
	// Another process holds the lock: a second open file description conflicts with ours.
	f, err := os.OpenFile(filepath.Join(h.env.KeepDir, "unbound.lock"), os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(h.env.KeepDir, "unbound", "7")
	write(t, filepath.Join(staged, "marker"), "first run's stage")

	err = h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if !errors.Is(err, errUpgradeRunning) {
		t.Fatalf("err = %v, want the refusal of a second run", err)
	}
	if _, serr := os.Stat(filepath.Join(staged, "marker")); serr != nil {
		t.Fatalf("the second run touched the first one's stage: %v", serr)
	}
	if ev := h.runner.seen(); ev != "" {
		t.Fatalf("the second run ran something: %s", ev)
	}

	_ = f.Close()
	if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err != nil {
		t.Fatalf("after the first run ended: %v", err)
	}
}
