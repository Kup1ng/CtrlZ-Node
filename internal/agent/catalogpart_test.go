package agent

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
)

func gateAgent(t *testing.T, now *time.Time) *Agent {
	t.Helper()
	root, err := store.Open(filepath.Join(t.TempDir(), "ctrlz"), nil)
	if err != nil {
		t.Fatal(err)
	}
	return &Agent{root: root, now: func() time.Time { return *now }, started: *now, lastPub: map[string]string{}, al: alert.Discard{}}
}

// The first image of a new node waits for its first set when the log names one, and only then
// (p6-catalog 11.3): a node that already serves an image, or whose log names no set, is not held.
func TestTheFirstImageWaitsForTheFirstSetOnlyWhenThereIsOneToWaitFor(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	now := t0

	a := gateAgent(t, &now)
	if !a.imageGateOpen() {
		t.Fatal("held with no set wanted")
	}

	a = gateAgent(t, &now)
	a.catWanted.Store(true)
	if a.imageGateOpen() {
		t.Fatal("a new node with a wanted set was not held")
	}
	now = t0.Add(9 * time.Minute)
	if a.imageGateOpen() {
		t.Fatal("released before 10 minutes")
	}
	now = t0.Add(10 * time.Minute)
	if !a.imageGateOpen() || !a.catGateOpen.Load() {
		t.Fatal("not released after 10 minutes")
	}

	// Serving the first set releases it at once.
	now = t0
	a = gateAgent(t, &now)
	a.catWanted.Store(true)
	if a.imageGateOpen() {
		t.Fatal("held node was open")
	}
	a.releaseImageGate()
	if !a.imageGateOpen() {
		t.Fatal("not released by the first set")
	}

	// A node that served an image before is never held.
	a = gateAgent(t, &now)
	a.catWanted.Store(true)
	a.hadImage = true
	if !a.imageGateOpen() {
		t.Fatal("a node with an image was held")
	}

	// The wait is configurable, for tests of the whole agent.
	a = gateAgent(t, &now)
	a.cfg.FirstSetWait = time.Second
	a.catWanted.Store(true)
	now = t0.Add(2 * time.Second)
	if !a.imageGateOpen() {
		t.Fatal("Config.FirstSetWait was not used")
	}
}

// The Heartbeat's catalog_version is what dns acknowledged: a refusal keeps the old one and
// raises the alert, the next good ack ends it, and a dns that is gone has acknowledged nothing.
func TestCatalogAckIsTheHeartbeatVersion(t *testing.T) {
	mem := &alert.Memory{}
	a := &Agent{al: mem}
	a.onCatalogAck(4, "")
	if a.catAcked.Load() != 4 {
		t.Fatal("an ack was not kept")
	}
	a.onCatalogAck(5, "open")
	if a.catAcked.Load() != 4 || mem.Count(alert.CatalogRefused) != 1 {
		t.Fatalf("a refusal changed the version to %d or raised %d alerts", a.catAcked.Load(), mem.Count(alert.CatalogRefused))
	}
	a.onCatalogAck(5, "")
	if a.catAcked.Load() != 5 || mem.Cleared(alert.CatalogRefused) < 2 {
		t.Fatal("a good ack did not end the alert")
	}
	h := a.sockHandlers()
	h.Connected(false)
	if a.catAcked.Load() != 0 {
		t.Fatal("the version outlived the connection of dns")
	}
}

// Nothing here may panic before the Control client exists (the manager reports at start).
func TestReportCatalogBlobBeforeTheControlClientExists(t *testing.T) {
	a := &Agent{}
	a.reportCatalogBlob([32]byte{1}, "bad_magic")
}
