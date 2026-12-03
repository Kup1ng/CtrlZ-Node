package agent

import (
	"path/filepath"
	"testing"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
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
	a.catalogWanted(&policyv1.CatalogRef{})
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
	a.catalogWanted(&policyv1.CatalogRef{})
	if a.imageGateOpen() {
		t.Fatal("held node was open")
	}
	a.releaseImageGate()
	if !a.imageGateOpen() {
		t.Fatal("not released by the first set")
	}

	// A node that served an image before is never held.
	a = gateAgent(t, &now)
	a.catalogWanted(&policyv1.CatalogRef{})
	a.imageServed.Store(true)
	if !a.imageGateOpen() {
		t.Fatal("a node with an image was held")
	}

	// The wait is configurable, for tests of the whole agent.
	a = gateAgent(t, &now)
	a.cfg.FirstSetWait = time.Second
	a.catalogWanted(&policyv1.CatalogRef{})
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
	if a.catAcked.Load() != 4 || mem.Count(alert.CatalogDNSRefused) != 1 {
		t.Fatalf("a refusal changed the version to %d or raised %d alerts", a.catAcked.Load(), mem.Count(alert.CatalogDNSRefused))
	}
	a.onCatalogAck(5, "")
	if a.catAcked.Load() != 5 || mem.Cleared(alert.CatalogDNSRefused) < 2 {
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

// The wait runs from the moment the log first names a reference, not from the start of the agent:
// a node that waited an hour for its first entry is held for its first set all the same.
func TestTheWaitForTheFirstSetRunsFromTheFirstReference(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	now := t0
	a := gateAgent(t, &now)
	now = t0.Add(2 * time.Hour)
	a.catalogWanted(&policyv1.CatalogRef{})
	if a.imageGateOpen() {
		t.Fatal("the wait was counted from the start of the agent")
	}
	now = now.Add(firstSetWait)
	if !a.imageGateOpen() {
		t.Fatal("not released FirstSetWait after the reference")
	}
}

// A gate that holds nothing sends nothing: the sweep's tick must not publish the current image of
// a node that waits for no set, or dns would confirm the image of an entry whose batch is not
// finished and the revocations of that entry would end early.
func TestGateTickSendsOnlyAnImageItHeld(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	now := t0
	a := gateAgent(t, &now)
	a.catalogWanted(&policyv1.CatalogRef{})
	a.gateTick()
	if a.imageServed.Load() || a.imageHeld.Load() {
		t.Fatal("the tick sent or held an image that nobody published")
	}
	a.publishImage("img-1")
	if !a.imageHeld.Load() || a.imageServed.Load() {
		t.Fatal("the first image of a node with a wanted set was not held")
	}
	now = t0.Add(firstSetWait)
	a.gateTick()
	if a.imageHeld.Load() || !a.catGateOpen.Load() {
		t.Fatal("the held image was not released by the timeout")
	}
}

// dns's refusal has its own alert: an ack of the set already in use must not end the agent's
// own refusal of a newer one.
func TestAnAckDoesNotEndTheAgentsOwnRefusal(t *testing.T) {
	mem := &alert.Memory{}
	a := &Agent{al: mem}
	a.onCatalogAck(4, "open")
	a.onCatalogAck(3, "")
	if mem.Cleared(alert.CatalogRefused) != 0 {
		t.Fatal("an ack ended the agent's catalog_refused")
	}
	if mem.Cleared(alert.CatalogDNSRefused) == 0 {
		t.Fatal("a good ack did not end dns's refusal")
	}
}

// N1C-r1-5 and N1C-r1-7: a catalog message the socket would refuse is an error, not a silent drop:
// the set is not counted as served, and the first image's gate stays shut.
func TestAMessageTheSocketRefusesIsAnErrorAndLeavesTheGateShut(t *testing.T) {
	t0 := time.Unix(1_000_000, 0)
	now := t0
	a := gateAgent(t, &now)
	a.catalogWanted(&policyv1.CatalogRef{})
	ref := &policyv1.CatalogRef{CatalogVersion: 1}

	tooMany := make([]string, sock.MaxCatalogPaths+1)
	for i := range tooMany {
		tooMany[i] = "/var/lib/ctrlz/catalog/x"
	}
	if err := a.serveCatalog(ref, tooMany); err == nil {
		t.Fatal("a message with more paths than the socket carries was taken")
	}
	if a.catGateOpen.Load() {
		t.Fatal("the gate opened for a set dns never received")
	}
	if err := a.serveCatalog(ref, []string{"/var/lib/ctrlz/catalog/x"}); err != nil {
		t.Fatalf("a message that fits was refused: %v", err)
	}
	if !a.catGateOpen.Load() {
		t.Fatal("the gate stayed shut after the set was handed over")
	}
}
