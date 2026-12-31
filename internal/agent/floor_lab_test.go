package agent_test

// The agent while its state is behind the image dns serves (p4-nodes 7.6a). The rules of the
// floor are tested in internal/store/apply; here it is what the agent says meanwhile.

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// A damaged state file is said to the admin, and until the replay has reached the image what
// is cut is what dns serves as cut. A rotted file of the second tenant that dns reports is
// counted, although the fresh state has no Endpoint at all; the first tenant's Endpoint,
// Degraded in the replayed state because the hub no longer has a blob that an older entry
// bound, is neither counted nor reported, since dns still answers it. Mutants: no alert for
// the damaged file; the list of dns held against the state below the floor; the state's
// Degraded counted below the floor.
func TestBelowTheFloorTheCutsAreThoseOfWhatIsServed(t *testing.T) {
	l := newLab(t)
	l.cfg.CutReportAfter = 10 * time.Millisecond
	a1, b1, c := storetest.Blob(t, "a1.example.com"), storetest.Blob(t, "b1.example.com"), storetest.Blob(t, "c.example.com")
	first, second := storetest.Endpoint(1, b1).EndpointId, storetest.Endpoint(2, c).EndpointId
	l.addEntry([][]byte{a1, c}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, a1), storetest.Endpoint(2, c)}, PairTable: storetest.Table(3, 0)})
	gone := storetest.Hash(a1)
	l.addEntry([][]byte{b1}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, b1)}, DelBlobs: [][]byte{gone[:]}})
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(headNotice(2))
	eventually(t, "both entries applied", func() bool { return lastHB(s).AppliedSeq == 2 })
	l.stop()

	// The state is damaged, the first tenant's old file is gone here and at the hub, and the
	// hub serves no entry yet.
	path := filepath.Join(l.cfg.Root, store.DirState, "state.bin")
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data[50] ^= 0xff
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(l.cfg.Root, "blobs", store.HashHex(gone)))
	entries, head := l.hub.Entries, l.hub.Head
	l.hub.Script(func(h *fakehub.Hub) { delete(h.Blobs, gone); h.Entries, h.Head = nil, nil })
	l.start()
	if l.alerts.Count(alert.StateDamaged) == 0 {
		t.Fatal("no alert for the damaged state file")
	}
	l.attachDNS()
	s = l.session()
	_ = s.Send(serverTime())
	stats := func(list ...sock.CutEndpoint) {
		l.dnsCl.Send(&sock.Msg{Type: sock.TypeStats, Stats: &sock.Stats{Cut: list, CutTotal: uint32(len(list))}})
	}
	said := func(want string) {
		t.Helper()
		eventually(t, want, func() bool { return l.alerts.Last(alert.EndpointCut) == want })
	}
	hc := storetest.Hash(c)
	stats(sock.CutEndpoint{Endpoint: second, Blob: hc[:], Why: sock.CutDamaged})
	said("DNS is cut for 1 endpoints whose policy cannot be read")

	// Entry 1 is replayed: the first tenant is Degraded in the state, and dns answers it.
	oldHead := signHead(t, l.keys, 1, wire.EntryHash([32]byte{}, entries[0].EntryBytes))
	l.hub.Script(func(h *fakehub.Hub) { h.Entries, h.Head = entries[:1], oldHead })
	_ = s.Send(headNotice(1))
	eventually(t, "entry 1 replayed", func() bool { return lastHB(s).AppliedSeq == 1 })
	time.Sleep(500 * time.Millisecond) // what the replay changed would be told by now
	noReportOfFirst := func() {
		t.Helper()
		if got := l.alerts.Last(alert.EndpointCut); got != "DNS is cut for 1 endpoints whose policy cannot be read" {
			t.Fatalf("alert: %q", got)
		}
		for _, m := range s.Messages() {
			if r := m.GetQuarantineReport(); r.GetSection() == "policy_cut" && bytesEq(r.GetItem(), first) {
				t.Fatal("an Endpoint that dns answers was reported as cut")
			}
		}
	}
	noReportOfFirst()

	// The floor is reached.
	l.hub.Script(func(h *fakehub.Hub) { h.Entries, h.Head = entries, head })
	_ = s.Send(headNotice(2))
	eventually(t, "entry 2 replayed", func() bool { return lastHB(s).AppliedSeq == 2 })
	time.Sleep(500 * time.Millisecond)
	noReportOfFirst()
	stats()
	eventually(t, "the alert cleared", func() bool { return l.alerts.Cleared(alert.EndpointCut) == 1 })
}
