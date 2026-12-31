package agent

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// The parts hear of another dns process, not of the same one connecting again, and the run is kept
// while no dns is connected: the peer ends its streams on this (p4b-proxy 4.5). The peer_run slot
// is published like the locations. It fails when a connection is taken for a new process, and when
// a subscriber's panic costs the others the news.
func TestOnlyAnotherDNSProcessIsANewRun(t *testing.T) {
	d := &DNS{}
	if _, ok := d.Run(); ok {
		t.Fatal("a run before any dns connected")
	}
	var told int
	d.OnRun(func() { panic("subscriber") })
	d.OnRun(func() { told++ })
	one, two := [16]byte{1}, [16]byte{2}
	d.noteRun(one)
	d.noteRun(one)
	if run, ok := d.Run(); !ok || run != one || told != 1 {
		t.Fatalf("after one process twice: %x %v, told %d", run, ok, told)
	}
	d.noteRun(two)
	if run, _ := d.Run(); run != two || told != 2 {
		t.Fatalf("after another process: %x, told %d", run, told)
	}
	id := make([]byte, 16)
	if err := d.Publish(&sock.Msg{Type: sock.TypePeerRun, PeerRun: &sock.PeerRun{Node: id, Run: id}}); err != nil {
		t.Fatalf("the peer part cannot publish its slot: %v", err)
	}
}
