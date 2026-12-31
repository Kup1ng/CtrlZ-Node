package sock

import "testing"

// peer_run is a state slot with two 16-byte ids, so a dns that restarts is told it again. It fails
// when a wrong length is let through, when a second run does not replace the first in the snapshot,
// and when another generation's field may ride on it.
func TestPeerRunIsACheckedStateSlot(t *testing.T) {
	id := make([]byte, 16)
	run := func(n, r int) *Msg {
		return &Msg{Type: TypePeerRun, PeerRun: &PeerRun{Node: id[:n], Run: id[:r]}}
	}
	for _, bad := range []*Msg{
		run(15, 16), run(16, 0), {Type: TypePeerRun},
		{Type: TypePeerRun, PeerRun: run(16, 16).PeerRun, GrantSent: &GrantSent{GrantID: id, Result: GrantUnsent}},
		{Type: TypeGrantSent, GrantSent: &GrantSent{GrantID: id, Result: GrantUnsent}, PeerRun: run(16, 16).PeerRun},
	} {
		if err := Check(bad); err == nil {
			t.Errorf("accepted: %+v", bad)
		}
	}
	a, b := run(16, 16), run(16, 16)
	if err := Check(a); err != nil {
		t.Fatal(err)
	}
	ka, oka := keyOf(a)
	kb, okb := keyOf(b)
	if !oka || !okb || ka != kb {
		t.Fatalf("not one slot: %q %v, %q %v", ka, oka, kb, okb)
	}
	s := &Server{state: map[string]*Msg{}}
	if err := s.Publish(a); err != nil {
		t.Fatal(err)
	}
	if err := s.Publish(b); err != nil {
		t.Fatal(err)
	}
	if len(s.state) != 1 || s.state[ka] != b {
		t.Fatalf("the snapshot holds %d slots", len(s.state))
	}
	if s.Send(a) {
		t.Fatal("a state slot was sent as an event")
	}
}
