package dns

// Auto by latency and Random by day and name (6.4, T-060, T-068), tested on the
// locView the Grants table builds from one `locations` message. No container, no
// network: only the view and its pick.

import (
	"bytes"
	"fmt"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

func cfgIDs(cs []cfgInfo) []byte {
	var out []byte
	for _, c := range cs {
		out = append(out, c.id[0])
	}
	return out
}

func unhealthy(c sock.LocationConfig) sock.LocationConfig { c.Healthy = false; return c }

// Auto takes the lowest published latency; the agent holds the hysteresis, so the
// pick moves only when the published values cross, and a tie goes to the lowest wire
// id whatever the order of the candidates.
func TestAutoPicksTheLowestPublishedLatency(t *testing.T) {
	view := func(ms5, ms6 uint32) *locView {
		return newLocView(&sock.Locations{Guard: true, Configs: []sock.LocationConfig{
			cfgL(0x51, 5, "127.0.0.20:20001", "exit0005", 1, ms5),
			cfgL(0x61, 6, "127.0.0.20:20003", "exit0006", 1, ms6),
		}})
	}
	auto := func(v *locView, cands ...uint16) uint16 {
		t.Helper()
		got, ok := v.Auto(cands)
		if !ok {
			t.Fatalf("Auto over %v found no location", cands)
		}
		return got
	}
	if got := auto(view(40, 50), 5, 6); got != 5 {
		t.Fatalf("5 is faster, Auto gave %d", got)
	}
	if got := auto(view(60, 50), 5, 6); got != 6 {
		t.Fatalf("6 is faster after the values crossed, Auto gave %d", got)
	}
	// The same values in another candidate order give the same location.
	if got := auto(view(60, 50), 6, 5); got != 6 {
		t.Fatalf("the candidate order changed the pick: %d", got)
	}
	// A tie is the lowest wire id, in either order of the candidates.
	for _, c := range [][]uint16{{5, 6}, {6, 5}} {
		if got := auto(view(50, 50), c...); got != 5 {
			t.Fatalf("a tie over %v must go to the lowest wire id, got %d", c, got)
		}
	}
	// The latency of a location is that of its lowest priority number: a faster
	// config of a later priority does not count (6.4).
	v := newLocView(&sock.Locations{Guard: true, Configs: []sock.LocationConfig{
		cfgL(0x51, 5, "127.0.0.20:20001", "exit0005", 1, 90),
		cfgL(0x52, 5, "127.0.0.20:20002", "exit005b", 2, 5),
		cfgL(0x61, 6, "127.0.0.20:20003", "exit0006", 1, 50),
	}})
	if got := auto(v, 5, 6); got != 6 {
		t.Fatalf("location 5 is 90 ms at its first priority, 6 is 50 ms; Auto gave %d", got)
	}
}

func TestAutoSkipsALocationWithNoHealthyConfigAndFailsWithNone(t *testing.T) {
	v := newLocView(&sock.Locations{Guard: true, Configs: []sock.LocationConfig{
		unhealthy(cfgL(0x51, 5, "127.0.0.20:20001", "exit0005", 1, 1)), // the fastest, but not healthy
		cfgL(0x61, 6, "127.0.0.20:20003", "exit0006", 1, 500),
	}})
	if got, ok := v.Auto([]uint16{5, 6}); !ok || got != 6 {
		t.Fatalf("Auto must skip the unhealthy location: %d %v", got, ok)
	}
	if _, ok := v.Auto([]uint16{5, 7}); ok {
		t.Fatal("no candidate has a healthy config: Auto must find none")
	}
	if _, ok := v.Auto(nil); ok {
		t.Fatal("no candidates: Auto must find none")
	}
	off := newLocView(&sock.Locations{Guard: false, Configs: []sock.LocationConfig{
		cfgL(0x61, 6, "127.0.0.20:20003", "exit0006", 1, 5),
	}})
	if _, ok := off.Auto([]uint16{6}); ok {
		t.Fatal("with the guard off every location is unavailable")
	}
}

func randomView(ms1, ms2 uint32) *locView {
	return newLocView(&sock.Locations{Guard: true, Configs: []sock.LocationConfig{
		cfgL(0x71, 7, "127.0.0.20:20011", "exit0071", 1, ms1),
		cfgL(0x72, 7, "127.0.0.20:20012", "exit0072", 1, ms2),
		cfgL(0x73, 7, "127.0.0.20:20013", "exit0073", 2, 1), // a later priority: always after the group
	}})
}

// Random over configs of equal priority: for one endpoint and name the first target
// holds for the whole day, it can change at the next day, names spread over the
// configs, a later priority stays last, and the pick does not depend on latency (both
// nodes of a pair must pick the same config).
func TestRandomPicksByDayAndNameOverIDOrder(t *testing.T) {
	const day = int64(20000) * 86400
	var ep [16]byte
	ep[0] = 0xE1
	v, vSwapped := randomView(30, 80), randomView(80, 30)

	firstAt := func(v *locView, name string, now int64) []cfgInfo {
		t.Helper()
		got := v.targets(7, true, ep, wn(name), now, 8)
		if len(got) != 3 {
			t.Fatalf("%s: want 3 targets, got %v", name, cfgIDs(got))
		}
		return got
	}
	first := map[byte]int{}
	changed := 0
	for i := 0; i < 64; i++ {
		name := fmt.Sprintf("n%d.example.com", i)
		a := firstAt(v, name, day+100)
		first[a[0].id[0]]++
		if a[2].id[0] != 0x73 {
			t.Fatalf("%s: the later priority must stay last, got %v", name, cfgIDs(a))
		}
		// Same endpoint and name, same day: the same targets in the same order.
		if b := firstAt(v, name, day+23*3600); !bytes.Equal(cfgIDs(a), cfgIDs(b)) {
			t.Fatalf("%s changed inside a day: %v then %v", name, cfgIDs(a), cfgIDs(b))
		}
		// Latency order must not move the pick: the nodes of a pair measure differently.
		if s := firstAt(vSwapped, name, day+100); a[0].id != s[0].id {
			t.Fatalf("%s: the pick follows latency, not the id order: %x vs %x", name, a[0].id[0], s[0].id[0])
		}
		if n := firstAt(v, name, day+86400+100); n[0].id != a[0].id {
			changed++
		}
	}
	if first[0x71] == 0 || first[0x72] == 0 {
		t.Fatalf("64 names must start at both configs, got %v", first)
	}
	if first[0x73] != 0 {
		t.Fatalf("a later-priority config was first: %v", first)
	}
	if changed == 0 {
		t.Fatal("no name changed its config at the next day: the day is not in the hash")
	}
	// Another endpoint spreads differently for at least one name.
	var ep2 [16]byte
	ep2[0] = 0xE2
	diff := false
	for i := 0; i < 64 && !diff; i++ {
		n := wn(fmt.Sprintf("n%d.example.com", i))
		diff = v.targets(7, true, ep, n, day, 8)[0].id != v.targets(7, true, ep2, n, day, 8)[0].id
	}
	if !diff {
		t.Fatal("the endpoint is not in the hash")
	}
	// Not Random: the first target is the lowest latency, whatever the name.
	if got := v.targets(7, false, ep, wn("n1.example.com"), day, 8); got[0].id[0] != 0x71 {
		t.Fatalf("a fixed location starts at the fastest config: %v", cfgIDs(got))
	}
	if got := vSwapped.targets(7, false, ep, wn("n1.example.com"), day, 8); got[0].id[0] != 0x72 {
		t.Fatalf("a fixed location starts at the fastest config: %v", cfgIDs(got))
	}
	// The limit cuts the list after the order is made.
	if got := v.targets(7, true, ep, wn("n1.example.com"), day, 1); len(got) != 1 {
		t.Fatalf("max 1 gave %d targets", len(got))
	}
}
