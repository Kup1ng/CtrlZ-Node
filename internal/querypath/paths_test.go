package querypath

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	mdns "github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/resolve"
)

// What the node says of its resolve paths (T-573): an unmeasured path is neither
// healthy nor down, and a node whose every path is left out is Isolated.

func TestPathVerdict(t *testing.T) {
	a, b, loop := [16]byte{1}, [16]byte{2}, [16]byte{3}
	up := func(id [16]byte) resolve.Health { return resolve.Health{ID: id, Healthy: true, LatencyMS: 7} }
	down := func(id [16]byte) resolve.Health { return resolve.Health{ID: id} }
	unmeasured := func(id [16]byte) resolve.Health { return resolve.Health{ID: id, Unknown: true} }
	looped := map[[16]byte]bool{loop: true}
	// entry is one line of the list: the path and whether it is healthy.
	type entry struct {
		id      byte
		healthy bool
	}
	for _, c := range []struct {
		name     string
		paths    []resolve.Health
		left     map[[16]byte]bool
		list     []entry
		isolated bool
	}{
		// Mutants: an unmeasured path listed as down (rd on a node that has just
		// started); no healthy path read as Isolated before anything was measured.
		{"nothing measured", []resolve.Health{unmeasured(a), unmeasured(b)}, nil, nil, false},
		// Mutant: the measured failures listed beside an unmeasured path, which reads
		// as "none of my paths works".
		{"one down, one unmeasured", []resolve.Health{down(a), unmeasured(b)}, nil, nil, false},
		{"left out beside an unmeasured path", []resolve.Health{unmeasured(a)}, looped, nil, false},
		// Mutant: unmeasured paths hide the healthy one.
		{"one healthy, one unmeasured", []resolve.Health{up(a), unmeasured(b)}, looped, []entry{{1, true}, {3, false}}, false},
		{"one healthy, one down", []resolve.Health{down(a), up(b)}, nil, []entry{{1, false}, {2, true}}, false},
		{"all down", []resolve.Health{down(a), down(b)}, nil, []entry{{1, false}, {2, false}}, true},
		// Every upstream left out: there is no Router, or one that holds refused rows
		// only. Mutant: a node with no path at all is not Isolated.
		{"every upstream points at a node", nil, looped, []entry{{3, false}}, true},
		{"no path at all", nil, nil, nil, true},
		{"refused rows and a loop", []resolve.Health{down(a)}, looped, []entry{{1, false}, {3, false}}, true},
	} {
		list, isolated := pathVerdict(c.paths, c.left)
		var got []entry
		for _, h := range list {
			got = append(got, entry{h.ID[0], h.Healthy})
		}
		if !slices.Equal(got, c.list) || isolated != c.isolated {
			t.Errorf("%s: list %v isolated %v, want %v %v", c.name, got, isolated, c.list, c.isolated)
		}
	}
}

// gatedPath answers nothing until open is closed, then as ok says.
type gatedPath struct {
	open chan struct{}
	ok   bool
}

func (g *gatedPath) Exchange(ctx context.Context, req *mdns.Msg) (*mdns.Msg, error) {
	select {
	case <-g.open:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if !g.ok {
		return nil, errors.New("down")
	}
	m := new(mdns.Msg)
	m.SetReply(req)
	return m, nil
}

// A node that has just started reports no path and is not Isolated; it then says
// what its checks found. A healthy one is never Isolated on the way and never
// lists its path as down. Mutant: isolated() asks for a healthy path instead of
// reading pathVerdict.
func TestNodeThatHasJustStarted(t *testing.T) {
	for _, ok := range []bool{true, false} {
		name := map[bool]string{true: "healthy", false: "cut off"}[ok]
		t.Run(name, func(t *testing.T) {
			g := &gatedPath{open: make(chan struct{}), ok: ok}
			r, err := resolve.NewRouter(resolve.RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE,
				Local: resolve.Member{X: g, Every: time.Second}, IntervalUnit: 10 * time.Millisecond})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(r.Close)
			j := &Join{}
			j.be.r.Store(r)
			if list, isolated := pathVerdict(j.resolvePaths()); len(list) != 0 || isolated || j.isolated() {
				t.Fatalf("before any check: list %v isolated %v %v", list, isolated, j.isolated())
			}
			close(g.open)
			local := wire.LocalUnboundID()
			deadline := time.Now().Add(20 * time.Second)
			for {
				list, isolated := pathVerdict(j.resolvePaths())
				if len(list) == 1 {
					if string(list[0].ID) != string(local[:]) || list[0].Healthy != ok || isolated == ok {
						t.Fatalf("after the checks: %+v isolated %v", list, isolated)
					}
					return
				}
				if isolated {
					t.Fatal("Isolated with no path listed")
				}
				if time.Now().After(deadline) {
					t.Fatal("the path was never measured")
				}
				time.Sleep(time.Millisecond)
			}
		})
	}
}
