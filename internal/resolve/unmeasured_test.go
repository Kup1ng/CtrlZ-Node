package resolve

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	"github.com/Kup1ng/CtrlZ-Shared/route"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// Tests of the state of a path before it is measured (T-573): it is neither
// healthy nor down, its first passed check makes it healthy, only three failed
// checks in a row make it down, and until it has passed once it is checked every
// kickGap.

func healthEntry(t *testing.T, r *Router, id [16]byte) Health {
	t.Helper()
	for _, h := range r.Health() {
		if h.ID == id {
			return h
		}
	}
	t.Fatalf("no health entry for %x", id[:2])
	return Health{}
}

// Mutant: a new member starts healthy (the state before T-573).
func TestPathStartsUnmeasured(t *testing.T) {
	f := newStepFake()
	lid := wire.LocalUnboundID()
	r := newTestRouter(t, RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE, Local: Member{X: f, Every: time.Second}})
	f.waitEntered(t) // the first check is out and nothing has answered it
	h := healthEntry(t, r, lid)
	if h.Healthy || !h.Unknown || h.LatencyMS != 0 {
		t.Fatalf("before the first check ends: %+v", h)
	}
}

// A healthy node is healthy after one check, not after three: it must not be
// taken for broken because it has just started. Mutant: an unmeasured path needs
// passesToUp passes.
func TestFirstPassedCheckMakesAnUnmeasuredPathHealthy(t *testing.T) {
	f := newStepFake()
	f.good.Store(true)
	lid := wire.LocalUnboundID()
	r := newTestRouter(t, RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE, Local: Member{X: f, Every: time.Second}})
	f.waitEntered(t)
	f.step <- struct{}{}
	f.waitEntered(t) // the loop has recorded the first result
	h := healthEntry(t, r, lid)
	if !h.Healthy || h.Unknown || h.LatencyMS < 1 {
		t.Fatalf("after one passed check: %+v", h)
	}
}

// Mutants: one lost check decides an unmeasured path; failed checks leave a path
// unmeasured for good.
func TestUnmeasuredPathGoesDownAfterThreeFailures(t *testing.T) {
	f := newStepFake()
	lid := wire.LocalUnboundID()
	r := newTestRouter(t, RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE, Local: Member{X: f, Every: time.Second}})
	f.waitEntered(t)
	for i := 1; i <= failsToDown; i++ {
		f.step <- struct{}{} // check i fails
		f.waitEntered(t)     // the loop has recorded it
		h := healthEntry(t, r, lid)
		if h.Healthy || h.Unknown != (i < failsToDown) {
			t.Fatalf("after %d failed checks: %+v", i, h)
		}
	}
}

// countedPath fails its first lose checks and every one while down is set.
type countedPath struct {
	lose   int64
	down   atomic.Bool
	probes atomic.Int64
}

func (f *countedPath) Exchange(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
	if f.probes.Add(1) <= f.lose || f.down.Load() {
		return nil, errors.New("lost")
	}
	m := new(dns.Msg)
	m.SetReply(req)
	return m, nil
}

// hourly is a router over one upstream that is checked once an hour: with the
// test unit of 5 ms that is 18 s, and kickGap is 25 ms.
func hourly(t *testing.T, x Exchanger) *Router {
	t.Helper()
	return newTestRouter(t, RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM,
		Upstreams: []Member{{ID: id(1), X: x, Every: 3600 * time.Second}}})
}

// Until a path has passed, it is not left waiting for its interval: ctrlz upgrade
// waits ten minutes for a node it restarted to show a working path, and one lost
// check or a dead upstream must have its verdict long before. Mutant: the next
// check is a whole interval away.
func TestPathThatNeverPassedIsCheckedEveryKickGap(t *testing.T) {
	t.Run("one lost check", func(t *testing.T) {
		r := hourly(t, &countedPath{lose: 1})
		waitFor(t, func() bool { return healthOf(r, id(1)) }, "the path measured healthy before its interval")
	})
	t.Run("dead", func(t *testing.T) {
		r := hourly(t, &countedPath{lose: 1 << 30})
		waitFor(t, func() bool { return downOf(r, id(1)) }, "the path measured down before its interval")
	})
}

// A network that comes up some seconds after the node leaves the path down, and
// its first pass brings it back: three passes an interval apart would be hours.
// Mutants: three passes wanted of a path that never passed; a down path that
// never passed waits for its interval.
func TestPathThatNeverPassedComesUpOnItsFirstPass(t *testing.T) {
	f := &countedPath{}
	f.down.Store(true)
	r := hourly(t, f)
	waitFor(t, func() bool { return downOf(r, id(1)) }, "the path to be down")
	f.down.Store(false)
	waitFor(t, func() bool { return healthOf(r, id(1)) }, "the path to come up")
}

// Once a path has passed it is checked at its own interval again. Mutant: the
// short pace stays.
func TestPathThatHasPassedIsCheckedAtItsInterval(t *testing.T) {
	f := &countedPath{}
	r := hourly(t, f)
	waitFor(t, func() bool { return healthOf(r, id(1)) }, "the first check")
	n := f.probes.Load()
	time.Sleep(300 * time.Millisecond) // twelve kickGaps, and far under the interval
	if got := f.probes.Load(); got != n {
		t.Fatalf("%d more checks of a path that had passed", got-n)
	}
}

// An unmeasured member is tried in its place: a hybrid group does not fall to the
// node's default path only because the node has just started. Mutant: preferred
// asks for a healthy state.
func TestUnmeasuredGroupMemberTakesItsQueries(t *testing.T) {
	rule, err := route.ParseRule(10, "suffix", "test", "g", false)
	if err != nil {
		t.Fatal(err)
	}
	// The checks of both members stay out: a check is cut off at 2 s only.
	u1, local := &nameFake{name: "u1", probeDelay: time.Minute}, &nameFake{name: "local", probeDelay: time.Minute}
	r := newTestRouter(t, RouterConfig{Mode: commonv1.ResolveMode_RESOLVE_MODE_HYBRID,
		Local:     Member{X: local, Every: 3600 * time.Second},
		Upstreams: []Member{{ID: id(1), X: u1, Every: 3600 * time.Second}},
		Groups:    map[string][][16]byte{"g": {id(1)}}, Rules: []route.Rule{rule}})
	if h := healthEntry(t, r, id(1)); !h.Unknown {
		t.Fatalf("measured already: %+v", h)
	}
	if got := who(t, r, "x.test", dns.TypeA); got != "u1" {
		t.Fatalf("x.test answered by %s", got)
	}
}
