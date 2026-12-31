package proxy

import (
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// shedRig is a proxy over a fake kernel, with the sweeper's passes called by hand. Every
// connection it makes has bytes waiting, so each is one the memory trim may close. The
// values and the figures of pass are in thousands of bytes, and each connection holds one
// byte unless a test gives it more, so no number of them holds what is over and the count of
// a pass is what bounds it.
type shedRig struct {
	t   *testing.T
	p   *Proxy
	sys *fakeSys
}

func newShedRig(t *testing.T) *shedRig {
	t.Helper()
	sys := &fakeSys{moved: map[net.Conn]uint64{}, waiting: map[net.Conn]int{}, mem: map[string]uint64{}}
	p, _ := unitProxy(t, Options{Sys: sys, MemUnit: "unit"})
	p.sweep = &sweepLimits{idle: time.Hour, maxAge: 24 * time.Hour, memUnit: 100_000, memSlots: 100_000}
	return &shedRig{t: t, p: p, sys: sys}
}

func (r *shedRig) conn(id uint64) *conn {
	cn := unitConn(r.p, id)
	a, b := net.Pipe()
	r.t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	cn.serve, cn.kind, cn.opened, cn.lastMove = a, sock.VerdictProxy, time.Now(), time.Now()
	r.sys.mu.Lock()
	r.sys.moved[cn.c], r.sys.moved[a], r.sys.waiting[cn.c] = 0, 0, 1
	r.sys.mu.Unlock()
	return cn
}

// moved sets the bytes the client socket of cn has carried since its accept.
func (r *shedRig) moved(cn *conn, total uint64) {
	r.sys.mu.Lock()
	defer r.sys.mu.Unlock()
	r.sys.moved[cn.c] = total
}

// window takes the connections through two sample passes, between which each moves its
// number of bytes.
func (r *shedRig) window(bytes map[*conn]uint64) {
	r.p.samplePass(time.Now())
	for cn, n := range bytes {
		r.moved(cn, n)
	}
	r.p.samplePass(time.Now())
}

func alive(t *testing.T, what string, cns ...*conn) {
	t.Helper()
	for _, cn := range cns {
		if cn.isDead() {
			t.Errorf("%s: connection %d was closed", what, cn.id)
		}
	}
}

func closed(t *testing.T, what string, cns ...*conn) {
	t.Helper()
	for _, cn := range cns {
		if !cn.isDead() {
			t.Errorf("%s: connection %d is still open", what, cn.id)
		}
	}
}

// Over the limit with stalled readers, a download that has just begun has no figure for
// the last 10 s, and it is not one of them (5.4).
//
// Mutations it catches: a connection with no whole window ranked by a delta of 0; one with
// no figure taken in the same pass as those that have one.
func TestTrimSparesANewDownloadBesideStalledReaders(t *testing.T) {
	r := newShedRig(t)
	a, b := r.conn(1), r.conn(2)
	r.window(nil)
	fresh := r.conn(3)
	r.moved(fresh, 40_000)
	r.pass(500)
	closed(t, "stalled readers", a, b)
	alive(t, "the new download", fresh)
}

// The first sample of a connection counts from its accept. One opened just before the pass
// has moved almost nothing by then, however fast it goes.
//
// Mutation it catches: the first sample read as a whole window.
func TestTrimDoesNotTakeAFirstSampleForAWindow(t *testing.T) {
	r := newShedRig(t)
	slow := r.conn(1)
	r.p.samplePass(time.Now())
	r.moved(slow, 5_000)
	fresh := r.conn(2)
	r.moved(fresh, 500)
	r.p.samplePass(time.Now())
	// Nothing since the pass: what moved since a sample counts by itself (mem.go).
	r.p.trim(1, 1, false, false, math.MaxUint64, 0)
	closed(t, "the slow one", slow)
	alive(t, "the new download", fresh)
}

// An attacker who opens connections all the time has many with no window. One that does not
// move ranks with the stalled readers from the second pass that sees it, so it is closed
// before the slow connections that do move, and one that does move is not.
//
// Mutations it catches: those with no window always after those with one; ranked by the
// bytes since the accept, which the filling of its buffers gave a stalled one.
func TestTrimJudgesANewConnectionByWhatItMovedSinceTheLastLook(t *testing.T) {
	r := newShedRig(t)
	slowest, slow := r.conn(1), r.conn(2)
	r.window(map[*conn]uint64{slowest: 1_000, slow: 5_000})
	stalled, download := r.conn(3), r.conn(4)
	r.moved(stalled, 70_000)
	r.moved(download, 100_000)
	t0 := time.Now()
	r.p.look(t0)

	r.p.trim(1, 1, false, false, math.MaxUint64, 0)
	closed(t, "first pass: the only kind that can be judged", slowest)
	alive(t, "first pass", slow, stalled, download)

	r.moved(download, 1_100_000)
	r.p.look(t0.Add(time.Second))
	r.p.trim(1, 1, false, false, math.MaxUint64, 0)
	closed(t, "second pass: the new one that stands still", stalled)
	alive(t, "second pass", slow, download)
}

// What is moved since the last pass is brought to 10 s before it is compared with a delta
// of a window.
//
// Mutation it catches: the bytes of the last second compared as they are.
func TestTrimBringsALookToTenSeconds(t *testing.T) {
	r := newShedRig(t)
	slow := r.conn(1)
	r.window(map[*conn]uint64{slow: 5_000})
	fresh := r.conn(2)
	t0 := time.Now()
	r.p.look(t0)
	r.moved(fresh, 1_000) // 10,000 in 10 s
	r.p.look(t0.Add(time.Second))
	r.p.trim(1, 1, false, false, math.MaxUint64, 0)
	closed(t, "the one with 5,000 in 10 s", slow)
	alive(t, "the one with 1,000 in 1 s", fresh)
}

// When everything that holds bytes is new, there is nothing to wait for: the shedding must
// free memory at once, or one who only ever opens new connections is never shed.
//
// Mutation it catches: a connection with no figure never taken, or never at first sight.
func TestTrimClosesNewConnectionsAtOnceWhenTheyAreAllThereIs(t *testing.T) {
	r := newShedRig(t)
	a, b, c := r.conn(1), r.conn(2), r.conn(3)
	r.moved(a, 9_000_000)
	r.moved(b, 100)
	r.moved(c, 200)
	r.p.look(time.Now())
	r.p.trim(2, 2, false, false, math.MaxUint64, 0)
	closed(t, "the two that moved the fewest since their accept", b, c)
	alive(t, "the one that moved the most", a)
	if r.p.refused[rMem].Load() != 2 {
		t.Errorf("mem count %d", r.p.refused[rMem].Load())
	}
}

// The look is taken while memory is under its value too, so the first pass over it knows
// that a new connection stands still and does not have to wait a second for it.
//
// Mutation it catches: the look taken only while over.
func TestTheFirstPassOverTheLimitAlreadyKnowsWhoStandsStill(t *testing.T) {
	r := newShedRig(t)
	slow := r.conn(1)
	r.window(map[*conn]uint64{slow: 5_000})
	stalled := r.conn(2)
	r.moved(stalled, 70_000)
	r.pass(50)
	alive(t, "under the value", slow, stalled)
	r.pass(500)
	closed(t, "the first pass over it", slow, stalled)
}

// moving makes n connections whose client moved well above the floor in the last window.
func (r *shedRig) moving(from, n uint64) []*conn {
	var out []*conn
	figures := map[*conn]uint64{}
	for id := from; id < from+n; id++ {
		cn := r.conn(id)
		out = append(out, cn)
		figures[cn] = 5_000_000
	}
	r.window(figures)
	return out
}

// pass sets the figure of the unit, in thousands of bytes, and runs one pass of the memory
// check.
func (r *shedRig) pass(mem uint64) {
	r.sys.mu.Lock()
	r.sys.mem["unit"] = mem * 1000
	r.sys.mu.Unlock()
	r.p.memCheck()
}

// slotsPass is a pass with only the slots over their value, at mem.
func (r *shedRig) slotsPass(mem uint64) {
	r.p.o.MemSlots = []string{"slot"}
	r.sys.mu.Lock()
	r.sys.mem["slot"] = mem
	r.sys.mu.Unlock()
	r.p.memCheck()
}

func (r *shedRig) closedByTrim() uint64 { return r.p.refused[rMem].Load() }

// With stalled readers to free, a download that moves is not closed with them, however few the
// candidates are, and while what they held is coming back it is left one pass more.
//
// Mutations it catches: the moving ones taken in the same pass as those that stand still; no
// pass of grace after one that freed something.
func TestTrimClosesOnlyWhatStandsStillWhileThereIsAny(t *testing.T) {
	r := newShedRig(t)
	a, b, c, download := r.conn(1), r.conn(2), r.conn(3), r.conn(4)
	r.window(map[*conn]uint64{download: 5_000_000})
	r.pass(500)
	closed(t, "stalled readers", a, b, c)
	alive(t, "first pass", download)
	r.pass(300)
	alive(t, "the pass after one that freed something", download)
	// Still over, with nothing that stands still left: now it is the one to go.
	r.pass(300)
	closed(t, "nothing stands still", download)
}

// Memory of the slots that no connection here holds is not freed by closing them: after one try
// the ones that move are left alone, longer each time, and a stalled reader still goes at once.
//
// Mutations it catches: no back-off (every pass resets more downloads); a whole pass of moving
// ones at once; the stalled left alone too.
func TestTrimLeavesMovingOnesWhenClosingThemFreesNothingOfTheSlots(t *testing.T) {
	r := newShedRig(t)
	r.moving(1, 120)
	want := func(pass int, n uint64) {
		t.Helper()
		if got := r.closedByTrim(); got != n {
			t.Fatalf("pass %d: %d closed, want %d", pass, got, n)
		}
	}
	// A tenth of a pass, then nothing for 2 passes, a tenth again, nothing for 4.
	for i, n := range []uint64{50, 50, 50, 100, 100} {
		r.slotsPass(150_000)
		want(i+1, n)
	}
	stalled := r.conn(1000)
	stalled.delta, stalled.windowed = 0, true
	r.slotsPass(150_000)
	closed(t, "a stalled reader while the moving ones are left alone", stalled)
	want(6, 101)
	r.slotsPass(150_000)
	r.slotsPass(150_000)
	want(8, 101)
	r.slotsPass(150_000)
	want(9, 121)
}

// Where closing them does free the slots' memory, or the figure rises because more is coming
// in, the moving ones are closed a whole pass at a time, as an overload of slow readers needs.
//
// Mutations it catches: the first, small step kept for good; a figure that rises taken for one
// that closing does not change.
func TestTrimTakesAWholePassWhileClosingMovingOnesMatters(t *testing.T) {
	for name, figures := range map[string][]uint64{
		"it falls": {190_000, 170_000, 150_000},
		"it rises": {120_000, 130_000, 140_000},
	} {
		t.Run(name, func(t *testing.T) {
			r := newShedRig(t)
			r.moving(1, 700)
			for i, mem := range figures {
				r.slotsPass(mem)
				if got, want := r.closedByTrim(), []uint64{50, 550, 700}[i]; got != want {
					t.Fatalf("pass %d: %d closed, want %d", i+1, got, want)
				}
			}
		})
	}
}

// The unit's own figure is what its connections hold: over it a whole pass is closed at once,
// also when the figure does not fall because more arrived in the same second.
//
// Mutation it catches: the unit's shedding held back as the slots' is.
func TestTrimDoesNotHoldBackForTheUnitsOwnMemory(t *testing.T) {
	r := newShedRig(t)
	r.moving(1, 1100)
	// Not so far over that the nearness of the MemoryMax would give a whole pass anyway.
	for i, want := range []uint64{500, 1000, 1100} {
		r.pass(130)
		if got := r.closedByTrim(); got != want {
			t.Fatalf("pass %d: %d closed, want %d", i+1, got, want)
		}
	}
}

// A connection seen once is not taken while others can be judged, also when those move.
//
// Mutation it catches: a connection with no figure taken beside those that have one.
func TestTrimSparesAConnectionWithNoFigureBesideMovingOnes(t *testing.T) {
	r := newShedRig(t)
	download := r.conn(1)
	r.window(map[*conn]uint64{download: 5_000_000})
	fresh := r.conn(2)
	r.pass(500)
	closed(t, "the one with a figure", download)
	alive(t, "the new one", fresh)
}

// What the trim closes is reset: after a FIN the data queued for the client stays in the kernel,
// which is what was to be freed.
//
// Mutation it catches: the close with a FIN.
func TestTrimResetsWhatItCloses(t *testing.T) {
	r := newShedRig(t)
	ln := listenTCP(t)
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = client.Close() })
	near, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	cn := r.conn(1)
	cn.c = near
	r.sys.mu.Lock()
	r.sys.moved[near], r.sys.waiting[near] = 0, 1
	r.sys.mu.Unlock()
	r.p.trim(1, 1, false, false, math.MaxUint64, 0)
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := client.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("read %d, %v; want a reset", n, err)
	}
}

// A connection that only waits for its client to take what was sent has nothing in a receive
// queue. It holds its send queue, so the trim can close it: any of it once nothing more is to
// come, and a large one also while its target is only silent. A few bytes on their way are what
// a live connection has, and so is a response that was written just now.
//
// Mutations it catches: the send queue of a waiting connection not looked at; that of an open
// one not looked at; a few bytes on their way taken for memory held; a queue that filled since
// the last sample taken for one that stands.
func TestTrimTakesWhatOnlyWaitsForItsClient(t *testing.T) {
	r := newShedRig(t)
	ending, silentSite, live, fresh := r.conn(1), r.conn(2), r.conn(3), r.conn(4)
	r.sys.mu.Lock()
	r.sys.queued = map[net.Conn]int{ending.c: 100, silentSite.c: queuedHolds, live.c: queuedHolds - 1}
	for _, cn := range []*conn{ending, silentSite, live, fresh} {
		r.sys.waiting[cn.c] = 0
	}
	r.sys.mu.Unlock()
	ending.closing = true
	r.window(nil)
	r.sys.mu.Lock()
	r.sys.queued[fresh.c] = 1 << 20
	r.sys.mu.Unlock()
	r.pass(500)
	closed(t, "those that hold what was sent", ending, silentSite)
	alive(t, "one with a few bytes on their way, and one just written to", live, fresh)
}

// standing makes a connection that has been through a window and moved nothing in it.
func (r *shedRig) standing(id uint64) *conn {
	cn := r.conn(id)
	cn.delta, cn.windowed = 0, true
	return cn
}

// One new connection that reads nothing before every pass must not keep the readers that move a
// little out of reach: they hold the memory, and the unit would reach its MemoryMax. So a pass
// that closed only what stood still and did not bring the figure down is followed by one that
// closes the moving ones as well.
//
// Mutations it catches: the standing ones always alone; a figure that falls read as one that did
// not; one of two figures that falls taken for both; what a new standing one holds counted
// toward what is over, which would leave the moving ones for as long as it holds that much.
func TestTrimTakesMovingOnesWhenClosingTheStandingOnesDoesNotBringItDown(t *testing.T) {
	for name, tc := range map[string]struct {
		unit, slots []uint64
		moving      []uint64 // of the moving ones, closed after each pass
		decoyHolds  int      // bytes waiting in the new standing one of each pass
	}{
		"it rises":                     {unit: []uint64{500, 600, 700}, moving: []uint64{0, 500, 600}},
		"it stays":                     {unit: []uint64{500, 500, 500}, moving: []uint64{0, 500, 600}},
		"it falls":                     {unit: []uint64{900, 700, 500}, moving: []uint64{0, 0, 0}},
		"the slots fall, not the unit": {unit: []uint64{500, 600, 700}, slots: []uint64{190_000, 170_000, 150_000}, moving: []uint64{0, 500, 600}},
		"the new one holds much":       {unit: []uint64{500, 500, 500}, moving: []uint64{0, 500, 600}, decoyHolds: 1 << 30},
	} {
		t.Run(name, func(t *testing.T) {
			r := newShedRig(t)
			r.moving(1, 600)
			for i, mem := range tc.unit {
				decoy := r.standing(uint64(10_000 + i))
				if tc.decoyHolds > 0 {
					r.sys.mu.Lock()
					r.sys.waiting[decoy.c] = tc.decoyHolds
					r.sys.mu.Unlock()
				}
				if tc.slots != nil {
					r.p.o.MemSlots = []string{"slot"}
					r.sys.mu.Lock()
					r.sys.mem["slot"] = tc.slots[i]
					r.sys.mu.Unlock()
				}
				r.pass(mem)
				closed(t, "the one that stands still", decoy)
				if got := r.closedByTrim() - uint64(i+1); got != tc.moving[i] {
					t.Fatalf("pass %d: %d moving ones closed, want %d", i+1, got, tc.moving[i])
				}
			}
		})
	}
}

// A figure of the slots that stays for the second after a closing and rises in the pause is an
// overload that grows where the trim was not looking.
//
// Mutation it catches: the figure not read while the moving ones are left alone.
func TestTrimEndsThePauseWhenTheSlotsRise(t *testing.T) {
	r := newShedRig(t)
	r.moving(1, 700)
	for i, step := range []struct{ mem, closed uint64 }{
		{150_000, 50}, {150_000, 50}, {155_000, 50}, {170_000, 550},
	} {
		r.slotsPass(step.mem)
		if got := r.closedByTrim(); got != step.closed {
			t.Fatalf("pass %d: %d closed, want %d", i+1, got, step.closed)
		}
	}
}

// Past twice their value the slots are near the MemoryMax of one, and nothing is left alone.
//
// Mutation it catches: no such bound.
func TestTrimNeverHoldsBackFarOverTheSlotsValue(t *testing.T) {
	r := newShedRig(t)
	r.moving(1, 1100)
	for i, want := range []uint64{500, 1000, 1100} {
		r.slotsPass(250_000)
		if got := r.closedByTrim(); got != want {
			t.Fatalf("pass %d: %d closed, want %d", i+1, got, want)
		}
	}
}

// A figure that hangs about the value crosses it with the noise of live traffic. Each crossing
// is not a first pass: the wait of the back-off builds up through them, until the figure is
// clearly under or has stayed under.
//
// Mutations it catches: everything forgotten by one pass under; the noise of a figure that came
// back read as more coming in; never forgotten by the passes under.
func TestTrimRemembersItsBackOffAcrossShortDips(t *testing.T) {
	r := newShedRig(t)
	r.moving(1, 700)
	var total uint64
	step := func(what string, mem, add uint64) {
		t.Helper()
		r.slotsPass(mem)
		total += add
		if got := r.closedByTrim(); got != total {
			t.Fatalf("%s: %d closed, want %d", what, got, total)
		}
	}
	// Over and under in turn: closings at the 1st, 5th and 11th pass, the waits 2 s and 4 s.
	for i, add := range []uint64{50, 0, 0, 0, 50, 0, 0, 0, 0, 0, 50} {
		mem := uint64(99_000)
		if i%2 == 0 {
			mem = 101_000 + uint64(i%4)*500
		}
		step("in turn", mem, add)
	}
	for _, calm := range [][]uint64{{99_000, 99_000, 99_000, 99_000, 99_000}, {90_000}} {
		for _, mem := range calm {
			step("calm", mem, 0)
		}
		// Forgotten: a first pass, and the first wait.
		for _, add := range []uint64{50, 0, 0, 50} {
			step("after the calm", 101_000, add)
		}
	}
}

// A connection that was quiet through the last window and has begun to take a page since holds it
// on its way, with a window that says it stands still.
//
// Mutation it catches: what moved since the last sample left out.
func TestTrimDoesNotTakeABurstAfterAQuietWindowForAStall(t *testing.T) {
	r := newShedRig(t)
	stalled, burst := r.conn(1), r.conn(2)
	r.window(nil)
	r.moved(burst, 50_000)
	r.pass(500)
	closed(t, "the one that stands still", stalled)
	alive(t, "the one that has begun to take", burst)
}

// More stand still than one pass takes: the ones left over are closed by the next passes before
// any that moves while the figure falls, and for one pass more where it did not.
//
// Mutations it catches: the moving ones taken beside the standing ones while some of those are
// left over; no patience, so one pass that left the figure where it was takes them.
func TestTrimTakesNoMovingOneWhileStandingOnesAreLeftOver(t *testing.T) {
	r := newShedRig(t)
	for id := uint64(1); id <= 2600; id++ {
		r.conn(id)
	}
	download := r.conn(5000)
	r.window(map[*conn]uint64{download: 50_000_000})
	// It falls, once stays where it is, and falls again.
	for i, mem := range []uint64{200, 150, 120, 120, 110} {
		r.pass(mem)
		if got, want := r.closedByTrim(), uint64(500*(i+1)); got != want {
			t.Fatalf("pass %d: %d closed, want %d", i+1, got, want)
		}
		alive(t, "the download", download)
	}
}

// One who opens stalled readers faster than a pass closes them does not shield the slow readers
// that hold the memory: after a second pass in a row that did not bring the figure down the
// moving ones are taken with standing ones left over, and after the first where the figure is far
// over.
//
// A figure that is made to go up and down has not fallen by that: it is judged against the
// lowest of the run.
//
// Mutations it catches: more than a pass of standing ones shields the moving ones for good; a
// figure far over waited on as one that is just over; one fall forgets the passes before.
func TestTrimIsNotShieldedByStandingOnesThatKeepComing(t *testing.T) {
	for name, tc := range map[string]struct {
		unit, slots []uint64
	}{
		"the unit stays":     {unit: []uint64{110, 110, 110}},
		"the unit rises":     {unit: []uint64{105, 110, 115}},
		"the unit far over":  {unit: []uint64{130, 130}},
		"the slots stay":     {slots: []uint64{150_000, 150_000, 150_000}},
		"the slots far over": {slots: []uint64{250_000, 250_000}},
		// Standing connections opened in uneven waves.
		"the unit goes up and down": {unit: []uint64{120, 122, 120, 122}},
		"the slots go up and down":  {slots: []uint64{180_000, 183_000, 180_000, 183_000}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newShedRig(t)
			slow, a, b := r.conn(1), r.conn(2), r.conn(3)
			// The slow reader takes just over the floor in 10 s and holds the memory.
			r.window(map[*conn]uint64{slow: 12 << 10, a: 5_000_000, b: 5_000_000})
			r.sys.mu.Lock()
			r.sys.waiting[slow.c] = 1 << 20
			r.sys.mu.Unlock()
			passes := max(len(tc.unit), len(tc.slots))
			id := uint64(10_000)
			for i := range passes {
				for range 600 {
					id++
					r.standing(id)
				}
				if tc.slots != nil {
					r.slotsPass(tc.slots[i])
				} else {
					r.pass(tc.unit[i])
				}
				if i+1 < passes {
					alive(t, "the slow reader, before the last pass", slow)
				}
			}
			closed(t, "the slow reader", slow)
			alive(t, "the downloads", a, b)
		})
	}
}

// A few slow readers hold what is over: they are what a pass closes, and not a whole pass of
// downloads with them. What they hold is what waits in either socket and is on its way to the
// client.
//
// Mutations it catches: a pass of moving ones bounded by its count alone; any of the three left
// out of what a connection holds, which would take the downloads to make up the rest.
func TestTrimClosesNoMoreMovingOnesThanHoldWhatIsOver(t *testing.T) {
	const holds = 1 << 20
	r := newShedRig(t)
	var drippers, downloads []*conn
	figures := map[*conn]uint64{}
	for id := uint64(1); id <= 400; id++ {
		cn := r.conn(id)
		if id <= 100 {
			drippers = append(drippers, cn)
			figures[cn] = 12 << 10 // above the floor: not standing still
			r.sys.mu.Lock()
			r.sys.waiting[cn.c], r.sys.waiting[cn.serve] = holds/4, holds/4
			if r.sys.queued == nil {
				r.sys.queued = map[net.Conn]int{}
			}
			r.sys.queued[cn.c] = holds / 2
			r.sys.mu.Unlock()
			continue
		}
		downloads = append(downloads, cn)
		figures[cn] = 5_000_000
	}
	r.window(figures)
	// Over the unit's value by what the drippers hold, the margin under it included.
	r.sys.mu.Lock()
	r.sys.mem["unit"] = 100_000 - 100_000/trimClear + uint64(len(drippers))*holds
	r.sys.mu.Unlock()
	r.p.memCheck()
	closed(t, "those that hold what is over", drippers...)
	alive(t, "the downloads", downloads...)
}

// windowed makes a connection that moved that much in the last window and holds that many
// bytes.
func (r *shedRig) windowed(id, moved uint64, holds int) *conn {
	cn := r.conn(id)
	cn.delta, cn.windowed = moved, true
	r.sys.mu.Lock()
	r.sys.waiting[cn.c] = holds
	r.sys.mu.Unlock()
	return cn
}

// holdsOf is what the fake kernel says the two sockets of cn hold: their memory where it has a
// figure for one, else what waits and is queued in it.
func (r *shedRig) holdsOf(cn *conn) uint64 {
	r.sys.mu.Lock()
	defer r.sys.mu.Unlock()
	sum := 0
	for _, c := range []net.Conn{cn.c, cn.serve} {
		if v, ok := r.sys.held[c]; ok {
			sum += v
			continue
		}
		sum += r.sys.waiting[c] + r.sys.queued[c]
	}
	return uint64(sum)
}

// livePass is a pass with the unit's figure what the open connections hold.
func (r *shedRig) livePass() {
	var sum uint64
	for _, cn := range r.p.snapshot() {
		sum += r.holdsOf(cn)
	}
	r.sys.mu.Lock()
	r.sys.mem["unit"] = sum
	r.sys.mu.Unlock()
	r.p.memCheck()
}

// The memory sits in standing connections that each move a little, and more standing ones than a
// pass takes hold next to nothing and are opened all the time: the pass takes those that hold
// the memory, and no download of anyone goes for them.
//
// Mutation it catches: those that stand still ordered by what they move alone, which takes the
// ones that hold nothing first for as long as they keep coming.
func TestTrimTakesTheStandingOnesThatHoldTheMemory(t *testing.T) {
	r := newShedRig(t)
	var heavy, downloads []*conn
	for id := uint64(1); id <= 100; id++ {
		heavy = append(heavy, r.windowed(id, 5_000, 2_000))
	}
	for id := uint64(1000); id < 1200; id++ {
		downloads = append(downloads, r.windowed(id, 5_000_000, 100))
	}
	id := uint64(10_000)
	for i := range 6 {
		for range 600 {
			id++
			r.standing(id)
		}
		r.livePass()
		if i == 0 {
			closed(t, "those that hold the memory, in the first pass", heavy...)
		}
		alive(t, "the downloads", downloads...)
	}
}

// Where a figure does not fall and more stand still than a pass takes, those left over are taken
// until what the standing ones hold covers what is over, before any that moves: the memory that
// sits in them is not freed by closing the downloads of every tenant. What they hold says nothing
// of a slot's figure, so over the slots' value the ones that move are still taken for it.
//
// Mutations it catches: no standing one beyond a pass; what the standing ones hold left out of
// what is over, or taken off what the slots are over by too.
func TestTrimTakesStandingOnesLeftOverBeforeMovingOnes(t *testing.T) {
	for name, tc := range map[string]struct {
		figure   uint64
		slots    bool
		holds    int
		standing uint64 // closed by the second pass
		slow     bool   // whether the slow reader is closed by it
	}{
		"the unit":  {figure: 130, holds: 50, standing: 725},
		"the slots": {figure: 250_000, slots: true, holds: 200, standing: 782, slow: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newShedRig(t)
			slow := r.windowed(1, 12<<10, 1<<20)
			a, b := r.windowed(2, 5_000_000, 1), r.windowed(3, 5_000_000, 1)
			id := uint64(10_000)
			open := func(n int) {
				for range n {
					id++
					r.windowed(id, 0, tc.holds)
				}
			}
			pass := func() {
				if tc.slots {
					r.slotsPass(tc.figure)
				} else {
					r.pass(tc.figure)
				}
			}
			open(1000)
			pass()
			if got := r.closedByTrim(); got != 500 {
				t.Fatalf("first pass: %d closed, want 500", got)
			}
			open(400)
			pass()
			want := 500 + tc.standing
			if tc.slow {
				want++
				closed(t, "the slow reader", slow)
			} else {
				alive(t, "the slow reader", slow)
			}
			if got := r.closedByTrim(); got != want {
				t.Fatalf("second pass: %d closed, want %d", got, want)
			}
			alive(t, "the downloads", a, b)
		})
	}
}

// lightOnes is the slow readers that hold the memory, 100 of them, and 200 downloads.
func (r *shedRig) lightOnes() (heavy, downloads []*conn) {
	for id := uint64(1); id <= 100; id++ {
		heavy = append(heavy, r.windowed(id, 30<<10, 2_000))
	}
	for id := uint64(1000); id < 1200; id++ {
		downloads = append(downloads, r.windowed(id, 5_000_000, 100))
	}
	return heavy, downloads
}

// lighter opens 600 connections that move a little less than the slow readers and hold next to
// nothing.
func (r *shedRig) lighter(id *uint64) {
	for range 600 {
		*id++
		r.windowed(*id, 11<<10, 1)
	}
}

// The memory sits in slow readers, and more connections than a pass takes that move a little
// less and hold next to nothing are opened all the time: after the passes that did not bring the
// figure down, one goes past them to the ones that hold the memory, and no download goes. Also
// where the slots are further over than the unit, which is the shape of an overload of slow
// readers.
//
// Mutations it catches: the moving ones held to a pass for good; that only where the unit is at
// least as far over as the slots.
func TestTrimIsNotShieldedByLightOnesThatMove(t *testing.T) {
	for name, slots := range map[string]uint64{"the unit alone": 0, "the slots further over": 2_000_000} {
		t.Run(name, func(t *testing.T) {
			r := newShedRig(t)
			if slots > 0 {
				r.p.o.MemSlots = []string{"slot"}
				r.sys.mem["slot"] = slots
			}
			heavy, downloads := r.lightOnes()
			id := uint64(10_000)
			for range 5 {
				r.lighter(&id)
				r.livePass()
				alive(t, "the downloads", downloads...)
			}
			open := 0
			for _, cn := range heavy {
				if !cn.isDead() {
					open++
				}
			}
			// 2,000 each, and the downloads hold 20,000 of a value of 100,000.
			if open > 40 {
				t.Errorf("%d of the slow readers that hold the memory are open", open)
			}
		})
	}
}

// Where all the moving ones together hold less than the unit is over by, what is over is not in
// them: a pass stays at its count, since going past it would reset every download on the node.
//
// Mutation it catches: the pass going past its count whatever the moving ones hold.
func TestTrimStaysAtAPassWhereTheMovingOnesDoNotHoldWhatIsOver(t *testing.T) {
	r := newShedRig(t)
	_, downloads := r.lightOnes()
	id := uint64(10_000)
	for i := range 5 {
		r.lighter(&id)
		r.pass(5_000)
		if got, want := r.closedByTrim(), uint64(500*(i+1)); got != want {
			t.Fatalf("pass %d: %d closed, want %d", i+1, got, want)
		}
		alive(t, "the downloads", downloads...)
	}
}

// An upload whose target has stopped reading holds what stands in the send queue of its leg,
// with nothing in a receive queue and nothing on its way to the client, or a byte of it. It is a
// candidate and holds that: such ones go, and the downloads of others stay.
//
// Mutations it catches: the send queue toward the target not making a candidate; not counted in
// what a connection holds; the bytes of the queue counted where the kernel says what memory it
// holds; a queue that filled since the last sample taken for one that stands.
func TestTrimSeesWhatAnUploadHoldsTowardItsTarget(t *testing.T) {
	for name, tc := range map[string]struct {
		atClient int // waits in the upload's client socket
		onLeg    int // stands in the send queue toward the target
		memory   int // what the kernel says that socket holds, 0 where it is not read
		idle     int // what each of the other connections that stand still holds
	}{
		"nothing waits at the client": {onLeg: 160 << 10, idle: 1},
		"a byte waits at the client":  {atClient: 1, onLeg: 160 << 10, idle: 1},
		"more memory than bytes":      {onLeg: 40 << 10, memory: 400 << 10, idle: 100 << 10},
	} {
		t.Run(name, func(t *testing.T) {
			r := newShedRig(t)
			r.p.sweep.memUnit = 100 << 20
			r.sys.queued, r.sys.held = map[net.Conn]int{}, map[net.Conn]int{}
			var uploads, idle, downloads []*conn
			for id := uint64(1); id <= 600; id++ {
				up, still := r.conn(id), r.conn(1000+id)
				r.sys.mu.Lock()
				r.sys.waiting[up.c], r.sys.queued[up.serve] = tc.atClient, tc.onLeg
				if tc.memory > 0 {
					r.sys.held[up.serve] = tc.memory
				}
				r.sys.waiting[still.c] = tc.idle
				r.sys.mu.Unlock()
				uploads, idle = append(uploads, up), append(idle, still)
			}
			figures := map[*conn]uint64{}
			for id := uint64(5000); id < 6500; id++ {
				down := r.conn(id)
				r.sys.mu.Lock()
				r.sys.waiting[down.c], r.sys.waiting[down.serve] = 0, 20<<10
				r.sys.mu.Unlock()
				downloads, figures[down] = append(downloads, down), 5_000_000
			}
			filling := r.conn(9000)
			r.sys.mu.Lock()
			r.sys.waiting[filling.c] = 0
			r.sys.mu.Unlock()
			r.window(figures)
			r.sys.mu.Lock()
			r.sys.queued[filling.serve] = 1 << 20
			r.sys.mu.Unlock()

			r.livePass()
			gone := 0
			for _, cn := range uploads {
				if cn.isDead() {
					gone++
				}
			}
			if gone != 500 {
				t.Errorf("%d uploads closed by the first pass, want 500", gone)
			}
			alive(t, "first pass: the others that stand still", idle...)
			alive(t, "first pass: one whose queue has just filled", filling)
			r.livePass()
			r.livePass()
			alive(t, "the downloads", downloads...)
		})
	}
}

// The candidates hold next to nothing of what the unit is over by, by the kernel's own figures:
// closing the moving ones does not reach it, so they are left alone for longer each time, as for
// the slots, unless the figure answers or the unit is near its MemoryMax.
//
// Mutations it catches: the unit's shedding never held back; no whole pass for a figure that
// falls; none for a unit far over its value.
func TestTrimLeavesMovingOnesWhenWhatIsOverIsElsewhere(t *testing.T) {
	for name, tc := range map[string]struct {
		unit, closed []uint64
	}{
		"it stays": {
			unit:   []uint64{130, 130, 130, 130, 130, 130, 130, 130, 130},
			closed: []uint64{500, 500, 500, 550, 550, 550, 550, 550, 600},
		},
		"it falls": {unit: []uint64{130, 128, 126}, closed: []uint64{500, 1000, 1100}},
		"far over": {unit: []uint64{160, 160, 160}, closed: []uint64{500, 1000, 1100}},
	} {
		t.Run(name, func(t *testing.T) {
			r := newShedRig(t)
			moving := r.moving(1, 1100)
			r.sys.mu.Lock()
			r.sys.held = map[net.Conn]int{}
			for _, cn := range moving {
				r.sys.held[cn.c] = 1
			}
			r.sys.mu.Unlock()
			for i, mem := range tc.unit {
				r.pass(mem)
				if got := r.closedByTrim(); got != tc.closed[i] {
					t.Fatalf("pass %d: %d closed, want %d", i+1, got, tc.closed[i])
				}
			}
		})
	}
}

// The figure that goes over second is counted from where it went over. Counted from a reading
// under its value, it could never come below that while over, and the passes that did not bring
// the figures down would add up over the whole overload: any two of them, however far apart,
// would take the moving ones with standing ones left over.
//
// Mutation it catches: a low kept of a figure that is not over its value.
func TestTrimCountsAFigureThatGoesOverLaterFromWhereItWentOver(t *testing.T) {
	for name, tc := range map[string]struct {
		unit, slots []uint64
	}{
		"the slots after the unit": {
			unit:  []uint64{120, 115, 112, 112, 112},
			slots: []uint64{90_000, 180_000, 170_000, 170_000, 170_000},
		},
		"the unit after the slots": {
			unit:  []uint64{90, 120, 115, 115, 115},
			slots: []uint64{180_000, 170_000, 160_000, 160_000, 160_000},
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newShedRig(t)
			r.p.o.MemSlots = []string{"slot"}
			slow, down := r.conn(1), r.conn(2)
			r.window(map[*conn]uint64{slow: 12 << 10, down: 5_000_000})
			r.sys.mu.Lock()
			r.sys.waiting[slow.c] = 1 << 20
			r.sys.mu.Unlock()
			id := uint64(10_000)
			for i := range tc.unit {
				for range 600 {
					id++
					r.standing(id)
				}
				r.sys.mu.Lock()
				r.sys.mem["slot"] = tc.slots[i]
				r.sys.mu.Unlock()
				r.pass(tc.unit[i])
				// The fourth is the one pass alone that found nothing fallen, the fifth the second.
				if i < 4 {
					alive(t, fmt.Sprintf("the slow reader after pass %d", i+1), slow)
				}
			}
			closed(t, "the slow reader, after the second in a row", slow)
			alive(t, "the download", down)
		})
	}
}
