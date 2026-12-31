package proxy

import (
	"errors"
	"io"
	"math"
	"net"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// shedRig is a proxy over a fake kernel, with the sweeper's passes called by hand. Every
// connection it makes is a proxied one with its SOCKS leg and holds the least that makes it one the memory trim can take. The values
// are so large that no number of those holds what is over, so the count of a pass is what
// bounds it; a test of what connections hold sets its own values.
type shedRig struct {
	t   *testing.T
	p   *Proxy
	sys *fakeSys
}

// figure is the step of the figures of pass and slotsPass.
const figure = 1 << 20

func newShedRig(t *testing.T) *shedRig {
	t.Helper()
	sys := &fakeSys{moved: map[net.Conn]uint64{}, held: map[net.Conn]int{}, mem: map[string]uint64{}}
	p, _ := unitProxy(t, Options{Sys: sys, MemUnit: "unit"})
	p.sweep = &sweepLimits{idle: time.Hour, maxAge: 24 * time.Hour, memUnit: 100_000 * figure, memSlots: 100_000 * figure}
	return &shedRig{t: t, p: p, sys: sys}
}

func (r *shedRig) conn(id uint64) *conn {
	cn := unitConn(r.p, id)
	a, b := net.Pipe()
	r.t.Cleanup(func() { _ = a.Close(); _ = b.Close() })
	cn.target, cn.kind, cn.opened, cn.lastMove = a, sock.VerdictProxy, time.Now(), time.Now()
	r.sys.mu.Lock()
	r.sys.moved[cn.c], r.sys.moved[a], r.sys.held[cn.c] = 0, 0, trimHolds
	r.sys.mu.Unlock()
	return cn
}

// holds sets the memory of the client socket of cn, and that of its SOCKS leg where one is
// given.
func (r *shedRig) holds(cn *conn, client int, far ...int) {
	r.sys.mu.Lock()
	defer r.sys.mu.Unlock()
	r.sys.held[cn.c] = client
	for _, v := range far {
		r.sys.held[cn.target] = v
	}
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

func openOf(cns []*conn) int {
	n := 0
	for _, cn := range cns {
		if !cn.isDead() {
			n++
		}
	}
	return n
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
	r.pass(500_000)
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
	r.p.trim(1, 0, math.MaxUint64, 0)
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

	r.p.trim(1, 0, math.MaxUint64, 0)
	closed(t, "first pass: the only kind that can be judged", slowest)
	alive(t, "first pass", slow, stalled, download)

	r.moved(download, 1_100_000)
	r.p.look(t0.Add(time.Second))
	r.p.trim(1, 0, math.MaxUint64, 0)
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
	r.p.trim(1, 0, math.MaxUint64, 0)
	closed(t, "the one with 5,000 in 10 s", slow)
	alive(t, "the one with 1,000 in 1 s", fresh)
}

// When everything that holds memory is new, there is nothing to wait for: the shedding must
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
	r.p.trim(2, 0, math.MaxUint64, 0)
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
	r.pass(50_000)
	alive(t, "under the value", slow, stalled)
	r.pass(500_000)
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

// pass sets the figure of the unit and runs one pass of the memory check.
func (r *shedRig) pass(mem uint64) {
	r.sys.mu.Lock()
	r.sys.mem["unit"] = mem * figure
	r.sys.mu.Unlock()
	r.p.memCheck()
}

// slotsPass is a pass with only the slots over their value, at mem.
func (r *shedRig) slotsPass(mem uint64) {
	r.p.o.MemSlots = []string{"slot"}
	r.sys.mu.Lock()
	r.sys.mem["slot"] = mem * figure
	r.sys.mu.Unlock()
	r.p.memCheck()
}

func (r *shedRig) closedByTrim() uint64 { return r.p.refused[rMem].Load() }

// The order is what a connection holds for what its client moves: a slow reader that holds
// much goes before a stalled one that holds little, and a fast download goes last, however
// much it has on its way.
//
// Mutations it catches: the order by what they move alone; by what they hold alone; no floor
// under what they moved, so one that moves nothing is before anything that moves a byte.
func TestTrimTakesFirstWhatHoldsTheMostForItsSpeed(t *testing.T) {
	r := newShedRig(t)
	stalled, slow, small, fast := r.conn(1), r.conn(2), r.conn(3), r.conn(4)
	r.holds(stalled, 1<<20)
	r.holds(slow, 1<<20)
	r.holds(small, 64<<10)
	r.holds(fast, 4<<20)
	r.window(map[*conn]uint64{slow: 12 << 10, fast: 5_000_000})
	order := []*conn{stalled, slow, small, fast}
	for i, cn := range order {
		r.p.trim(1, 0, math.MaxUint64, 0)
		closed(t, "the next in the order", cn)
		alive(t, "the ones after it", order[i+1:]...)
	}
}

// What makes a candidate is the kernel's memory of the two sockets, whatever their queues
// show: a client that left out a byte holds what follows it with nothing to read, and an
// upload whose target stopped reading holds it toward the target. A connection with no
// verdict yet holds it the same way.
//
// Mutations it catches: the memory of the client's socket or of the far one not counted; one
// that holds little taken too; a connection with no verdict never taken.
func TestTrimTakesWhatTheKernelSaysIsHeld(t *testing.T) {
	r := newShedRig(t)
	behindAHole, onLeg, both := r.conn(1), r.conn(2), r.conn(3)
	little, unread, noVerdict := r.conn(4), r.conn(5), r.conn(6)
	r.holds(behindAHole, 2<<20)
	r.holds(onLeg, 0, 160<<10)
	r.holds(both, trimHolds/2, trimHolds/2)
	r.holds(little, trimHolds-2, 1)
	r.holds(noVerdict, 2<<20)
	noVerdict.kind, noVerdict.target = 0, nil
	r.sys.mu.Lock()
	delete(r.sys.held, unread.c)
	r.sys.mu.Unlock()
	r.pass(500_000)
	closed(t, "those that hold memory", behindAHole, onLeg, both, noVerdict)
	alive(t, "one that holds little, and one whose memory is not read", little, unread)
}

// Memory of the slots that no connection here holds is not freed by closing them: after one try
// they are left alone, longer each time.
//
// Mutations it catches: no back-off (every pass resets more downloads); a whole pass at once.
func TestTrimLeavesThemWhenClosingFreesNothingOfTheSlots(t *testing.T) {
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
	// Nothing at all, whatever ranks first.
	stalled := r.conn(1000)
	stalled.delta, stalled.windowed = 0, true
	for i := range 3 {
		r.slotsPass(150_000)
		want(6+i, 100)
	}
	alive(t, "a stalled reader in the pause", stalled)
	r.slotsPass(150_000)
	want(9, 121)
}

// Where closing them does free the slots' memory, or the figure rises because more is coming
// in, they are closed a whole pass at a time, as an overload of slow readers needs.
//
// Mutations it catches: the first, small step kept for good; a figure that rises taken for one
// that closing does not change.
func TestTrimTakesAWholePassWhileClosingMatters(t *testing.T) {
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
	for i, want := range []uint64{500, 1000, 1100} {
		r.pass(130_000)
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
	r.pass(500_000)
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
	r.sys.moved[near], r.sys.held[near] = 0, trimHolds
	r.sys.mu.Unlock()
	r.p.trim(1, 0, math.MaxUint64, 0)
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if n, err := client.Read(make([]byte, 1)); err == nil || errors.Is(err, io.EOF) {
		t.Fatalf("read %d, %v; want a reset", n, err)
	}
}

// A figure of the slots that stays for the second after a closing and rises in the pause is an
// overload that grows where the trim was not looking.
//
// Mutation it catches: the figure not read while they are left alone.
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
	r.holds(burst, 2*trimHolds)
	r.window(nil)
	r.moved(burst, 50_000)
	r.p.trim(1, 0, math.MaxUint64, 0)
	closed(t, "the one that stands still", stalled)
	alive(t, "the one that has begun to take", burst)
}

// A few slow readers hold what is over: they are what a pass closes, and not a whole pass of
// downloads with them.
//
// Mutation it catches: a pass bounded by its count alone.
func TestTrimClosesNoMoreThanHoldWhatIsOver(t *testing.T) {
	const holds = 1 << 20
	r := newShedRig(t)
	r.p.sweep.memUnit = 100 * figure
	var drippers, downloads []*conn
	figures := map[*conn]uint64{}
	for id := uint64(1); id <= 400; id++ {
		cn := r.conn(id)
		if id <= 100 {
			drippers = append(drippers, cn)
			figures[cn] = 12 << 10
			r.holds(cn, holds/2, holds/2)
			continue
		}
		downloads = append(downloads, cn)
		figures[cn] = 5_000_000
	}
	r.window(figures)
	// Over the unit's value by what the drippers hold, the margin under it included.
	r.sys.mu.Lock()
	r.sys.mem["unit"] = r.p.sweep.memUnit - r.p.sweep.memUnit/trimClear + uint64(len(drippers))*holds
	r.sys.mu.Unlock()
	r.p.memCheck()
	closed(t, "those that hold what is over", drippers...)
	alive(t, "the downloads", downloads...)
}

// Over the unit's value a pass goes past its count, as far as what the unit is over by and no
// further, where the candidates hold that: what comes next is the unit's MemoryMax. It does
// not where they do not, since what is over is then not in them, nor for the slots' figure,
// of which what a connection holds here says nothing.
//
// Mutations it catches: the pass held to its count over the unit's value; going past it
// whatever the candidates hold; going past it for what the slots are over by.
func TestTrimClosesAsManyAsHoldWhatTheUnitIsOverBy(t *testing.T) {
	const holds = 64 << 10
	for name, tc := range map[string]struct {
		unit, slots int // what each figure is over its 15/16 by, in connections; 0 if under
		closed      uint64
	}{
		"the unit":                         {unit: 700, closed: 700},
		"the unit, by more than they hold": {unit: 1100, closed: 500},
		"the slots":                        {slots: 4000, closed: 500},
		"both, the slots further":          {unit: 700, slots: 4000, closed: 700},
	} {
		t.Run(name, func(t *testing.T) {
			r := newShedRig(t)
			value := uint64(16 * 100 * holds)
			r.p.sweep.memUnit, r.p.sweep.memSlots = value, value
			r.p.o.MemSlots = []string{"slot"}
			for id := uint64(1); id <= 1000; id++ {
				r.holds(r.conn(id), holds)
			}
			if tc.unit > 0 {
				r.sys.mem["unit"] = value - value/trimClear + uint64(tc.unit)*holds
			}
			if tc.slots > 0 {
				r.sys.mem["slot"] = value - value/trimClear + uint64(tc.slots)*holds
			}
			r.p.memCheck()
			if got := r.closedByTrim(); got != tc.closed {
				t.Errorf("%d closed, want %d", got, tc.closed)
			}
		})
	}
}

// Over the unit's value the pass goes as far as what the unit is over by, less what the
// connections with no figure yet hold: that is the next pass's to meet.
//
// Mutation it catches: the others made to cover what the new ones hold.
func TestTrimLeavesToTheNextPassWhatTheNewOnesHold(t *testing.T) {
	const holds = 64 << 10
	r := newShedRig(t)
	value := uint64(16 * 100 * holds)
	r.p.sweep.memUnit = value
	var downloads []*conn
	for id := uint64(1); id <= 1000; id++ {
		cn := r.conn(id)
		r.holds(cn, holds)
		cn.delta, cn.windowed = 5_000_000, true
		downloads = append(downloads, cn)
	}
	var burst []*conn
	for id := uint64(5000); id < 5800; id++ {
		cn := r.conn(id)
		r.holds(cn, holds)
		burst = append(burst, cn)
	}
	r.sys.mem["unit"] = value - value/trimClear + 900*holds
	r.p.memCheck()
	if got := openOf(downloads); got != 900 {
		t.Errorf("%d downloads open, want 900", got)
	}
	alive(t, "those with no figure yet", burst...)
}

// The memory sits in slow readers that move a little, and more light connections than a pass
// takes are opened all the time, standing still or moving a little less: the slow readers are
// still the first to go, and no download goes. Also over the slots' value alone, where the
// memory is in the exit sockets of the slow readers.
//
// Mutations it catches: the order by what they move alone, which takes the light ones first
// for as long as they keep coming.
func TestTrimIsNotShieldedByLightOnesThatKeepComing(t *testing.T) {
	const exitHolds = 2 << 20 // what each slow reader keeps in a slot
	for name, tc := range map[string]struct {
		moves uint64 // by a light one in the window
		slots bool
	}{
		"standing, over the unit":  {},
		"moving, over the unit":    {moves: 11 << 10},
		"standing, over the slots": {slots: true},
		"moving, over the slots":   {moves: 11 << 10, slots: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newShedRig(t)
			var slow, downloads []*conn
			figures := map[*conn]uint64{}
			for id := uint64(1); id <= 1800; id++ {
				cn := r.conn(id)
				r.holds(cn, 256<<10)
				slow, figures[cn] = append(slow, cn), 12<<10
			}
			for id := uint64(5000); id < 5500; id++ {
				cn := r.conn(id)
				r.holds(cn, 256<<10)
				downloads, figures[cn] = append(downloads, cn), 5_000_000
			}
			r.window(figures)
			if tc.slots {
				r.p.o.MemSlots = []string{"slot"}
				r.p.sweep.memSlots = 1536 * figure
			} else {
				r.p.sweep.memUnit = 256 * figure
			}
			id := uint64(10_000)
			for range 3 {
				for range 600 {
					id++
					cn := r.conn(id)
					cn.delta, cn.windowed = tc.moves, true
				}
				r.sys.mu.Lock()
				if tc.slots {
					r.sys.mem["slot"] = uint64(openOf(slow)) * exitHolds
				} else {
					var sum uint64
					for _, cn := range r.p.snapshot() {
						sum += uint64(r.sys.held[cn.c])
					}
					r.sys.mem["unit"] = sum
				}
				r.sys.mu.Unlock()
				r.p.memCheck()
				alive(t, "the downloads", downloads...)
			}
			// What the value leaves room for: 1,536 MiB of exit sockets, or 256 MiB here less
			// the downloads' 125.
			if open := openOf(slow); open > 768 {
				t.Errorf("%d of the slow readers that hold the memory are open", open)
			}
		})
	}
}

// Over the slots' value alone only a connection with a SOCKS leg can free anything there. One
// that has no verdict yet and one of the block process hold memory of the proxy and nothing in
// a slot: opened faster than a pass closes, and ranked first for what they hold while they move
// nothing, they would use up every pass and the slow readers would keep their exit sockets.
//
// Mutations it catches: a connection with no leg taken for the slots' value; the block
// process's socket taken for a leg.
func TestTrimPassesOverWhatHasNoLegForTheSlots(t *testing.T) {
	const exitHolds = 2 << 20 // what each slow reader keeps in a slot
	r := newShedRig(t)
	r.p.o.MemSlots = []string{"slot"}
	r.p.sweep.memSlots = 1536 * figure
	var slow []*conn
	figures := map[*conn]uint64{}
	for id := uint64(1); id <= 1800; id++ {
		cn := r.conn(id)
		r.holds(cn, 256<<10)
		slow, figures[cn] = append(slow, cn), 12<<10
	}
	r.window(figures)
	var legless []*conn
	id := uint64(10_000)
	for range 3 {
		for n := range 600 {
			id++
			cn := r.conn(id)
			r.holds(cn, 128<<10)
			cn.delta, cn.windowed = 0, true
			if n%2 == 0 {
				cn.kind, cn.target = 0, nil // no verdict yet
			} else {
				cn.kind, cn.serve, cn.target = sock.VerdictBlock, cn.target, nil
			}
			legless = append(legless, cn)
		}
		r.sys.mu.Lock()
		r.sys.mem["slot"] = uint64(openOf(slow)) * exitHolds
		r.sys.mu.Unlock()
		r.p.memCheck()
	}
	alive(t, "those with no leg", legless...)
	if open := openOf(slow); open > 768 {
		t.Errorf("%d of the slow readers that fill the slot are open", open)
	}
}

// One account keeps the unit over its value with connections that never finish a ClientHello,
// and ramps slow readers beside them until a slot is far over its own. Each excess is counted
// by itself: the light ones are what brings the unit down and free nothing in a slot, so the
// pass goes on to the readers.
//
// Mutation it catches: one count for both, the larger of the two excesses.
func TestTrimCountsTheSlotsExcessApartFromTheUnits(t *testing.T) {
	const exitHolds = 2 << 20 // what each slow reader keeps in a slot
	r := newShedRig(t)
	r.p.o.MemSlots = []string{"slot"}
	r.p.sweep.memUnit, r.p.sweep.memSlots = 1024*figure, 1536*figure
	var slow, downloads []*conn
	figures := map[*conn]uint64{}
	for id := uint64(1); id <= 500; id++ {
		cn := r.conn(id)
		r.holds(cn, 128<<10)
		downloads, figures[cn] = append(downloads, cn), 5_000_000
	}
	r.window(figures)
	id := uint64(10_000)
	over := 0
	for pass := 1; pass <= 30; pass++ {
		// More each second than the unit has room for, so that it stays over its value.
		for range 600 {
			id++
			cn := r.conn(id)
			r.holds(cn, 512<<10)
			cn.kind, cn.target = 0, nil // no verdict yet
			cn.delta, cn.windowed = 0, true
		}
		for range 100 {
			if pass > 22 {
				break
			}
			id++
			cn := r.conn(id)
			r.holds(cn, 300<<10)
			cn.delta, cn.windowed = 64<<10, true
			slow = append(slow, cn)
		}
		var sum uint64
		for _, cn := range r.p.snapshot() {
			sum += uint64(r.sys.held[cn.c])
		}
		if sum > r.p.sweep.memUnit {
			over++
		}
		r.sys.mu.Lock()
		r.sys.mem["unit"], r.sys.mem["slot"] = sum, uint64(openOf(slow))*exitHolds
		r.sys.mu.Unlock()
		r.p.memCheck()
		alive(t, "the downloads", downloads...)
		if t.Failed() {
			t.Fatalf("at pass %d", pass)
		}
	}
	if over < 28 {
		t.Fatalf("the unit was over its value in %d passes, so this does not test what it says", over)
	}
	if held := uint64(openOf(slow)) * exitHolds; held > r.p.sweep.memSlots {
		t.Errorf("%d slow readers are open and hold %d MiB in the slots, over their value", openOf(slow), held>>20)
	}
}

// What a pass closes for the unit and what it closes for the slots: every kind for the first,
// then only what has a SOCKS leg, and a leg closed for the unit is one of those that cover the
// slots' excess and count toward their limit.
//
// Mutations it catches: one with no leg taken for the slots; the legs of the unit's part not
// counted; the slots' part bounded by neither what is over nor its limit.
func TestTrimCountsEachExcessByWhatFreesIt(t *testing.T) {
	const holds = 64 << 10
	for name, tc := range map[string]struct {
		legless, heavy       int // with no leg and with one, ahead in the order: they hold twice
		legMax               int
		unit, slots          int // each excess, in connections that hold holds
		wantLegless, wantLeg int
	}{
		"no leg counts for the slots": {legless: 10, legMax: 500, unit: 4, slots: 5, wantLegless: 2, wantLeg: 5},
		"a leg closed for the unit":   {heavy: 3, legMax: 500, unit: 6, slots: 8, wantLeg: 5},
		"and counted in the limit":    {heavy: 3, legMax: 4, unit: 6, slots: 100, wantLeg: 4},
		"a limit already reached":     {heavy: 3, legMax: 2, unit: 6, slots: 100, wantLeg: 3},
		"the slots paused":            {legless: 2, legMax: 0, unit: 4, slots: 100, wantLegless: 2},
	} {
		t.Run(name, func(t *testing.T) {
			r := newShedRig(t)
			var legless, legs []*conn
			id := uint64(0)
			add := func(h int, moved uint64) *conn {
				id++
				cn := r.conn(id)
				r.holds(cn, h)
				cn.delta, cn.windowed = moved, true
				return cn
			}
			for range tc.legless {
				cn := add(2*holds, 0)
				cn.kind, cn.target = 0, nil
				legless = append(legless, cn)
			}
			for range tc.heavy {
				legs = append(legs, add(2*holds, 0))
			}
			for range 20 {
				legs = append(legs, add(holds, 5_000))
			}
			r.p.trim(500, tc.legMax, uint64(tc.unit)*holds, uint64(tc.slots)*holds)
			if got := len(legless) - openOf(legless); got != tc.wantLegless {
				t.Errorf("%d with no leg closed, want %d", got, tc.wantLegless)
			}
			if got := len(legs) - openOf(legs); got != tc.wantLeg {
				t.Errorf("%d with a leg closed, want %d", got, tc.wantLeg)
			}
		})
	}
}

// Over the slots' value alone, a connection with no leg that can be judged does not make those
// with one that cannot yet wait: all there is to free in a slot goes at once.
//
// Mutation it catches: those with no leg among the candidates of such a pass.
func TestTrimDoesNotMakeTheSlotsWaitForWhatHasNoLeg(t *testing.T) {
	r := newShedRig(t)
	judged := r.conn(1)
	judged.kind, judged.target = 0, nil
	judged.delta, judged.windowed = 0, true
	fresh := r.conn(2)
	r.p.trim(500, 50, 0, math.MaxUint64)
	closed(t, "the new one with a leg", fresh)
	alive(t, "the one with none", judged)
}

// The unit is kept over its value by connections of one account while the slots are over theirs
// by memory that no connection here holds. A whole pass goes to the unit's excess every second,
// and the healthy downloads are reset for the slots no faster than without it: a try, and then
// longer pauses.
//
// Mutation it catches: the slots' back-off lifted while the unit is over too.
func TestTrimHoldsBackForTheSlotsWhileTheUnitIsOverToo(t *testing.T) {
	r := newShedRig(t)
	r.p.o.MemSlots = []string{"slot"}
	r.p.sweep.memUnit, r.p.sweep.memSlots = 1024*figure, 1536*figure
	downloads := r.moving(1, 700)
	r.sys.mem["unit"], r.sys.mem["slot"] = 1100*figure, 1800*figure
	id := uint64(10_000)
	for i, want := range []int{50, 50, 50, 100, 100, 100, 100, 100, 150} {
		var flood []*conn
		for range 600 {
			id++
			cn := r.conn(id)
			r.holds(cn, 512<<10)
			cn.kind, cn.target = 0, nil
			cn.delta, cn.windowed = 0, true
			flood = append(flood, cn)
		}
		r.p.memCheck()
		if got := len(downloads) - openOf(downloads); got != want {
			t.Fatalf("pass %d: %d downloads reset, want %d", i+1, got, want)
		}
		if openOf(flood) == len(flood) {
			t.Fatalf("pass %d: the unit's excess was not met", i+1)
		}
		for _, cn := range flood {
			cn.kill()
		}
	}
}

// A leg that the unit's part closes while the slots are left alone is no try of theirs: the
// pause runs out as it was. And a unit that is over says nothing of the slots: clearly under
// their value, what was remembered is forgotten.
//
// Mutations it catches: the unit's closings judged as the slots'; nothing forgotten while the
// unit is over.
func TestTrimKeepsThePauseOfTheSlotsItsOwn(t *testing.T) {
	r := newShedRig(t)
	r.moving(1, 700)
	r.p.sweep.memUnit = 16 * figure
	// stall adds a connection that holds more than the unit is over by.
	id := uint64(5000)
	stall := func() {
		id++
		cn := r.conn(id)
		r.holds(cn, 8*figure)
		cn.delta, cn.windowed = 0, true
	}
	var total uint64
	step := func(what string, unit, slot, add uint64) {
		t.Helper()
		if unit > 0 {
			stall()
		}
		r.sys.mu.Lock()
		r.sys.mem["unit"] = unit * figure
		r.sys.mu.Unlock()
		r.slotsPass(slot)
		total += add
		if got := r.closedByTrim(); got != total {
			t.Fatalf("%s: %d closed, want %d", what, got, total)
		}
	}
	step("a first pass", 0, 150_000, 50)
	step("the pause, the unit over", 17, 150_000, 1)
	step("the pause", 0, 150_000, 0)
	step("a second try", 0, 150_000, 50)
	step("unanswered", 0, 150_000, 0)
	step("the slots clearly under, the unit over", 17, 90_000, 1)
	step("a first pass again", 0, 150_000, 50)
}
