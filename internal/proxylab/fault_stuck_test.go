//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// An exit that is silent, and one that stalls, at load (p4b-proxy 5.5, 15.6). Both are bounded by
// the agent's count of sockets and by nothing else: a TLS handshake inside Xray's dial has no end.

const (
	stuckLocation = 3
	stuckConfig   = 90 + stuckLocation // as withExits numbers it
	// stuckRate is under the 220 a second that the share rule lets through one exit. At 220, the
	// 10,000 healthy connections and the places held for 90 s would leave the node's cap with less
	// than eight times what the normal tenant holds, and 5.4 would rightly refuse its next one.
	stuckRate   = 180
	burstEvery  = 2 * time.Second
	windowFor   = 300 * time.Millisecond
	silentFirst = 200 // the accounts 200 to 399
	silentCount = 200
)

// stuckExit stands in front of a real vless exit over TLS. While its window is open, what it accepts
// is held: a silent one answers nothing, a stalling one the first bytes of a server flight and no
// more. Outside the window a connection goes on to the real exit, so the node's health probes, which
// the lab cannot tell from a client's dial, keep passing.
type stuckExit struct {
	stall  bool
	window atomic.Bool
	passed atomic.Int64

	mu     sync.Mutex
	held   []time.Time // when each held connection was accepted
	conns  []net.Conn
	closed bool
}

// The head of a TLS record of 16 KiB that never comes.
var serverFlightStart = []byte{0x16, 0x03, 0x03, 0x40, 0x00}

func startStuckExit(t testing.TB, f *farSide, stall bool) *stuckExit {
	t.Helper()
	var ln net.Listener
	if err := inNS(nsFar, func() (err error) {
		lc := net.ListenConfig{}
		ln, err = lc.Listen(context.Background(), "tcp", stuckIP+":443")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	x := &stuckExit{stall: stall}
	t.Cleanup(func() {
		_ = ln.Close()
		x.mu.Lock()
		defer x.mu.Unlock()
		x.closed = true
		closeAll(x.conns)
	})
	go acceptAll(ln, func(c net.Conn) { x.serve(f, c) })
	return x
}

func (x *stuckExit) serve(f *farSide, c net.Conn) {
	held := x.window.Load()
	x.mu.Lock()
	if x.closed {
		x.mu.Unlock()
		_ = c.Close()
		return
	}
	if held {
		x.held = append(x.held, time.Now())
	}
	x.conns = append(x.conns, c)
	x.mu.Unlock()
	if !held {
		x.passed.Add(1)
		f.splice(c, bufio.NewReaderSize(c, 512), vlessIP+":443")
		return
	}
	if x.stall {
		_, _ = c.Write(serverFlightStart)
	}
	// What arrives is acknowledged and dropped. The connection is closed when the other side ends it.
	_, _ = io.Copy(io.Discard, c)
	_ = c.Close()
}

// reached is when the n-th held connection was accepted.
func (x *stuckExit) reached(n int) (time.Time, bool) {
	x.mu.Lock()
	defer x.mu.Unlock()
	if len(x.held) < n {
		return time.Time{}, false
	}
	return x.held[n-1], true
}

func (x *stuckExit) heldCount() int {
	x.mu.Lock()
	defer x.mu.Unlock()
	return len(x.held)
}

// fill dials the exit at about rate a second through the node, in bursts that the exit's window
// covers, until stop. It opens and sends a ClientHello and waits for nothing.
func (k *kase) fill(x *stuckExit, rate int) (stop func() int) {
	quit, done := make(chan struct{}), make(chan struct{})
	var dialled atomic.Int64
	go func() {
		defer close(done)
		tick := time.NewTicker(burstEvery)
		defer tick.Stop()
		burst := rate * int(burstEvery/time.Second)
		for n := 0; ; n += burst {
			start := time.Now()
			x.window.Store(true)
			parallel(burst, 128, func(i int) {
				seq := n + i
				a := silentFirst + seq%silentCount
				c, err := helloOnly(k.lab.dialer, accountSrc(a), fmt.Sprintf("s%d-%d.l%d.site.lab", a, (seq/silentCount)%2, stuckLocation))
				if err != nil {
					return
				}
				dialled.Add(1)
				// proxy gives a first byte 5 s; the place it charged stays for dial_hold.
				time.AfterFunc(7*time.Second, func() { _ = c.Close() })
			})
			time.Sleep(windowFor - time.Since(start))
			x.window.Store(false)
			select {
			case <-quit:
				return
			case <-tick.C:
			}
		}
	}()
	var once sync.Once
	stop = func() int {
		once.Do(func() { close(quit) })
		<-done
		return int(dialled.Load())
	}
	k.t.Cleanup(func() { stop() })
	return stop
}

// stuck runs silent and stall. limit is the count of 5.5 that the exit must run into, age how old a
// socket must be to count towards it, and within how long the fill may take.
func stuck(t *testing.T, name string, stall bool, limit int, age, within time.Duration) {
	s := setup(t)
	s.far.startVless(t, false)
	x := startStuckExit(t, s.far, stall)
	cfg := nodeConfig(withExits(map[int]string{stuckLocation: vlessTLSFragment(stuckIP, vlessName, labUUID, s.far.ca.pin())}))
	// Two probe addresses, as a node in use has (6.4). The node probes every 30 s and the bursts come
	// every 2 s, so with one address a probe that met an open window met one each time: three in a row
	// marked the exit down for its probes, under the count this case is about (run 9). The second
	// address is asked 5 s after the first, half a burst later, when the window is shut.
	cfg.ProbeUrls = []string{probeURL, probeURL + "?second"}
	k := newFault(t, name, cfg)
	k.ownFlood() // 10,000 connections and thousands of dials, as fast as they go
	cfgID := id16(0x7c, stuckConfig)

	statsBefore := grantsStats(t)
	healthy := k.hold("k", 0, 100, 50, 2)
	healthy = append(healthy, k.hold("k", 100, 100, 50, 4)...)
	k.r.add("healthy_open", len(healthy))
	ends := k.watchHeldEnds(healthy, statsBefore)
	const pageAcct = 5
	pageName := fmt.Sprintf("m%d-0.l%d.site.lab", pageAcct, stuckLocation)
	k.grant(k.dot(accountSrc(pageAcct), pageAcct), []string{pageName})
	k.grantAccounts(silentFirst, silentCount, func(a int) []string { return namesAt("s", a, 2, stuckLocation) })

	var others, looks atomic.Int64
	var flagged atomic.Bool
	stopWatch := every(time.Second, func() {
		hb := k.lab.hub.heartbeat()
		if hb == nil {
			return
		}
		looks.Add(1)
		for _, l := range []uint32{1, 2, 4} {
			if !locationUp(hb, l) {
				others.Add(1)
			}
		}
		if hasFault(hb, hubv1.NodeFault_NODE_FAULT_XRAY_STUCK) {
			flagged.Store(true)
		}
	})
	t.Cleanup(stopWatch)

	slot := activeSlot()
	passedBefore := x.passed.Load()
	stopFill := k.fill(x, stuckRate)
	start := time.Now()
	var last string
	shown := eventually(within, time.Second, func() bool {
		// The name again each time, as a client does after the answer's TTL.
		_, _ = k.askOnce(accountSrc(pageAcct), pageAcct, pageName)
		last, _, _ = getBlockPage(k.lab.dialer, accountSrc(pageAcct), pageName, 3*time.Second)
		return strings.Contains(last, " 503 ")
	})
	markedAt := time.Now()
	held := x.heldCount()
	ports := ssCount("state", "established", "dst", stuckIP+":443")
	k.r.add("page_after", markedAt.Sub(start))
	k.r.add("held_at_mark", held)
	k.r.add("passed", x.passed.Load())
	k.r.add("passed_in_fill", x.passed.Load()-passedBefore)
	k.r.add("ports_at_mark", ports)
	if !shown {
		t.Fatalf("the redirected site never showed the page of 6.5: %q with %d held sockets", last, held)
	}
	reach, ok := x.reached(limit + 1)
	k.r.check(ok, "the page came with %d held sockets, under the limit of %d: something else marked the exit (its probes, "+
		"the lab's own fault, where none passed in the fill: %d did)", held, limit, x.passed.Load()-passedBefore)
	if ok {
		lag := markedAt.Sub(reach.Add(age))
		k.r.add("page_after_limit", lag)
		// 10 s is the bound: one count to see a socket first and one to see it old enough. A look takes
		// up to 4 s more. Below, the dials that missed the window and the probes count as sockets too.
		k.r.check(lag >= -5*time.Second && lag <= 14*time.Second, "the page came %v after the limit was reached", lag)
	}
	if stall {
		k.r.check(ports > 0 && ports < 29_760, "%d source ports are in use towards the exit at the mark, of 29,760", ports)
	}
	k.r.check(eventually(10*time.Second, 500*time.Millisecond, func() bool {
		healthy, text := configState(k.lab.hub.heartbeat(), cfgID)
		return !healthy && text == "stuck"
	}), "the Heartbeat does not call the config stuck")

	switched := eventually(90*time.Second, 500*time.Millisecond, func() bool {
		s := activeSlot()
		return s != slot && active(slotUnit(s))
	})
	switchedAt := time.Now()
	k.r.add("switch_after_mark", time.Since(markedAt))
	k.r.check(switched, "no rebuild switched the slot within 90 s of the mark")
	k.r.check(active(slotUnit(slot)), "the old slot was stopped at the switch: it must drain")
	time.Sleep(time.Minute)
	k.r.add("dialled", stopFill())
	stoppedAt := time.Now()
	stopWatch()

	k.r.add("heartbeats_looked", looks.Load())
	k.r.add("other_location_down", others.Load())
	k.r.check(looks.Load() > 60 && others.Load() == 0, "another location was unavailable in %d of %d looks", others.Load(), looks.Load())
	k.r.check(flagged.Load(), "xray_stuck never showed")
	hb := k.lab.hub.heartbeat()
	healthyNow, text := configState(hb, cfgID)
	k.r.check(!healthyNow && !locationUp(hb, stuckLocation), "the stuck exit is healthy again after the switch (%q), inside its backoff", text)
	alive := ends.echo(healthy, start, map[string]time.Time{"mark": markedAt, "switch": switchedAt, "fill_stopped": stoppedAt})
	k.r.add("healthy_after", fmt.Sprintf("%d/%d", alive, len(healthy)))
	k.r.check(alive == len(healthy), "%d of %d healthy connections were reset", len(healthy)-alive, len(healthy))
	k.finish()
}

// The user of the silent exit gets the page within seconds of the limit, and nobody else notices.
//
// Mutations it catches: no count, or no mark at its first count over (no page); a mark that waits
// for the probes; a rebuild that stops the old slot at once (healthy connections reset); a new slot
// whose other locations start unhealthy.
func TestFaultSilent(t *testing.T) {
	stuck(t, "silent", false, 3000, 100*time.Second, 4*time.Minute)
}

// The same for sockets that have received a byte, which only the count of all sockets sees.
//
// Mutations it catches: exit_open not counted or set at the node's 29,760 ports or above (the ports
// run out first and no page comes in time).
func TestFaultStall(t *testing.T) {
	stuck(t, "stall", true, 28_000, 0, 5*time.Minute)
}
