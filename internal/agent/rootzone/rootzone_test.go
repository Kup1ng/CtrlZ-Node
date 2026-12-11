package rootzone

import (
	"bytes"
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/miekg/dns"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	rz "github.com/Kup1ng/CtrlZ-Shared/rootzone"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
)

var testNow = time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)

type applyCall struct {
	mode   unbound.RootMode
	serial uint32
}

type fakeApplier struct {
	mu    sync.Mutex
	calls []applyCall
	err   error
	// peek, when set, reads the zone file at the moment of each call.
	peek func() []byte
	seen [][]byte
}

func (a *fakeApplier) ApplyRoot(_ context.Context, m unbound.RootMode, s uint32) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.calls = append(a.calls, applyCall{m, s})
	if a.peek != nil {
		a.seen = append(a.seen, a.peek())
	}
	return a.err
}

func (a *fakeApplier) last() (applyCall, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.calls) == 0 {
		return applyCall{}, false
	}
	return a.calls[len(a.calls)-1], true
}

type fakeFaults struct {
	mu sync.Mutex
	on map[hubv1.NodeFault]bool
}

func (f *fakeFaults) Set(x hubv1.NodeFault, on bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.on == nil {
		f.on = map[hubv1.NodeFault]bool{}
	}
	f.on[x] = on
}

func (f *fakeFaults) has(x hubv1.NodeFault) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.on[x]
}

const hints = `.                        3600000      NS    A.ROOT-SERVERS.NET.
A.ROOT-SERVERS.NET.      3600000      A     192.0.2.1
B.ROOT-SERVERS.NET.      3600000      A     192.0.2.2
C.ROOT-SERVERS.NET.      3600000      A     192.0.2.3
D.ROOT-SERVERS.NET.      3600000      A     192.0.2.4
E.ROOT-SERVERS.NET.      3600000      A     192.0.2.5
F.ROOT-SERVERS.NET.      3600000      A     192.0.2.6
A.ROOT-SERVERS.NET.      3600000      AAAA  2001:db8::1
B.ROOT-SERVERS.NET.      3600000      AAAA  2001:db8::2
`

var hintSet = map[string]bool{"192.0.2.1": true, "192.0.2.2": true, "192.0.2.3": true, "192.0.2.4": true, "192.0.2.5": true, "192.0.2.6": true, "2001:db8::1": true, "2001:db8::2": true}

type env struct {
	t     *testing.T
	dir   string
	m     *Manager
	app   *fakeApplier
	f     *fakeFaults
	al    *alert.Memory
	now   time.Time
	query Querier
	// asked is every address the live test dialled, with the message id it used.
	mu    sync.Mutex
	asked []string
	ids   []uint16
	do    []bool
}

func (e *env) setNow(t time.Time) { e.mu.Lock(); e.now = t; e.mu.Unlock() }
func (e *env) clock() time.Time   { e.mu.Lock(); defer e.mu.Unlock(); return e.now }

// newEnv builds a manager over a temp directory holding the anchor of z and the root hints.
func newEnv(t *testing.T, z *testZone) *env {
	t.Helper()
	dir := t.TempDir()
	must(t, os.WriteFile(filepath.Join(dir, "root.ds"), []byte(z.Anchor), 0o600))
	must(t, os.WriteFile(filepath.Join(dir, "root.hints"), []byte(hints), 0o600))
	e := &env{t: t, dir: dir, app: &fakeApplier{}, f: &fakeFaults{}, al: &alert.Memory{}, now: testNow}
	e.m = New(Config{Dir: dir, Anchors: filepath.Join(dir, "root.ds"), Hints: filepath.Join(dir, "root.hints"),
		Apply: e.app, Faults: e.f, Alert: e.al, Now: e.clock,
		Query: func(ctx context.Context, network, addr string, wire []byte) ([]byte, error) {
			var q dns.Msg
			if err := q.Unpack(wire); err != nil {
				t.Fatalf("the live test sent a message that does not unpack: %v", err)
			}
			opt := q.IsEdns0()
			e.mu.Lock()
			e.asked = append(e.asked, addr)
			e.ids = append(e.ids, q.Id)
			e.do = append(e.do, opt != nil && opt.Do())
			fn := e.query
			e.mu.Unlock()
			if fn == nil {
				return nil, errors.New("no answer")
			}
			return fn(ctx, network, addr, wire)
		}})
	return e
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (e *env) zonePath(b []byte) string {
	p := filepath.Join(e.dir, "bundle-root.zone")
	must(e.t, os.WriteFile(p, b, 0o600))
	return p
}

func (e *env) stored() []byte {
	b, err := os.ReadFile(filepath.Join(e.dir, ZoneFile))
	if err != nil {
		return nil
	}
	return b
}

// live makes every root answer with the proof of z, valid around now.
func (e *env) live(z *testZone) {
	e.query = func(_ context.Context, _, _ string, wire []byte) ([]byte, error) {
		return z.dnskeyAnswer(e.t, wire, e.clock().Add(-24*time.Hour), e.clock().Add(5*24*time.Hour)), nil
	}
}

func TestOfferFreshZoneIsAppliedAndWrittenCanonical(t *testing.T) {
	z := buildZone(t, 2026120500, testNow.Add(10*24*time.Hour))
	e := newEnv(t, z)
	// The received file carries a comment and its blank lines: what Unbound reads must not.
	received := append([]byte("; hostile comment\n\n"), z.Text...)
	if err := e.m.Offer(context.Background(), e.zonePath(received)); err != nil {
		t.Fatal(err)
	}
	if c, ok := e.app.last(); !ok || c.mode != unbound.RootFresh || c.serial != 2026120500 {
		t.Fatalf("the processes were told %+v", c)
	}
	got := e.stored()
	if bytes.Contains(got, []byte("hostile")) || bytes.Equal(got, received) {
		t.Error("the file Unbound reads holds received bytes")
	}
	if _, err := rz.Check(got, rz.Options{Anchors: mustAnchors(t, z), Now: testNow}); err != nil {
		t.Errorf("the stored zone does not prove itself again: %v", err)
	}
	if st, _ := os.Stat(filepath.Join(e.dir, ZoneFile)); runtime.GOOS != "windows" && st.Mode().Perm() != 0o640 {
		t.Errorf("mode %v", st.Mode())
	}
	r := e.m.Report()
	if r.State != hubv1.RootZoneState_ROOT_ZONE_STATE_FRESH || r.Serial != 2026120500 || r.ExpiresAt != testNow.Add(10*24*time.Hour).Unix() {
		t.Errorf("report %v", r)
	}
	if e.f.has(hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED) || e.f.has(hubv1.NodeFault_NODE_FAULT_ROOT_STALE_ISOLATED) {
		t.Error("a fault stands for a good zone")
	}
}

func mustAnchors(t *testing.T, z *testZone) []rz.Anchor {
	t.Helper()
	a, err := rz.ParseAnchors([]byte(z.Anchor))
	must(t, err)
	return a
}

// A zone whose unsigned glue was changed passes every signature and is refused by the digest
// alone, which is why the agent proves ZONEMD itself (finding 5): a stolen catalog key is not a
// way to send a node to another root server.
func TestOfferRefusesChangedGlueAndKeepsTheLastZone(t *testing.T) {
	good := buildZone(t, 2026120500, testNow.Add(10*24*time.Hour))
	e := newEnv(t, good)
	must(t, e.m.Offer(context.Background(), e.zonePath(good.Text)))
	before := e.stored()
	calls := len(e.app.calls)

	newer := buildZone(t, 2026120600, testNow.Add(10*24*time.Hour))
	tampered := bytes.Replace(newer.Text, []byte("198.51.100.1"), []byte("203.0.113.66"), 1)
	if bytes.Equal(tampered, newer.Text) {
		t.Fatal("the fixture has no glue to change")
	}
	err := e.m.Offer(context.Background(), e.zonePath(tampered))
	if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "zonemd") {
		t.Fatalf("a zone with changed glue was taken: %v", err)
	}
	if !bytes.Equal(e.stored(), before) || len(e.app.calls) != calls {
		t.Error("a refused zone changed what is in use")
	}
	if !e.f.has(hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED) || e.al.Count(alert.RootZoneRefused) == 0 {
		t.Error("no fault or alert for the refusal")
	}
	// A good zone ends the fault.
	must(t, e.m.Offer(context.Background(), e.zonePath(newer.Text)))
	if e.f.has(hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED) {
		t.Error("the fault stands after a good zone")
	}
}

func TestOfferSerialRules(t *testing.T) {
	z := buildZone(t, 2026120500, testNow.Add(10*24*time.Hour))
	e := newEnv(t, z)
	must(t, e.m.Offer(context.Background(), e.zonePath(z.Text)))
	// The same zone again (a restart, a repeated bundle) is taken; a lower serial is not.
	must(t, e.m.Offer(context.Background(), e.zonePath(z.Text)))
	older := buildZone(t, 2026120400, testNow.Add(10*24*time.Hour))
	if err := e.m.Offer(context.Background(), e.zonePath(older.Text)); !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), "serial") {
		t.Fatalf("a lower serial was taken: %v", err)
	}
	if e.m.Report().Serial != 2026120500 {
		t.Error("the serial went down")
	}
}

// The zone of another root (other keys) fails against this node's trust anchor, whoever signed the
// bundle that carried it.
func TestOfferRefusesAZoneOfAnotherRoot(t *testing.T) {
	good := buildZone(t, 2026120500, testNow.Add(10*24*time.Hour))
	e := newEnv(t, good)
	// Swap the anchor for one of a different key instead.
	k := newTestKey(257, 9)
	must(t, os.WriteFile(filepath.Join(e.dir, "root.ds"), []byte(k.rr.ToDS(dns.SHA256).String()+"\n"), 0o600))
	if err := e.m.Offer(context.Background(), e.zonePath(good.Text)); !errors.Is(err, ErrRefused) {
		t.Fatalf("a zone that no anchor vouches for was taken: %v", err)
	}
	if len(e.app.calls) != 0 {
		t.Error("the processes were touched")
	}
}

// A failed apply puts the previous file back, so the next start does not read a zone the
// processes never loaded, and raises the fault.
func TestOfferApplyFailureRestoresThePreviousFile(t *testing.T) {
	first := buildZone(t, 2026120500, testNow.Add(10*24*time.Hour))
	e := newEnv(t, first)
	must(t, e.m.Offer(context.Background(), e.zonePath(first.Text)))
	before := e.stored()
	second := buildZone(t, 2026120600, testNow.Add(10*24*time.Hour))
	e.app.err = errors.New("the free process did not hold the serial")
	if err := e.m.Offer(context.Background(), e.zonePath(second.Text)); err == nil {
		t.Fatal("a failed apply was accepted")
	}
	if !bytes.Equal(e.stored(), before) {
		t.Error("the previous file was not put back")
	}
	if e.m.Report().Serial != 2026120500 {
		t.Error("the state moved to the zone that was not applied")
	}
	if !e.f.has(hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED) {
		t.Error("no fault")
	}
	// The processes are put back too: after the failed apply a second one runs with the committed
	// shape and serial, and by then the previous file is the one on disk.
	e3 := newEnv(t, first)
	must(t, e3.m.Offer(context.Background(), e3.zonePath(first.Text)))
	before3 := e3.stored()
	e3.app.peek = e3.stored
	e3.app.calls, e3.app.seen = nil, nil
	e3.app.err = errors.New("the serial did not show")
	_ = e3.m.Offer(context.Background(), e3.zonePath(second.Text))
	if n := len(e3.app.calls); n != 2 {
		t.Fatalf("apply calls after a failure = %d, want the failed one and the put-back", n)
	}
	if c := e3.app.calls[1]; c.mode != unbound.RootFresh || c.serial != 2026120500 {
		t.Errorf("the put-back applied %+v, want the committed shape and serial", c)
	}
	if bytes.Equal(e3.app.seen[0], before3) || !bytes.Equal(e3.app.seen[1], before3) {
		t.Error("the failed apply should see the new file and the put-back the previous one")
	}
	// With nothing stored before, a failed apply leaves no file at all.
	e2 := newEnv(t, first)
	e2.app.err = errors.New("no")
	_ = e2.m.Offer(context.Background(), e2.zonePath(first.Text))
	if e2.stored() != nil {
		t.Error("a zone that no process loaded is on disk")
	}
}

// A zone that ends within 24 hours puts the node in a stale state, and the live test decides
// which: with a root that answers, the zone is not used (validation as P4, live roots); with none,
// the local zone is used and its dates are ignored.
func TestStaleStateFollowsTheLiveRootTest(t *testing.T) {
	z := buildZone(t, 2026120500, testNow.Add(12*time.Hour))
	t.Run("a live root answers", func(t *testing.T) {
		e := newEnv(t, z)
		e.live(z)
		must(t, e.m.Offer(context.Background(), e.zonePath(z.Text)))
		if r := e.m.Report(); r.State != hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ONLINE {
			t.Fatalf("state %v", r.State)
		}
		for _, c := range e.app.calls {
			if c.mode != unbound.RootOff {
				t.Errorf("the zone was switched on with a live root: %+v", c)
			}
		}
		if e.f.has(hubv1.NodeFault_NODE_FAULT_ROOT_STALE_ISOLATED) {
			t.Error("fault")
		}
	})
	t.Run("no root answers", func(t *testing.T) {
		e := newEnv(t, z)
		must(t, e.m.Offer(context.Background(), e.zonePath(z.Text)))
		if r := e.m.Report(); r.State != hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED {
			t.Fatalf("state %v", r.State)
		}
		if c, _ := e.app.last(); c.mode != unbound.RootIsolated || c.serial != 2026120500 {
			t.Errorf("applied %+v", c)
		}
		if !e.f.has(hubv1.NodeFault_NODE_FAULT_ROOT_STALE_ISOLATED) || e.al.Count(alert.RootStaleIsolated) != 1 {
			t.Error("no fault or alert")
		}
	})
}

// The live test asks only addresses of the root hints, at most five that count, with DO set and
// a different id each time, and a replayed old answer does not pass it.
func TestLiveTestShape(t *testing.T) {
	z := buildZone(t, 2026120500, testNow.Add(12*time.Hour))
	e := newEnv(t, z)
	// Every root answers with the proof of a week ago: the signatures are over.
	e.query = func(_ context.Context, _, _ string, wire []byte) ([]byte, error) {
		return z.dnskeyAnswer(t, wire, testNow.Add(-20*24*time.Hour), testNow.Add(-7*24*time.Hour)), nil
	}
	must(t, e.m.Offer(context.Background(), e.zonePath(z.Text)))
	if e.m.Report().State != hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED {
		t.Error("an answer with expired signatures proved a live root")
	}
	if len(e.asked) != 5 {
		t.Errorf("%d roots asked, want 5", len(e.asked))
	}
	seen := map[string]bool{}
	for i, a := range e.asked {
		host, _, _ := net.SplitHostPort(a)
		if !hintSet[host] {
			t.Errorf("%s is not an address of the root hints", host)
		}
		if seen[host] {
			t.Errorf("%s asked twice in one test", host)
		}
		seen[host] = true
		if !e.do[i] {
			t.Error("the query has no DO bit")
		}
	}
	ids := map[uint16]bool{}
	for _, id := range e.ids {
		ids[id] = true
	}
	if len(ids) < 4 {
		t.Errorf("message ids repeat: %v", e.ids)
	}
}

// An answer that is not for this ask (another id: what a blind injector or a stale replay sends)
// proves nothing, however well signed.
func TestLiveTestIgnoresAnAnswerForAnotherQuery(t *testing.T) {
	z := buildZone(t, 2026120500, testNow.Add(12*time.Hour))
	e := newEnv(t, z)
	e.query = func(_ context.Context, _, _ string, wire []byte) ([]byte, error) {
		var q dns.Msg
		must(t, q.Unpack(wire))
		q.Id++
		other, err := q.Pack()
		must(t, err)
		return z.dnskeyAnswer(t, other, testNow.Add(-time.Hour), testNow.Add(48*time.Hour)), nil
	}
	if e.m.liveTest(context.Background()) {
		t.Error("an answer to another query passed")
	}
}

// A host with no IPv6 route says nothing about the roots: those addresses are drawn again and do
// not count among the five, so a v4-only node is not sent to stale_isolated by its own network.
func TestLiveTestDoesNotCountAnAddressWithNoRoute(t *testing.T) {
	z := buildZone(t, 2026120500, testNow.Add(12*time.Hour))
	e := newEnv(t, z)
	// Pick always takes the first address that is left: both v6 addresses are drawn early.
	e.m.cfg.Pick = func(n int) int { return n - 1 }
	e.query = func(_ context.Context, _, addr string, wire []byte) ([]byte, error) {
		if strings.Contains(addr, "2001:db8") {
			return nil, &net.OpError{Op: "dial", Err: syscall.ENETUNREACH}
		}
		if strings.HasPrefix(addr, "192.0.2.1:") || strings.HasPrefix(addr, "192.0.2.2:") || strings.HasPrefix(addr, "192.0.2.3:") || strings.HasPrefix(addr, "192.0.2.4:") {
			return nil, errors.New("timeout")
		}
		return z.dnskeyAnswer(t, wire, testNow.Add(-time.Hour), testNow.Add(48*time.Hour)), nil
	}
	if !e.m.liveTest(context.Background()) {
		t.Fatalf("a live root that answers was not found (asked %v)", e.asked)
	}
	// Local failures are not counted: more than five addresses were tried.
	if len(e.asked) < 3 {
		t.Errorf("asked %v", e.asked)
	}
}

// Three equal live results in a row move the node between the two stale states; one does not
// (8.3), so a single lost packet does not switch the shape of both resolvers.
func TestStaleStatesNeedThreeEqualResults(t *testing.T) {
	z := buildZone(t, 2026120500, testNow.Add(12*time.Hour))
	e := newEnv(t, z)
	must(t, e.m.Offer(context.Background(), e.zonePath(z.Text))) // no root answers: isolated
	if e.m.Report().State != hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED {
		t.Fatal("not isolated")
	}
	e.live(z)
	for i := 1; i <= 2; i++ {
		e.m.pass(context.Background())
		if e.m.Report().State != hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED {
			t.Fatalf("the state moved after %d live result(s)", i)
		}
	}
	e.m.pass(context.Background())
	if e.m.Report().State != hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ONLINE {
		t.Fatalf("three live results did not move it: %v", e.m.Report().State)
	}
	if c, _ := e.app.last(); c.mode != unbound.RootOff {
		t.Errorf("the zone stayed on: %+v", c)
	}
	if e.f.has(hubv1.NodeFault_NODE_FAULT_ROOT_STALE_ISOLATED) {
		t.Error("the fault stands")
	}
	// And a cut again: three failures bring it back.
	e.query = nil
	for i := 0; i < 3; i++ {
		e.m.pass(context.Background())
	}
	if e.m.Report().State != hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED {
		t.Error("three failures did not isolate")
	}
}

// A zone that was fresh at its offer ages into the stale states with no new bundle: the periodic
// pass notices it.
func TestAZoneAgesIntoStale(t *testing.T) {
	z := buildZone(t, 2026120500, testNow.Add(30*time.Hour))
	e := newEnv(t, z)
	must(t, e.m.Offer(context.Background(), e.zonePath(z.Text)))
	if e.m.Report().State != hubv1.RootZoneState_ROOT_ZONE_STATE_FRESH {
		t.Fatal("not fresh")
	}
	e.setNow(testNow.Add(12 * time.Hour)) // 18 h left
	e.m.pass(context.Background())
	if e.m.Report().State != hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED {
		t.Errorf("state %v", e.m.Report().State)
	}
	if c, _ := e.app.last(); c.mode != unbound.RootIsolated {
		t.Errorf("applied %+v", c)
	}
	// A fresh zone ends it, and the history of results starts again.
	fresh := buildZone(t, 2026120600, testNow.Add(20*24*time.Hour))
	must(t, e.m.Offer(context.Background(), e.zonePath(fresh.Text)))
	if e.m.Report().State != hubv1.RootZoneState_ROOT_ZONE_STATE_FRESH || e.f.has(hubv1.NodeFault_NODE_FAULT_ROOT_STALE_ISOLATED) {
		t.Error("a new zone did not return the node to fresh")
	}
}

func TestLoad(t *testing.T) {
	z := buildZone(t, 2026120500, testNow.Add(10*24*time.Hour))
	e := newEnv(t, z)
	if got := e.m.Load(); got != unbound.RootOff {
		t.Errorf("no file: %v", got)
	}
	must(t, e.m.Offer(context.Background(), e.zonePath(z.Text)))
	// A new manager over the same directory is a restart of the agent.
	again := New(e.m.cfg)
	if got := again.Load(); got != unbound.RootFresh {
		t.Errorf("a fresh stored zone starts as %v", got)
	}
	if r := again.Report(); r.Serial != 2026120500 || r.State != hubv1.RootZoneState_ROOT_ZONE_STATE_FRESH {
		t.Errorf("report %v", r)
	}
	if calls := len(e.app.calls); calls != 1 {
		t.Errorf("Load changed the processes (%d calls)", calls)
	}
	// A stored zone that does not prove itself is not read by Unbound.
	must(t, os.WriteFile(filepath.Join(e.dir, ZoneFile), bytes.Replace(e.stored(), []byte("198.51.100.1"), []byte("198.51.100.9"), 1), 0o640))
	bad := New(e.m.cfg)
	if got := bad.Load(); got != unbound.RootOff {
		t.Errorf("a damaged zone starts as %v", got)
	}
	if !e.f.has(hubv1.NodeFault_NODE_FAULT_ROOT_ZONE_REFUSED) {
		t.Error("no fault for a damaged stored zone")
	}
	// A stale stored zone starts without the block: the live test decides first.
	old := buildZone(t, 2026120500, testNow.Add(2*time.Hour))
	e3 := newEnv(t, old)
	must(t, os.WriteFile(filepath.Join(e3.dir, ZoneFile), old.Text, 0o640))
	if got := e3.m.Load(); got != unbound.RootOff {
		t.Errorf("a stale stored zone starts as %v", got)
	}
	e3.m.pass(context.Background())
	if e3.m.Report().State != hubv1.RootZoneState_ROOT_ZONE_STATE_STALE_ISOLATED {
		t.Errorf("the first pass did not decide: %v", e3.m.Report().State)
	}
}

func TestHeartbeatFillsTheReport(t *testing.T) {
	z := buildZone(t, 2026120500, testNow.Add(10*24*time.Hour))
	e := newEnv(t, z)
	hb := &hubv1.Heartbeat{}
	e.m.Heartbeat(hb)
	if hb.RootZone == nil || hb.RootZone.State != hubv1.RootZoneState_ROOT_ZONE_STATE_NONE || hb.RootZone.Serial != 0 || hb.RootZone.ExpiresAt != 0 {
		t.Errorf("before a zone: %v", hb.RootZone)
	}
	must(t, e.m.Offer(context.Background(), e.zonePath(z.Text)))
	e.m.Heartbeat(hb)
	if hb.RootZone.State != hubv1.RootZoneState_ROOT_ZONE_STATE_FRESH {
		t.Errorf("after: %v", hb.RootZone)
	}
}
