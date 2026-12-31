package telemetry

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/spool"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns"
)

// ---- a world: a spool directory, a hub key, a clock

type clock struct{ ns atomic.Int64 }

func (c *clock) now() time.Time      { return time.Unix(0, c.ns.Load()) }
func (c *clock) set(t time.Time)     { c.ns.Store(t.UnixNano()) }
func (c *clock) add(d time.Duration) { c.ns.Add(int64(d)) }

type world struct {
	t    *testing.T
	dir  string
	clk  *clock
	priv []byte
	pub  atomic.Pointer[[]byte]
	free atomic.Uint64 // free bytes the disk reports
	rec  *Recorder
	next atomic.Uint64
}

// t0 is a half hour boundary of a UTC day: 2026-12-03 12:00:00 UTC.
var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

func newWorld(t *testing.T, mod func(*Config)) *world {
	t.Helper()
	k, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	w := &world{t: t, dir: t.TempDir(), clk: &clock{}, priv: k.Bytes()}
	w.clk.set(t0.Add(10 * time.Second))
	pub := k.PublicKey().Bytes()
	w.pub.Store(&pub)
	w.free.Store(100 << 30)
	for _, d := range []string{DirLog, DirCnt} {
		if err := os.Mkdir(filepath.Join(w.dir, d), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	cfg := Config{
		Dir: w.dir, PublicKey: func() []byte { return *w.pub.Load() }, HubNow: w.clk.now,
		Free:       func(string) (uint64, uint64, error) { return w.free.Load(), 200 << 30, nil },
		NewID:      func() uint64 { return w.next.Add(1) },
		Tick:       5 * time.Millisecond,
		BatchEvery: 20 * time.Millisecond,
		CountFiles: func() int { return countFiles(filepath.Join(w.dir, DirCnt)) },
	}
	if mod != nil {
		mod(&cfg)
	}
	w.rec, err = New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// run starts the recorder and returns the function that ends it and waits for its final flush.
func (w *world) run() (stop func()) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { w.rec.Run(ctx); close(done) }()
	return func() { cancel(); <-done }
}

func epID(b byte) [16]byte { return [16]byte(bytes.Repeat([]byte{b}, 16)) }

func qname(s string) []byte {
	n := names.MustString(s)
	return append([]byte(nil), n.Wire()...)
}

func (w *world) event(level commonv1.AnalyticsLevel, ep byte, proto commonv1.Protocol, action sharedpolicy.Action) *dns.Event {
	return &dns.Event{
		At: w.clk.now(), Source: netip.MustParseAddr("192.0.2.9"), Protocol: proto, Endpoint: epID(ep), Client: epID(0xc1),
		ProfileIDs: [2][16]byte{epID(0xa1)}, Level: level, QName: qname("www.example.com"), QType: 1,
		Action: action, Stage: sharedpolicy.StageFilter, Ref: sharedpolicy.Ref{Kind: sharedpolicy.RefFilter, Wire: 7},
		TrafficCat: 3, ConfigSeq: 5, CatalogVersion: 2, Latency: 1500 * time.Microsecond,
	}
}

const (
	lvlNone = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_NONE
	lvlSome = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME
	lvlFull = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL
	pDoT    = commonv1.Protocol_PROTOCOL_DOT
	pUDP    = commonv1.Protocol_PROTOCOL_UDP
	aBlock  = sharedpolicy.ActionBlock
	aBypass = sharedpolicy.ActionBypass
)

// ---- reading what a node wrote, as the hub would

type opened struct {
	logs     []*telemetryv1.LogRow
	counters []*telemetryv1.Counter
	cats     []*telemetryv1.CategoryCounter
	lost     []*telemetryv1.CountersBatch
	files    []string
}

func (w *world) read() opened {
	w.t.Helper()
	o, err := spool.NewOpener(w.priv)
	if err != nil {
		w.t.Fatal(err)
	}
	defer o.Close()
	var out opened
	now := w.clk.now().Unix() + 60
	ents, _ := os.ReadDir(filepath.Join(w.dir, DirLog))
	for _, e := range ents {
		if e.Name()[0] == '.' {
			continue // a file still being named on a host with no O_TMPFILE
		}
		out.files = append(out.files, DirLog+"/"+e.Name())
		raw, err := os.ReadFile(filepath.Join(w.dir, DirLog, e.Name()))
		if err != nil {
			w.t.Fatal(err)
		}
		var b telemetryv1.LogBatch
		if err := proto.Unmarshal(raw, &b); err != nil {
			w.t.Fatal(err)
		}
		if err := wire.ValidateLogBatch(&b); err != nil {
			w.t.Fatalf("%s: the hub's door refuses it: %v", e.Name(), err)
		}
		l, err := o.OpenLogs(&b)
		if err != nil {
			w.t.Fatal(err)
		}
		for l.Next() {
			if err := wire.ValidateLogRow(l.Row(), now); err != nil {
				w.t.Fatalf("row refused: %v", err)
			}
			out.logs = append(out.logs, proto.Clone(l.Row()).(*telemetryv1.LogRow))
		}
		if l.Err() != nil {
			w.t.Fatal(l.Err())
		}
	}
	ents, _ = os.ReadDir(filepath.Join(w.dir, DirCnt))
	for _, e := range ents {
		if e.Name()[0] == '.' {
			continue
		}
		out.files = append(out.files, DirCnt+"/"+e.Name())
		raw, err := os.ReadFile(filepath.Join(w.dir, DirCnt, e.Name()))
		if err != nil {
			w.t.Fatal(err)
		}
		var b telemetryv1.CountersBatch
		if err := proto.Unmarshal(raw, &b); err != nil {
			w.t.Fatal(err)
		}
		if err := wire.ValidateCountersBatch(&b, now); err != nil {
			w.t.Fatalf("%s: the hub's door refuses it: %v", e.Name(), err)
		}
		if b.Lost {
			out.lost = append(out.lost, &b)
			continue
		}
		c, err := o.OpenCounters(&b)
		if err != nil {
			w.t.Fatal(err)
		}
		for c.Next() {
			if x := c.Counter(); x != nil {
				out.counters = append(out.counters, proto.Clone(x).(*telemetryv1.Counter))
			} else {
				out.cats = append(out.cats, proto.Clone(c.Category()).(*telemetryv1.CategoryCounter))
			}
		}
	}
	sort.Strings(out.files)
	return out
}

func sumCounters(cs []*telemetryv1.Counter, keep func(*telemetryv1.Counter) bool) (n uint64) {
	for _, c := range cs {
		if keep(c) {
			n += c.Count
		}
	}
	return n
}

// ---- tests

// 3.1 of p5-analytics: what each level writes, with Do Not Log and refusals.
func TestLevelsWriteWhatTheContractSays(t *testing.T) {
	w := newWorld(t, nil)
	stop := w.run()
	r := w.rec
	r.Record(w.event(lvlNone, 1, pDoT, aBlock))
	for range 3 {
		r.Record(w.event(lvlSome, 2, pDoT, aBlock))
	}
	for range 2 {
		r.Record(w.event(lvlFull, 3, pDoT, aBypass))
	}
	dnl := w.event(lvlFull, 3, pDoT, aBlock)
	dnl.Flags = sharedpolicy.FlagDoNotLog
	r.Record(dnl)
	// A refusal: a counter only, at Some and Full, and nothing at None.
	for _, l := range []commonv1.AnalyticsLevel{lvlNone, lvlSome, lvlFull} {
		e := &dns.Event{At: w.clk.now(), Protocol: pDoT, Endpoint: epID(4), Client: epID(0xc1), Level: l, Refusal: telemetryv1.RefusalReason_REFUSAL_REASON_HARD_DISABLED}
		r.Record(e)
	}
	stop()
	got := w.read()

	// Counters: Some (3) and Full (2) count, None and Do Not Log do not; two refusals.
	if n := sumCounters(got.counters, func(c *telemetryv1.Counter) bool { return c.Refusal == 0 && string(c.EndpointId) == string(epIDb(2)) }); n != 3 {
		t.Fatalf("Some counted %d", n)
	}
	if n := sumCounters(got.counters, func(c *telemetryv1.Counter) bool { return c.Refusal == 0 && string(c.EndpointId) == string(epIDb(3)) }); n != 2 {
		t.Fatalf("Full counted %d (Do Not Log must not count)", n)
	}
	if n := sumCounters(got.counters, func(c *telemetryv1.Counter) bool { return string(c.EndpointId) == string(epIDb(1)) }); n != 0 {
		t.Fatalf("None counted %d", n)
	}
	if n := sumCounters(got.counters, func(c *telemetryv1.Counter) bool { return c.Refusal != 0 }); n != 2 {
		t.Fatalf("refusals counted %d", n)
	}
	for _, c := range got.counters {
		if c.Refusal != 0 && (c.Action != 0 || len(c.ClientId) != 0 || len(c.ProfileId) != 0) {
			t.Fatalf("a refusal carries only its Endpoint and protocol: %v", c)
		}
	}
	// Categories at Some and Full.
	var cat uint64
	for _, g := range got.cats {
		cat += g.Count
		if g.TrafficCat != 3 || len(g.ProfileId) != 16 {
			t.Fatalf("%v", g)
		}
	}
	if cat != 5 {
		t.Fatalf("categories %d", cat)
	}
	// Log rows: Full only, two of them, with no Do Not Log row and no Some row.
	if len(got.logs) != 2 {
		t.Fatalf("%d log rows", len(got.logs))
	}
	row := got.logs[0]
	if !bytes.Equal(row.EndpointId, epIDb(3)) || row.Action != commonv1.Action_ACTION_BYPASS || row.DecisionStage != commonv1.Stage_STAGE_FILTER ||
		string(row.DecisionRef) != "filter:7" || row.RowId != 0 || row.LatencyUs != 1500 || row.TrafficCat != 3 || string(row.SourceIp) != string(netip.MustParseAddr("192.0.2.9").AsSlice()) {
		t.Fatalf("%v", row)
	}
	if !bytes.Equal(row.ProfileId, epIDb(0xa1)) || len(row.Profile2Id) != 0 || len(row.ScheduleWindowId) != 0 || !bytes.Equal(row.ClientId, epIDb(0xc1)) {
		t.Fatalf("ids %v", row)
	}
}

// Nothing is ever written in clear, a file has a name only when whole, and its mode lets the
// agent read it.
func TestFilesAreWholeSealedAndReadable(t *testing.T) {
	w := newWorld(t, nil)
	stop := w.run()
	w.rec.Record(w.event(lvlFull, 3, pDoT, aBlock))
	stop()
	got := w.read()
	if len(got.logs) != 1 || len(got.counters) != 1 {
		t.Fatalf("%+v", got)
	}
	logRe := regexp.MustCompile(`^log/\d{13}-[0-9a-f]{16}-1\.lb$`)
	cntRe := regexp.MustCompile(`^cnt/\d{13}-\d{4}-[0-9a-f]{16}\.cb$`)
	for _, f := range got.files {
		if !logRe.MatchString(f) && !cntRe.MatchString(f) {
			t.Fatalf("file name %q", f)
		}
		raw, _ := os.ReadFile(filepath.Join(w.dir, f))
		if bytes.Contains(raw, []byte("example")) || bytes.Contains(raw, qname("www.example.com")) {
			t.Fatalf("%s holds the name in clear", f)
		}
		if runtime.GOOS == "linux" {
			if fi, _ := os.Stat(filepath.Join(w.dir, f)); fi.Mode().Perm() != 0o640 {
				t.Fatalf("%s mode %v", f, fi.Mode())
			}
		}
	}
	// No temporary name is left behind.
	for _, d := range []string{DirLog, DirCnt} {
		ents, _ := os.ReadDir(filepath.Join(w.dir, d))
		for _, e := range ents {
			if e.Name()[0] == '.' {
				t.Fatalf("left %s", e.Name())
			}
		}
	}
}

// Without a spool key nothing is written in clear: rows are dropped and counted, and the
// counter window becomes a marker (4.4).
func TestNoKeyDropsRowsAndMarksTheWindowLost(t *testing.T) {
	w := newWorld(t, nil)
	w.pub.Store(new([]byte))
	stop := w.run()
	for range 5 {
		w.rec.Record(w.event(lvlFull, 3, pDoT, aBlock))
	}
	stop()
	got := w.read()
	if len(got.logs) != 0 || len(got.counters) != 0 || len(got.lost) != 1 {
		t.Fatalf("%+v", got)
	}
	l := got.lost[0]
	if !l.Lost || l.Window != 300 || l.BucketStart != t0.Unix() || len(l.Sealed) != 0 {
		t.Fatalf("%v", l)
	}
	if s := w.rec.Stats(); s.NoKeyRows != 5 || s.LostWindows != 1 {
		t.Fatalf("%+v", s)
	}
}

// The disk floors of 4.4: no file under 2 GiB or 10 percent free, a marker down to 100 MiB,
// and below that the marker waits in memory until there is room.
func TestDiskFloors(t *testing.T) {
	w := newWorld(t, nil)
	w.free.Store(1 << 30) // 1 GiB: less than 2 GiB
	stop := w.run()
	for range 4 {
		w.rec.Record(w.event(lvlFull, 3, pDoT, aBlock))
	}
	waitFor(t, func() bool { return w.rec.Stats().DiskRows == 4 })
	w.clk.add(5 * time.Minute) // the window ends
	waitFor(t, func() bool { return len(w.read().lost) == 1 })
	got := w.read()
	if len(got.logs) != 0 || len(got.counters) != 0 {
		t.Fatalf("wrote under the floor: %+v", got)
	}

	// Below 100 MiB not even a marker is written; it waits.
	w.free.Store(50 << 20)
	w.clk.add(time.Second)
	w.rec.Record(w.event(lvlSome, 3, pDoT, aBlock))
	w.clk.add(5 * time.Minute)
	waitFor(t, func() bool { return w.rec.Stats().WaitingLost == 1 })
	if n := len(w.read().lost); n != 1 {
		t.Fatalf("a marker was written below its floor: %d", n)
	}
	w.free.Store(500 << 20) // room for a marker, not for data
	w.clk.add(2 * time.Second)
	waitFor(t, func() bool { return len(w.read().lost) == 2 })
	if w.rec.Stats().WaitingLost != 0 {
		t.Fatal("still waiting")
	}
	stop()
}

func waitFor(t *testing.T, f func() bool) {
	t.Helper()
	for i := 0; i < 400; i++ {
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out at %s", func() string { _, f, l, _ := runtime.Caller(1); return fmt.Sprint(filepath.Base(f), ":", l) }())
}

// A flood of client labels costs the split and never a count (4.3), and so does a flood of
// profile pairs for the categories.
func TestCounterKeyCaps(t *testing.T) {
	w := newWorld(t, nil)
	stop := w.run()
	const n = maxCounterKeys + 1500
	for i := range n {
		e := w.event(lvlSome, 3, pDoT, aBlock)
		e.Client = [16]byte{1, byte(i), byte(i >> 8)}
		w.rec.Record(e)
	}
	for i := range maxCategoryKey + 700 {
		e := w.event(lvlSome, 4, pDoT, aBlock)
		e.ProfileIDs = [2][16]byte{{2, byte(i), byte(i >> 8)}}
		w.rec.Record(e)
	}
	stop()
	got := w.read()
	ep3 := func(c *telemetryv1.Counter) bool { return bytes.Equal(c.EndpointId, epIDb(3)) }
	if total := sumCounters(got.counters, ep3); total != n {
		t.Fatalf("counted %d, want %d", total, n)
	}
	keys := 0
	for _, c := range got.counters {
		if ep3(c) {
			keys++
		}
	}
	if keys > maxCounterKeys+1 {
		t.Fatalf("%d counter keys for one Endpoint", keys)
	}
	if sumCounters(got.counters, func(c *telemetryv1.Counter) bool { return ep3(c) && len(c.ClientId) == 0 }) != n-maxCounterKeys {
		t.Fatal("the folded counts are not the ones past the cap")
	}
	var cats uint64
	nk := 0
	for _, g := range got.cats {
		if bytes.Equal(g.EndpointId, epIDb(4)) {
			cats += g.Count
			nk++
		}
	}
	if cats != maxCategoryKey+700 || nk > maxCategoryKey+1 {
		t.Fatalf("categories %d in %d keys", cats, nk)
	}
}

// A spoofed UDP flood spends the UDP budget of the Endpoint and no other transport's, and
// never another Endpoint's. The counts stay exact either way.
func TestBudgetKeepsUDPApartAndLosesNoCount(t *testing.T) {
	// Run is not started: the queue holds what was admitted. It is sized so that the share of
	// one account has room for the whole burst, and only the budget refuses.
	w := newWorld(t, func(c *Config) { c.QueueCap = accountQueueDivisor * budgetBurst })
	const flood = budgetBurst/2 + 5000
	for range flood {
		w.rec.Record(w.event(lvlFull, 3, pUDP, aBlock))
	}
	admitted := len(w.rec.logs)
	if admitted != budgetBurst/2 {
		t.Fatalf("UDP admitted %d, want the burst %d", admitted, budgetBurst/2)
	}
	if d := w.rec.Stats().BudgetDenied; d != 5000 {
		t.Fatalf("denied %d", d)
	}
	// The same Endpoint's DoT and another Endpoint's UDP are untouched.
	w.rec.Record(w.event(lvlFull, 3, pDoT, aBlock))
	w.rec.Record(w.event(lvlFull, 4, pUDP, aBlock))
	if len(w.rec.logs) != admitted+2 {
		t.Fatal("the flood spent another budget")
	}
	// Every query is counted.
	total := uint64(0)
	for i := range w.rec.c.shards {
		for _, a := range w.rec.c.shards[i].acc {
			for _, c := range a.c {
				total += c
			}
		}
	}
	if total != flood+2 {
		t.Fatalf("counted %d", total)
	}
}

// take is admitLocked's way with a bucket, in one step: can, then charge.
func (b *bucket) take(t time.Time, n int64) bool {
	if !b.can(t, n) {
		return false
	}
	b.charge(n)
	return true
}

func TestBucketRefillAndDay(t *testing.T) {
	b := newBucket(10, 100, 150)
	now := t0
	if !b.take(now, 100) || b.take(now, 1) {
		t.Fatal("burst")
	}
	now = now.Add(2 * time.Second) // 20 tokens
	if !b.take(now, 20) || b.take(now, 1) {
		t.Fatal("refill")
	}
	// A step of the clock back refills nothing and breaks nothing.
	if b.take(now.Add(-time.Hour), 1) {
		t.Fatal("refilled backwards")
	}
	// The day ceiling: 120 used, 30 left, though the bucket is full again.
	now = now.Add(time.Hour)
	if !b.take(now, 30) || b.take(now, 1) {
		t.Fatalf("day ceiling at %d", b.dayUsed)
	}
	// Debt from an encoded row: tokens go negative and the next rows wait.
	b2 := newBucket(10, 100, 1_000_000)
	b2.charge(150)
	if b2.take(t0, 1) {
		t.Fatal("debt ignored")
	}
	// A new UTC day starts the count again.
	if !b.take(now.Add(24*time.Hour), 30) {
		t.Fatal("new day")
	}
}

// A late time between two newer ones must not refill the span a second time (B1-r1-6): rows
// reach a bucket out of order, and a refill per pair would let a slow upstream log at the
// queue's speed.
func TestBucketLateTimeRefillsNothing(t *testing.T) {
	b := newBucket(100, 20_000, 750_000)
	if !b.take(t0, 20_000) {
		t.Fatal("burst")
	}
	now := t0
	for range 50 {
		now = now.Add(100 * time.Millisecond)
		b.take(now, 1) // a fast query
		b.charge(1)    // the encoder, two seconds behind
	}
	// 5 seconds of hub time passed: at most 500 units came back, never the 10,000 that a
	// refill per late row would give.
	if b.tokens > 600 {
		t.Fatalf("tokens %.0f after 5 s at 100 a second", b.tokens)
	}
	// The day does not reset twice when a row from before midnight arrives after one from
	// after it.
	d := newBucket(100, 20_000, 10)
	mid := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	d.take(mid.Add(-time.Second), 6)
	d.take(mid.Add(time.Second), 3)
	d.take(mid.Add(-time.Second), 1) // late, from the old day
	if d.take(mid.Add(2*time.Second), 7) {
		t.Fatalf("the day count was forgiven: %d", d.dayUsed)
	}
	// A real step back (past maxLag) moves the clock of the bucket without a refill, so the
	// bucket does not wait for the old time to come round.
	s := newBucket(10, 100, 1_000_000)
	s.take(t0, 100)
	s.take(t0.Add(-time.Hour), 1)
	if s.tokens != 0 {
		t.Fatalf("a step back refilled %v", s.tokens)
	}
	if !s.take(t0.Add(-time.Hour+2*time.Second), 20) {
		t.Fatal("the bucket stayed stuck behind the old time after a step back")
	}
}

// A full queue drops the row and counts it, while the counter keeps the query (R37). Ten
// Endpoints with no account named are ten accounts, so it is the queue that is full and not
// the share of one.
func TestFullQueueDropsRowsNotCounts(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.QueueCap = 3 })
	for i := range 10 {
		w.rec.Record(w.event(lvlFull, byte(3+i), pDoT, aBlock))
	}
	if s := w.rec.Stats(); s.QueueDropped != 7 {
		t.Fatalf("%+v", s)
	}
	stop := w.run()
	stop()
	got := w.read()
	if n := sumCounters(got.counters, func(*telemetryv1.Counter) bool { return true }); n != 10 || len(got.logs) != 3 {
		t.Fatalf("counted %d, rows %d", n, len(got.logs))
	}
}

// A batch is cut at a new UTC day, because the hub judges every row's time against the
// day of the first one.
func TestBatchCutsAtUTCDay(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.BatchEvery = time.Hour })
	w.clk.set(time.Date(2026, 12, 3, 23, 59, 58, 0, time.UTC))
	stop := w.run()
	w.rec.Record(w.event(lvlFull, 3, pDoT, aBlock))
	w.clk.add(4 * time.Second)
	w.rec.Record(w.event(lvlFull, 3, pDoT, aBlock))
	waitFor(t, func() bool { return len(w.rec.logs) == 0 })
	stop()
	got := w.read()
	nlog := 0
	for _, f := range got.files {
		if len(f) > 3 && f[:3] == "log" {
			nlog++
		}
	}
	if nlog != 2 || len(got.logs) != 2 {
		t.Fatalf("%d files, %d rows", nlog, len(got.logs))
	}
}

// The chain is cut at the last whole name inside the byte bound, and at 33 names.
func TestChainIsCutAtWholeNames(t *testing.T) {
	w := newWorld(t, nil)
	stop := w.run()
	e := w.event(lvlFull, 3, pDoT, aBlock)
	long := names.MustString("a" + string(bytes.Repeat([]byte("b"), 59)) + "." + string(bytes.Repeat([]byte("c"), 60)) + "." + string(bytes.Repeat([]byte("d"), 60)) + ".example.com")
	for range 40 {
		e.Chain = append(e.Chain, append([]byte(nil), long.Wire()...))
	}
	w.rec.Record(e)
	e2 := w.event(lvlFull, 3, pDoT, aBlock)
	for range 40 {
		e2.Chain = append(e2.Chain, qname("a.example"))
	}
	w.rec.Record(e2)
	stop()
	got := w.read()
	if len(got.logs) != 2 {
		t.Fatalf("%d rows", len(got.logs))
	}
	for _, row := range got.logs {
		total := 0
		for _, c := range row.CnameChain {
			total += len(c)
		}
		if total > wire.MaxLogChainBytes || len(row.CnameChain) > wire.MaxCNAMEChain || len(row.CnameChain) == 0 {
			t.Fatalf("chain of %d names, %d bytes", len(row.CnameChain), total)
		}
	}
}

type fakeGeo struct{}

func (fakeGeo) Country(a netip.Addr) [2]byte {
	if a == netip.MustParseAddr("192.0.2.9") {
		return [2]byte{'i', 'r'}
	}
	return [2]byte{'d', 'e'}
}
func (fakeGeo) ASN(a netip.Addr) uint32 { return uint32(a.As4()[3]) + 100 }

func TestGeoAndAnswerAddress(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.Geo = fakeGeo{} })
	stop := w.run()
	e := w.event(lvlFull, 3, pDoT, aBlock)
	e.AnswerAddr = netip.MustParseAddr("198.51.100.4")
	w.rec.Record(e)
	stop()
	row := w.read().logs[0]
	if row.SourceCountry != "IR" || row.SourceAsn != 109 || row.AnswerCountry != "DE" || row.Asn != 104 {
		t.Fatalf("%v", row)
	}
}

// The window is 5 minutes; once more than 6 counter files wait it is 30 minutes from the
// next half hour on, and it goes back when the spool has drained (4.3).
func TestWindowLengthFollowsTheSpool(t *testing.T) {
	waiting := atomic.Int64{}
	w := newWorld(t, func(c *Config) { c.CountFiles = func() int { return int(waiting.Load()) } })
	stop := w.run()
	defer stop()
	time.Sleep(50 * time.Millisecond) // the window loop reads the clock when it starts
	count := func(id byte) { w.rec.Record(w.event(lvlSome, id, pDoT, aBlock)) }
	files := func() []string {
		var out []string
		for _, f := range w.read().files {
			if len(f) > 3 && f[:3] == "cnt" {
				out = append(out, f)
			}
		}
		return out
	}
	// 12:00:10 -> the 12:00 window ends at 12:05.
	count(1)
	w.clk.set(t0.Add(5*time.Minute + time.Second))
	waitFor(t, func() bool { return len(files()) == 1 })
	if f := files()[0]; f[:22] != "cnt/"+fmt.Sprintf("%013d-0300", t0.Unix()) {
		t.Fatalf("name %s", f)
	}
	// Seven files wait at 12:30: the window that starts there is 30 minutes.
	waiting.Store(7)
	count(1)
	w.clk.set(t0.Add(30*time.Minute + time.Second))
	waitFor(t, func() bool { return len(files()) == 2 })
	count(2)
	w.clk.set(t0.Add(30*time.Minute + 6*time.Minute))
	time.Sleep(100 * time.Millisecond)
	if len(files()) != 2 {
		t.Fatalf("the long window ended after 5 minutes: %v", files())
	}
	w.clk.set(t0.Add(60*time.Minute + time.Second))
	waitFor(t, func() bool { return len(files()) == 3 })
	fs := files()
	if fs[2][18:22] != "1800" {
		t.Fatalf("%v", fs)
	}
	// The spool is drained at 13:00 so the next window is 5 minutes again.
	waiting.Store(0)
	count(3)
	w.clk.set(t0.Add(90*time.Minute + time.Second))
	waitFor(t, func() bool { return len(files()) == 4 })
	count(4)
	w.clk.set(t0.Add(95*time.Minute + 2*time.Second))
	waitFor(t, func() bool { return len(files()) == 5 })
}

func epIDb(b byte) []byte { id := epID(b); return id[:] }

// A step of hub time back ends the window in progress at once (B1-r1-1). The recorder starts
// on a node clock two hours ahead (the agent's offset is not there yet), then the offset
// arrives. The counts must go out under a bucket the hub accepts, not wait two hours under a
// future one.
func TestHubTimeStepBackEndsTheWindow(t *testing.T) {
	w := newWorld(t, nil)
	w.clk.set(t0.Add(2*time.Hour + 10*time.Second))
	stop := w.run()
	defer stop()
	time.Sleep(50 * time.Millisecond)
	w.rec.Record(w.event(lvlSome, 1, pDoT, aBlock))
	w.clk.set(t0.Add(10 * time.Second))
	var name string
	waitFor(t, func() bool {
		for _, f := range w.read().files {
			if len(f) > 3 && f[:3] == "cnt" {
				name = f
				return true
			}
		}
		return false
	})
	if want := fmt.Sprintf("cnt/%013d-0300", t0.Unix()); name[:len(want)] != want {
		t.Fatalf("%s, want a bucket of %s", name, want)
	}
	if got := w.read().counters; len(got) != 1 {
		t.Fatalf("%d counters", len(got))
	}
}

// The hub rotates the spool key while both loops seal (B1-r1-5). A Sealer that one loop closes
// at the rotation must never be the one the other loop is about to use, so no seal may fail.
func TestKeyRotationWhileSealing(t *testing.T) {
	w := newWorld(t, nil)
	k2, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pubs := [2][]byte{*w.pub.Load(), k2.PublicKey().Bytes()}
	var stopRot atomic.Bool
	rotated := make(chan struct{})
	go func() {
		defer close(rotated)
		for i := 0; !stopRot.Load(); i++ {
			p := pubs[i%2]
			w.pub.Store(&p)
			time.Sleep(50 * time.Microsecond)
		}
	}()
	logRow := func() *telemetryv1.LogRow {
		l := &logEvent{}
		l.fill(w.event(lvlFull, 1, pDoT, aBlock))
		return w.rec.row(l)
	}
	errs := make(chan error, 2)
	var done atomic.Int32
	seal := func(f func() error) {
		for i := 0; i < 300; i++ {
			if err := f(); err != nil {
				errs <- err
				break
			}
		}
		done.Add(1)
	}
	go seal(func() error { _, err := w.rec.sealLogs(1, []*telemetryv1.LogRow{logRow()}); return err })
	go seal(func() error {
		_, err := w.rec.sealCounters(2, t0.Unix(), 300, &telemetryv1.CounterRows{Counters: []*telemetryv1.Counter{{EndpointId: epIDb(1), Protocol: pDoT, Action: commonv1.Action_ACTION_BLOCK, Count: 1}}})
		return err
	})
	waitFor(t, func() bool { return done.Load() == 2 })
	stopRot.Store(true)
	<-rotated
	select {
	case err := <-errs:
		t.Fatalf("a seal failed during a rotation: %v", err)
	default:
	}
}

// A queued event holds only the chain names the row keeps (B1-r1-8), not the 33 names of 255
// bytes that a hostile zone could chain: the queue's memory is bounded by the row's own limit.
func TestQueuedEventCopiesOnlyTheKeptChain(t *testing.T) {
	w := newWorld(t, nil)
	e := w.event(lvlFull, 3, pDoT, aBlock)
	long := names.MustString("a" + string(bytes.Repeat([]byte("b"), 59)) + "." + string(bytes.Repeat([]byte("c"), 60)) + "." + string(bytes.Repeat([]byte("d"), 60)) + ".example.com")
	for range 33 {
		e.Chain = append(e.Chain, append([]byte(nil), long.Wire()...))
	}
	l := &logEvent{}
	l.fill(e)
	held := 0
	for _, n := range l.chain {
		held += len(n)
	}
	if held > wire.MaxLogChainBytes || len(l.cbuf) > wire.MaxLogChainBytes {
		t.Fatalf("the queue holds %d bytes of chain in %d names", len(l.cbuf), len(l.chain))
	}
	if len(l.chain) == 0 || len(w.rec.row(l).CnameChain) != len(l.chain) {
		t.Fatalf("the row keeps %d of %d names", len(w.rec.row(l).CnameChain), len(l.chain))
	}
}

// A step of hub time back across midnight must not lower the day number (B1-r2-1): the count
// stays, and the next midnight does not reset it.
func TestStepBackAcrossMidnightKeepsTheDayCount(t *testing.T) {
	mid := time.Date(2026, 12, 4, 0, 0, 0, 0, time.UTC)
	d := newBucket(100, 20_000, 10)
	d.take(mid.Add(3*time.Minute), 7)
	d.take(mid.Add(-10*time.Minute), 1) // the agent corrected hub time back past maxLag
	if d.take(mid.Add(time.Second), 3) {
		t.Fatalf("the day count was forgiven at the second midnight: %d", d.dayUsed)
	}
}

// charge belongs to the encoder, which is behind: it deducts and moves nothing, so a drain of
// the queue after a step of hub time cannot refill the bucket again and again (B1-r2-3).
func TestChargeNeverMovesTheClock(t *testing.T) {
	b := newBucket(100, 20_000, 750_000)
	b.take(t0, 20_000)
	b.take(t0.Add(-time.Hour), 1) // a step back: the clock moves, with no refill
	last, day := b.last, b.day
	for range 100 {
		b.charge(1)
		b.take(t0.Add(-time.Hour), 1) // the same instant: no time has passed
	}
	if b.last != last || b.day != day {
		t.Fatal("charge moved the clock of the bucket")
	}
	if b.tokens > 0 {
		t.Fatalf("tokens %.0f after charges with no time passing", b.tokens)
	}
}
