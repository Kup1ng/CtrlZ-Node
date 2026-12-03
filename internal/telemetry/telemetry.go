// Package telemetry is the node's analytics recorder (p5-analytics 4): it counts what the
// query path tells it, builds log rows for the Endpoints at Full, seals both to the hub's
// spool key and writes them to the spool directories, where the agent finds them and sends
// them. It deletes nothing and sends nothing; the agent does both, after a durable Ack.
//
// What is recorded depends on the Endpoint's analytics level and is decided before this
// package is called (dns.Handler). Nothing is ever written in clear: without a spool key
// rows are dropped and counted, and a counter window becomes a marker that says it is lost.
// The activity heartbeat is not here; it is sent at every level and never carries a name.
package telemetry

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/spool"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns"
)

// Config is what a Recorder needs.
type Config struct {
	// Dir is /var/lib/ctrlz/spool; its log and cnt directories must exist.
	Dir string
	// PublicKey gives the hub's spool public key from the NodeConfig in force, or nil.
	PublicKey func() []byte
	// Geo gives the country and ASN of the source and of the answer. Nil means none.
	Geo sharedpolicy.GeoView
	// HubNow is hub time: the node's clock plus the agent's offset.
	HubNow func() time.Time
	// Free reports free and total bytes of the filesystem of a directory. Nil is statfs; a
	// test replaces it.
	Free func(dir string) (free, total uint64, err error)
	// NewID makes batch ids. Nil is 64 random bits, never 0.
	NewID func() uint64
	// QueueCap is the capacity of the log queue. Zero is 8192 for each CPU.
	QueueCap int
	// Tick is how often the window and the batch are looked at. Zero is 250 ms.
	Tick time.Duration
	// BatchEvery is the most a row waits for its batch. Zero is 5 s.
	BatchEvery time.Duration
	// CountFiles counts the counters files that wait in the spool, for the length of the
	// next window. Nil lists the directory.
	CountFiles func() int
}

// Stats are the Recorder's own counts since it started. They hold no name.
type Stats struct {
	QueueDropped uint64 // rows dropped because the log queue was full
	BudgetDenied uint64 // rows not queued because the Endpoint's budget was spent (still counted)
	NoKeyRows    uint64 // rows dropped for want of a spool key
	DiskRows     uint64 // rows dropped because the disk had no room or the write failed
	BadRows      uint64 // rows that fail the contract and so were never sent
	LostWindows  uint64 // counter windows written as lost markers
	WaitingLost  int    // lost windows that wait in memory for room on the disk
}

// Recorder implements dns.Recorder.
type Recorder struct {
	cfg  Config
	c    *counters
	disk *spoolDisk
	logs chan *logEvent

	sealMu  sync.Mutex
	sealKey string
	sealer  *spool.Sealer

	lostMu  sync.Mutex
	waiting []lostWindow

	queueDropped, budgetDenied, noKeyRows, diskRows, badRows, lostWindows atomic.Uint64

	evPool sync.Pool
}

type lostWindow struct {
	start  int64
	window uint32
}

// New returns a Recorder. It does not start anything: Run does.
func New(cfg Config) (*Recorder, error) {
	if cfg.Dir == "" || cfg.PublicKey == nil || cfg.HubNow == nil {
		return nil, errors.New("telemetry: Dir, PublicKey and HubNow are required")
	}
	if err := ensureDirs(cfg.Dir); err != nil {
		return nil, err
	}
	if cfg.Free == nil {
		cfg.Free = diskFree
	}
	if cfg.NewID == nil {
		cfg.NewID = randomID
	}
	if cfg.QueueCap <= 0 {
		cfg.QueueCap = 8192 * runtime.GOMAXPROCS(0)
	}
	if cfg.Tick <= 0 {
		cfg.Tick = 250 * time.Millisecond
	}
	if cfg.BatchEvery <= 0 {
		cfg.BatchEvery = 5 * time.Second
	}
	r := &Recorder{cfg: cfg, c: newCounters(), logs: make(chan *logEvent, cfg.QueueCap)}
	r.disk = &spoolDisk{dir: cfg.Dir, free: cfg.Free}
	r.evPool.New = func() any { return new(logEvent) }
	if cfg.CountFiles == nil {
		r.cfg.CountFiles = func() int { return countFiles(filepath.Join(cfg.Dir, DirCnt)) }
	}
	return r, nil
}

func randomID() uint64 {
	for {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			panic("telemetry: no system randomness") // the node cannot run without it
		}
		if id := binary.BigEndian.Uint64(b[:]); id != 0 {
			return id
		}
	}
}

// Stats returns the counts since start.
func (r *Recorder) Stats() Stats {
	r.lostMu.Lock()
	w := len(r.waiting)
	r.lostMu.Unlock()
	return Stats{
		QueueDropped: r.queueDropped.Load(), BudgetDenied: r.budgetDenied.Load(), NoKeyRows: r.noKeyRows.Load(),
		DiskRows: r.diskRows.Load(), BadRows: r.badRows.Load(), LostWindows: r.lostWindows.Load(), WaitingLost: w,
	}
}

// Record takes one query. It never blocks and never fails: the answer is already built.
//
// The order is the contract's (p5-analytics 4.3): None and Do Not Log return at once, Some
// and Full go to the counters, and Full also takes from the budget and goes to the log queue.
// A flood therefore costs rows and never a count.
func (r *Recorder) Record(e *dns.Event) {
	if e.Level < commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME {
		return
	}
	if e.Refusal != telemetryv1.RefusalReason_REFUSAL_REASON_UNSPECIFIED {
		r.countRefusal(e)
		return
	}
	// Do Not Log is read before the first counter: a query that matched a rule with the
	// flag leaves no trace at any level (T-187).
	if e.Flags&sharedpolicy.FlagDoNotLog != 0 {
		return
	}
	if e.Action < sharedpolicy.ActionBlock || e.Action > sharedpolicy.ActionRedirect {
		r.badRows.Add(1) // an action the contract has no count for would void the whole window's file
		return
	}
	act := commonv1.Action(e.Action)
	ck := counterKey{client: e.Client, p1: e.ProfileIDs[0], p2: e.ProfileIDs[1], proto: e.Protocol, action: act}
	gk := categoryKey{p1: e.ProfileIDs[0], p2: e.ProfileIDs[1], action: act, cat: e.TrafficCat}

	s := r.c.shardOf(e.Endpoint)
	s.mu.Lock()
	r.c.countLocked(s, e.Endpoint, ck, gk, true)
	admitted := false
	if e.Level == commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL {
		b := s.bud[e.Endpoint]
		if b == nil {
			b = newLogBudget()
			s.bud[e.Endpoint] = b
		}
		admitted = b.of(e.Protocol == commonv1.Protocol_PROTOCOL_UDP).take(e.At, 1)
	}
	s.mu.Unlock()
	if e.Level != commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL {
		return
	}
	if !admitted {
		r.budgetDenied.Add(1)
		return
	}
	le := r.evPool.Get().(*logEvent)
	le.fill(e)
	select {
	case r.logs <- le:
	default:
		r.queueDropped.Add(1)
		r.evPool.Put(le)
	}
}

func (r *Recorder) countRefusal(e *dns.Event) {
	ck := counterKey{proto: e.Protocol, refusal: e.Refusal}
	s := r.c.shardOf(e.Endpoint)
	s.mu.Lock()
	r.c.countLocked(s, e.Endpoint, ck, categoryKey{}, false)
	s.mu.Unlock()
}

// chargeRest takes the part of a row's cost beyond the 1 that Record took.
func (r *Recorder) chargeRest(ep [16]byte, udp bool, at time.Time, extra int64) {
	if extra <= 0 {
		return
	}
	s := r.c.shardOf(ep)
	s.mu.Lock()
	if b := s.bud[ep]; b != nil {
		b.of(udp).charge(at, extra)
	}
	s.mu.Unlock()
}

var errNoSealer = errors.New("telemetry: no usable spool key")

// sealerLocked returns the Sealer of the key in force, or nil with no usable key. A key that
// changes (the hub rotated it) gets a new Sealer. The caller holds sealMu, and keeps it for the
// seal itself: the log loop and the window loop run at once, and a rotation by one of them
// must not close the encoder that the other is about to use.
func (r *Recorder) sealerLocked() *spool.Sealer {
	key := r.cfg.PublicKey()
	if len(key) == 0 {
		return nil
	}
	if r.sealer != nil && r.sealKey == string(key) {
		return r.sealer
	}
	s, err := spool.NewSealer(key)
	if err != nil {
		return nil
	}
	if r.sealer != nil {
		_ = r.sealer.Close()
	}
	r.sealer, r.sealKey = s, string(key)
	return s
}

// hasKey says whether a usable spool key is in force, so a caller can drop rows or mark a
// window lost before it does any work.
func (r *Recorder) hasKey() bool {
	r.sealMu.Lock()
	defer r.sealMu.Unlock()
	return r.sealerLocked() != nil
}

func (r *Recorder) sealLogs(id uint64, rows []*telemetryv1.LogRow) (*telemetryv1.LogBatch, error) {
	r.sealMu.Lock()
	defer r.sealMu.Unlock()
	s := r.sealerLocked()
	if s == nil {
		return nil, errNoSealer
	}
	return s.SealLogs(id, rows)
}

func (r *Recorder) sealCounters(id uint64, start int64, window uint32, rows *telemetryv1.CounterRows) (*telemetryv1.CountersBatch, error) {
	r.sealMu.Lock()
	defer r.sealMu.Unlock()
	s := r.sealerLocked()
	if s == nil {
		return nil, errNoSealer
	}
	return s.SealCounters(id, start, window, rows)
}

// Run starts the recorder's goroutines and returns when ctx ends, after it has written the
// counters of the window in progress and the batch in progress (the SIGTERM of 4.3).
func (r *Recorder) Run(ctx context.Context) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); r.logLoop(ctx.Done()) }()
	go func() { defer wg.Done(); r.windowLoop(ctx.Done()) }()
	wg.Wait()
}

var _ dns.Recorder = (*Recorder)(nil)
