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
	// AccountDenied is the rows not queued because the day of the account on this node was
	// spent, though the Endpoint's budget had room (still counted).
	AccountDenied uint64
	// ShareDenied is the rows not queued because the account's rows already held its share of
	// the log queue (still counted).
	ShareDenied uint64
	NoKeyRows   uint64 // rows dropped for want of a spool key
	DiskRows    uint64 // rows dropped because the disk had no room or the write failed
	BadRows     uint64 // rows that fail the contract and so were never sent
	LostWindows uint64 // counter windows written as lost markers
	WaitingLost int    // lost windows that wait in memory for room on the disk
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
	accountDenied, shareDenied                                            atomic.Uint64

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
	r := &Recorder{cfg: cfg, c: newCounters(cfg.QueueCap), logs: make(chan *logEvent, cfg.QueueCap)}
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
		AccountDenied: r.accountDenied.Load(), ShareDenied: r.shareDenied.Load(),
	}
}

// Record takes one query. It never blocks and never fails: the answer is already built.
//
// The order is the contract's (p5-analytics 4.3): None and Do Not Log return at once, Some
// and Full go to the counters, and Full also takes from the Endpoint's budget and the
// account's day and goes to the log queue, of which an account holds at most a share. A
// flood therefore costs rows and never a count.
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
	var admitted, rest bool
	if e.Level == commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL {
		admitted, rest = r.admitLocked(s, e)
	}
	s.mu.Unlock()
	if !admitted {
		return
	}
	le := r.evPool.Get().(*logEvent)
	le.fill(e)
	le.rest = rest
	select {
	case r.logs <- le:
	default:
		r.queueDropped.Add(1)
		r.leftQueue(le)
		r.evPool.Put(le)
	}
}

// leftQueue gives back the account's place in the log queue. It is called once for every
// event that admitLocked let through: by logLoop when it takes it, or by Record when the
// channel had no room for it.
func (r *Recorder) leftQueue(l *logEvent) {
	r.c.accounts.release(accountKey(&l.e), l.e.Protocol == commonv1.Protocol_PROTOCOL_UDP, l.rest)
}

func (r *Recorder) countRefusal(e *dns.Event) {
	ck := counterKey{proto: e.Protocol, refusal: e.Refusal}
	s := r.c.shardOf(e.Endpoint)
	s.mu.Lock()
	r.c.countLocked(s, e.Endpoint, ck, categoryKey{}, false)
	s.mu.Unlock()
}

// admitLocked takes 1 unit for a row from the Endpoint's budget and from the day of its
// account, and a place in the log queue for that account, or nothing at all, and counts what
// refused. rest is the count the place is in (accountDays.take). The caller holds the lock of
// s, the Endpoint's shard.
func (r *Recorder) admitLocked(s *shard, e *dns.Event) (ok, rest bool) {
	b := s.bud[e.Endpoint]
	if b == nil {
		b = newLogBudget()
		s.bud[e.Endpoint] = b
	}
	udp := e.Protocol == commonv1.Protocol_PROTOCOL_UDP
	bk := b.of(udp)
	if !bk.can(e.At, 1) {
		r.budgetDenied.Add(1)
		return false, false
	}
	v, rest := r.c.accounts.take(accountKey(e), udp, e.At, 1)
	switch v {
	case accountDayFull:
		r.accountDenied.Add(1)
		return false, false
	case accountShareFull:
		r.shareDenied.Add(1)
		return false, false
	}
	bk.charge(1)
	return true, rest
}

// accountKey is what the day of an account and its share of the queue are counted under. dns
// sets Account to the Endpoint id when the record names no account; an Event that left it
// unset is judged the same way, so that such Events never share one count.
func accountKey(e *dns.Event) [16]byte {
	if e.Account == ([16]byte{}) {
		return e.Endpoint
	}
	return e.Account
}

// chargeRest takes the part of a row's cost beyond the 1 that Record took, from the budget of
// its Endpoint and from the day of its account.
func (r *Recorder) chargeRest(e *dns.Event, extra int64) {
	if extra <= 0 {
		return
	}
	udp := e.Protocol == commonv1.Protocol_PROTOCOL_UDP
	s := r.c.shardOf(e.Endpoint)
	s.mu.Lock()
	if b := s.bud[e.Endpoint]; b != nil {
		b.of(udp).charge(extra)
	}
	s.mu.Unlock()
	r.c.accounts.charge(accountKey(e), udp, extra)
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
