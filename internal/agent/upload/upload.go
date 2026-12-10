// Package upload sends the node's counters, activity and analytics spool files to the hub on
// the agent's upload connection (SC 8a.11 L10, p4-nodes 5.4, SC 5.2a Counters, p5-analytics 4.5).
//
// The upload streams share one gRPC connection that is neither the Control
// connection nor the transfer connection, so a slow or stalled upload holds no
// Heartbeat back and a transfer cannot starve an upload. Both are best effort:
// free counters are re-sent until acknowledged or dropped (telem.FreeCounters),
// activity is re-queued when a send fails, and neither is spooled to disk. The analytics
// files are the exception: dns writes them, internal/agent/spooler keeps them, and a file
// is deleted only on a durable Ack.
package upload

import (
	"context"
	"sync"
	"sync/atomic"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/spooler"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/telem"
)

// Conn is the upload connection.
type Conn interface {
	Client() hubv1.NodeHubClient
	Reset()
}

// Config is what an Uploader needs.
type Config struct {
	Conn     Conn
	Counters *telem.FreeCounters
	Activity *telem.Activity
	// Spool holds the analytics files of dns. Nil is a node with no analytics spool.
	Spool *spooler.Spool

	// CountersPoll is how often the counters queue and the spool are looked at (250 ms).
	CountersPoll time.Duration
	// ActivityEvery is the activity period (60 s).
	ActivityEvery time.Duration
	// AckWait is how long an activity batch waits for its Ack (10 s).
	AckWait time.Duration
	// SendTimeout is how long one Send may take (20 s, as on the Control stream).
	SendTimeout time.Duration
	// BackoffMin and BackoffMax bound the wait after a broken stream.
	BackoffMin, BackoffMax time.Duration
}

// Uploader runs the two upload streams.
type Uploader struct{ cfg Config }

// New returns an Uploader.
func New(cfg Config) *Uploader {
	if cfg.CountersPoll == 0 {
		cfg.CountersPoll = 250 * time.Millisecond
	}
	if cfg.ActivityEvery == 0 {
		cfg.ActivityEvery = telem.ActivityEvery
	}
	if cfg.AckWait == 0 {
		cfg.AckWait = 10 * time.Second
	}
	if cfg.SendTimeout == 0 {
		cfg.SendTimeout = 20 * time.Second
	}
	if cfg.BackoffMin == 0 {
		cfg.BackoffMin = time.Second
	}
	if cfg.BackoffMax == 0 {
		cfg.BackoffMax = 30 * time.Second
	}
	return &Uploader{cfg: cfg}
}

// Run runs both streams until ctx ends.
func (u *Uploader) Run(ctx context.Context) {
	var wg sync.WaitGroup
	if u.cfg.Counters != nil || u.cfg.Spool != nil {
		wg.Add(1)
		go func() { defer wg.Done(); u.loop(ctx, u.counters) }()
	}
	if u.cfg.Activity != nil {
		wg.Add(1)
		go func() { defer wg.Done(); u.loop(ctx, u.activity) }()
	}
	if u.cfg.Spool != nil {
		wg.Add(2)
		go func() { defer wg.Done(); u.cfg.Spool.Run(ctx.Done()) }()
		go func() { defer wg.Done(); u.loop(ctx, u.logs) }()
	}
	wg.Wait()
}

// loop runs one stream function again after it fails, with backoff, and
// replaces the upload connection when a stream broke.
func (u *Uploader) loop(ctx context.Context, f func(context.Context) error) {
	backoff := u.cfg.BackoffMin
	for ctx.Err() == nil {
		began := time.Now()
		err := f(ctx)
		if ctx.Err() != nil {
			return
		}
		if err != nil && time.Since(began) < 5*time.Second {
			if backoff *= 2; backoff > u.cfg.BackoffMax {
				backoff = u.cfg.BackoffMax
			}
		} else {
			backoff = u.cfg.BackoffMin
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}

// maxUnacked is how many spool files may wait for their Ack on one stream (p5-analytics 4.5).
const maxUnacked = 8

// counters keeps one UploadCounters stream. It carries two things on one pace of at most
// one batch every 2 s: the free batches of P4, first, one at a time with the same batch_id
// again until acknowledged, and the sealed or lost counter files of the spool.
func (u *Uploader) counters(ctx context.Context) error {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	st, err := u.cfg.Conn.Client().UploadCounters(sctx)
	if err != nil {
		return err
	}
	if u.cfg.Counters != nil {
		u.cfg.Counters.Reset()
	}
	if u.cfg.Spool != nil {
		u.cfg.Spool.Reset(spooler.KindCnt)
	}
	acks := make(chan error, 1)
	go func() {
		for {
			a, err := st.Recv()
			if err != nil {
				acks <- err
				return
			}
			// An Ack that fails its contract is not one a node can act on: it is ignored, and
			// the batch it names is sent again like any unacknowledged one.
			if wire.ValidateAck(a) != nil {
				continue
			}
			if u.cfg.Spool != nil && u.cfg.Spool.Ack(a) {
				continue
			}
			if u.cfg.Counters != nil {
				u.cfg.Counters.Ack(a.BatchId, a.Durable)
			}
		}
	}()
	t := time.NewTicker(u.cfg.CountersPoll)
	defer t.Stop()
	// The free queue paces itself on its own clock (FreeCounters.Next); a file is paced here,
	// and the two keep the 2 s gap between them by the wall clock of their last sends.
	var lastFree, lastFile time.Time
	spaced := func(t time.Time) bool { return t.IsZero() || time.Since(t) >= telem.MinGap }
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-acks:
			return err
		case <-t.C:
			var b *telemetryv1.CountersBatch
			if u.cfg.Counters != nil && spaced(lastFile) {
				if b = u.cfg.Counters.Next(); b != nil {
					lastFree = time.Now()
				}
			}
			if b == nil && u.cfg.Spool != nil && spaced(lastFree) && spaced(lastFile) && u.cfg.Spool.InFlight(spooler.KindCnt) < maxUnacked {
				if it := u.cfg.Spool.TakeCounter(); it != nil {
					b, lastFile = it.Cnt, time.Now()
				}
			}
			if b == nil {
				continue
			}
			if err := u.send(cancel, func() error { return st.Send(b) }); err != nil {
				return err
			}
		}
	}
}

// logs keeps one UploadLogs stream with at most 8 files unacknowledged. A file is deleted
// on a durable Ack, moved aside on INVALID, and waits 60 s on FULL and 5 s on RATE (the
// spool decides); a stream error leaves every file where it is, and the next stream sends
// them again under the same batch ids.
func (u *Uploader) logs(ctx context.Context) error {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	st, err := u.cfg.Conn.Client().UploadLogs(sctx)
	if err != nil {
		return err
	}
	u.cfg.Spool.Reset(spooler.KindLog)
	acks := make(chan error, 1)
	go func() {
		for {
			a, err := st.Recv()
			if err != nil {
				acks <- err
				return
			}
			if wire.ValidateAck(a) != nil {
				continue
			}
			u.cfg.Spool.Ack(a)
		}
	}()
	t := time.NewTicker(u.cfg.CountersPoll)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-acks:
			return err
		case <-t.C:
		}
		room := maxUnacked - u.cfg.Spool.InFlight(spooler.KindLog)
		if room <= 0 {
			continue
		}
		for _, it := range u.cfg.Spool.TakeLogs(room) {
			if err := u.send(cancel, func() error { return st.Send(it.Log) }); err != nil {
				return err
			}
		}
	}
}

// activity sends one batch each period on a ReportActivity stream and waits for
// its Ack. A batch that gets no Ack, or whose send failed, goes back into the
// aggregator.
func (u *Uploader) activity(ctx context.Context) error {
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	st, err := u.cfg.Conn.Client().ReportActivity(sctx)
	if err != nil {
		return err
	}
	acks := make(chan *telemetryv1.Ack, 4)
	rerr := make(chan error, 1)
	go func() {
		for {
			a, err := st.Recv()
			if err != nil {
				rerr <- err
				return
			}
			select {
			case acks <- a:
			default:
			}
		}
	}()
	t := time.NewTicker(u.cfg.ActivityEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-rerr:
			return err
		case <-t.C:
		}
		// Flush may wait behind an Apply (it reads the applied state), so it runs
		// here and nowhere that Control or dns waits on.
		// One batch a period: a window larger than one batch goes out over several
		// periods, which the hub's own pace of one batch per 30 s allows.
		if b := u.cfg.Activity.Flush(); b != nil {
			if err := u.send(cancel, func() error { return st.Send(b) }); err != nil {
				u.cfg.Activity.Requeue(b)
				return err
			}
			if !u.waitAck(ctx, b.BatchId, acks, rerr) {
				u.cfg.Activity.Requeue(b)
				u.cfg.Conn.Reset()
				return context.DeadlineExceeded
			}
		}
	}
}

func (u *Uploader) waitAck(ctx context.Context, id uint64, acks chan *telemetryv1.Ack, rerr chan error) bool {
	timer := time.NewTimer(u.cfg.AckWait)
	defer timer.Stop()
	for {
		select {
		case a := <-acks:
			if a.BatchId == id && a.Durable {
				return true
			}
		case <-timer.C:
			return false
		case <-rerr:
			return false
		case <-ctx.Done():
			return true
		}
	}
}

// send runs one Send under SendTimeout. A hub that keeps answering HTTP/2 pings but
// stops reading the stream (its flow-control window full) blocks Send for good, and
// keepalive does not see it, so a Send that has not finished in time cancels the
// stream and replaces the connection, as the Control stream does. Without this the
// goroutine would sit here until the process ended and its queue would only grow.
func (u *Uploader) send(cancel context.CancelFunc, f func() error) error {
	var fired atomic.Bool
	t := time.AfterFunc(u.cfg.SendTimeout, func() { fired.Store(true); cancel() })
	err := f()
	t.Stop()
	if fired.Load() {
		u.cfg.Conn.Reset()
		if err == nil {
			err = context.DeadlineExceeded
		}
	}
	return err
}
