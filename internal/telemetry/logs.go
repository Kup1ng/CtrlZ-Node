package telemetry

import (
	"errors"
	"time"

	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/spool"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns"
)

// Batch cuts (p5-analytics 4.4, D31): 10,000 rows, 1 MiB of encoded rows, 5 seconds, or a
// row of another UTC day, since the hub judges every row's time against the UTC day of the
// batch's first.
const (
	batchRows  = 10_000
	batchBytes = 1 << 20
)

// logEvent is a Full query as the queue holds it: a copy of what the handler's Event points
// at, because the handler reuses the Event as soon as Record returns.
type logEvent struct {
	e     dns.Event
	qname []byte
	chain [][]byte
	cbuf  []byte
	rest  bool // its place in the queue is counted in the shared count of its account shard
}

// keptChain is how many names of a chain a row holds: the first 33, cut at the last whole name
// inside MaxLogChainBytes. The queue copies no more than that, so an event in it is bounded by
// the row's own limit and not by the 33 names of 255 bytes that a hostile zone could chain.
func keptChain(chain [][]byte) int {
	total := 0
	for i, n := range chain {
		if i >= wire.MaxCNAMEChain || total+len(n) > wire.MaxLogChainBytes {
			return i
		}
		total += len(n)
	}
	return len(chain)
}

func (l *logEvent) fill(e *dns.Event) {
	qn, chain, cbuf := l.qname[:0], l.chain[:0], l.cbuf[:0]
	l.e = *e
	qn = append(qn, e.QName...)
	kept := e.Chain[:keptChain(e.Chain)]
	// One backing array for the chain, so the copy is a single allocation that the pool keeps.
	for _, n := range kept {
		cbuf = append(cbuf, n...)
	}
	off := 0
	for _, n := range kept {
		chain = append(chain, cbuf[off:off+len(n):off+len(n)])
		off += len(n)
	}
	l.qname, l.chain, l.cbuf = qn, chain, cbuf
	l.e.QName, l.e.Chain = qn, chain
}

// asciiUpper is a two-letter country code in upper case, or "" for anything else.
func country(c [2]byte) string {
	for _, b := range c {
		if !(b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z') {
			return ""
		}
	}
	out := [2]byte{c[0] &^ 0x20, c[1] &^ 0x20}
	return string(out[:])
}

// row builds the LogRow of an event. The recorder holds no label, rid, token, comment or
// path to put in it (p5-analytics 4.2). A row that the contract would refuse is not
// returned, so a defect here costs a row and not the batch.
func (r *Recorder) row(l *logEvent) *telemetryv1.LogRow {
	e := &l.e
	row := &telemetryv1.LogRow{
		Ts: e.At.Unix(), EndpointId: append([]byte(nil), e.Endpoint[:]...),
		ClientId: idBytes(e.Client), ProfileId: idBytes(e.ProfileIDs[0]), Profile2Id: idBytes(e.ProfileIDs[1]),
		ScheduleWindowId: idBytes(e.Window),
		QnameWire:        append([]byte(nil), e.QName...), Qtype: uint32(e.QType), Rcode: uint32(e.RCode),
		Action: commonv1.Action(e.Action), DecisionStage: commonv1.Stage(e.Stage),
		DecisionRef: []byte(wire.FormatDecisionRef(e.Ref)),
		Location:    uint32(e.Location), Protocol: e.Protocol,
		SourceIp:  e.Source.AsSlice(),
		ConfigSeq: e.ConfigSeq, CatalogVersion: e.CatalogVersion,
		TrafficCat: uint32(e.TrafficCat), LatencyUs: latencyUs(e.Latency),
	}
	if g := r.cfg.Geo; g != nil {
		if e.Source.IsValid() {
			row.SourceCountry, row.SourceAsn = country(g.Country(e.Source)), g.ASN(e.Source)
		}
		if e.AnswerAddr.IsValid() {
			row.AnswerCountry, row.Asn = country(g.Country(e.AnswerAddr)), g.ASN(e.AnswerAddr)
		}
	}
	for _, n := range e.Chain[:keptChain(e.Chain)] {
		row.CnameChain = append(row.CnameChain, append([]byte(nil), n...))
	}
	return row
}

func latencyUs(d time.Duration) uint32 {
	us := d.Microseconds()
	switch {
	case us < 0:
		return 0
	case us > 1<<32-1:
		return 1<<32 - 1
	}
	return uint32(us)
}

// logLoop turns queued events into rows and rows into sealed files. It is the one goroutine
// that cuts batches.
func (r *Recorder) logLoop(done <-chan struct{}) {
	var (
		rows    []*telemetryv1.LogRow
		bytesIn int
		firstAt time.Time // hub time of the batch's first row's ts day
		since   time.Time // node time the batch was started, for the 5 s cut
	)
	cut := func() {
		if len(rows) > 0 {
			r.writeLogBatch(rows)
		}
		rows, bytesIn = nil, 0
	}
	t := time.NewTicker(r.cfg.Tick)
	defer t.Stop()
	add := func(l *logEvent) {
		defer r.evPool.Put(l)
		// The row has left the queue, whatever becomes of it.
		r.leftQueue(l)
		row := r.row(l)
		// The contract's own check, so the hub never has to refuse this row.
		if wire.ValidateLogRow(row, l.e.At.Unix()+1) != nil {
			r.badRows.Add(1)
			return
		}
		size := proto.Size(row)
		if size > spool.MaxLogRowBytes {
			r.badRows.Add(1)
			return
		}
		// The rest of the cost beyond the 1 that Record took (the budget counts bytes too).
		r.chargeRest(&l.e, int64(wire.LogRowCost(row))-1)
		if len(rows) > 0 && row.Ts/86400 != firstAt.Unix()/86400 {
			cut()
		}
		if len(rows) == 0 {
			firstAt, since = time.Unix(row.Ts, 0), time.Now()
		}
		rows = append(rows, row)
		bytesIn += size
		if len(rows) >= batchRows || bytesIn >= batchBytes {
			cut()
		}
	}
	for {
		select {
		case <-done:
			// Everything that was queued before the end goes out; the queue is not fed any more
			// once dns stops, and what arrives later is dropped with the process.
			for {
				select {
				case l := <-r.logs:
					add(l)
				default:
					cut()
					return
				}
			}
		case l := <-r.logs:
			add(l)
		case <-t.C:
			if len(rows) > 0 && time.Since(since) >= r.cfg.BatchEvery {
				cut()
			}
		}
	}
}

// writeLogBatch seals rows and writes the file. A row that cannot be sealed or written is
// dropped and counted: the counters, which never wait on a disk, keep the exact total.
func (r *Recorder) writeLogBatch(rows []*telemetryv1.LogRow) {
	if !r.hasKey() {
		r.noKeyRows.Add(uint64(len(rows)))
		return
	}
	now := r.cfg.HubNow()
	if !r.disk.roomFor(false, now) {
		r.diskRows.Add(uint64(len(rows)))
		return
	}
	id := r.cfg.NewID()
	b, err := r.sealLogs(id, rows)
	if err != nil {
		// Too large for one batch: cut it in half and seal the halves. A single row is never
		// over the bound (the loop checks), so the recursion ends.
		if errors.Is(err, spool.ErrTooLarge) && len(rows) > 1 {
			r.writeLogBatch(rows[:len(rows)/2])
			r.writeLogBatch(rows[len(rows)/2:])
			return
		}
		r.diskRows.Add(uint64(len(rows)))
		return
	}
	data, err := proto.Marshal(b)
	if err != nil {
		r.diskRows.Add(uint64(len(rows)))
		return
	}
	if err := writeSpoolFile(r.dirOf(DirLog), logName(now.UnixMilli(), id, len(rows)), data); err != nil {
		r.diskRows.Add(uint64(len(rows)))
	}
}
