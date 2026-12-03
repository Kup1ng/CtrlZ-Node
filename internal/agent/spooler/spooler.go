// Package spooler is the agent's end of the analytics spool (p5-analytics 4.5). dns writes
// sealed log and counter files into two directories; this package lists them, trusts
// nothing in them, hands each one to the upload streams, deletes it on a durable Ack, moves
// it aside on a refusal, and keeps the spool inside its caps. It never opens a batch: it has
// no key, and a file is only an envelope to it.
//
// dns faces the internet, so a file here is as hostile as input gets. Every file is opened
// through an os.Root with no-follow and non-blocking flags, must be a regular file of at
// most 4 MiB, must have a name that parses and an envelope that the wire validator accepts
// and that agrees with its name; anything else goes to bad/ (at most 100 files, 7 days) and
// raises an alert.
package spooler

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"google.golang.org/protobuf/proto"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
)

// Kind is one of the two directories.
type Kind int

const (
	KindLog Kind = iota
	KindCnt
)

func (k Kind) dir() string {
	if k == KindLog {
		return "log"
	}
	return "cnt"
}

// The numbers of 4.5 (D31).
const (
	maxFileBytes   = 4 << 20
	maxLogBytes    = 20 << 30
	maxCntBytes    = 4 << 30
	maxFileAge     = 30 * 24 * time.Hour
	maxLostAge     = 35 * 24 * time.Hour
	maxBadFiles    = 100
	maxBadAge      = 7 * 24 * time.Hour
	holdFull       = 60 * time.Second
	holdRate       = 5 * time.Second
	fullAlertEvery = time.Hour

	// Per second, the pace of the log files toward the hub (4.5).
	paceFiles = 16
	paceBytes = 8 << 20
	paceRows  = 40_000

	// maxScanEntries bounds what one listing reads of a directory. dns writes there and a dns
	// that was taken over could make millions of entries; the agent lists twice a second and
	// must neither run out of memory nor spend its time there. Past it the rest is left for the
	// next scan, which has fewer: what is read and does not belong is deleted. A real spool
	// holds a few hundred files; a long outage of the hub with a trickle of small files can pass
	// the bound, and then the oldest are deleted down to nine tenths of it (see trimCount).
	maxScanEntries = 100_000
	scanChunk      = 4096

	// maxLostQueue bounds the lost windows held in memory while the disk has no room for their
	// markers, the same bound the recorder keeps for its own.
	maxLostQueue = 1500

	// hiddenAge is how long a dot file (a name dns is still making, on a filesystem with no
	// O_TMPFILE) may exist. dns writes a file in milliseconds, so what is older is the leftover
	// of a write that failed or of a dns that was killed. It is judged on the node's own clock,
	// the one the file's time was set by, and a time in the far future counts as old too, so a
	// dns that sets its own file times cannot keep a file for good.
	hiddenAge = 5 * time.Minute

	// badAlertEvery limits spool_bad_file: a hostile dns could otherwise raise it at every scan.
	badAlertEvery = time.Minute

	// markerBytes: a lost marker is about 25 bytes, and a sealed batch holds a 32-byte key and a
	// 16-byte tag at the least.
	markerBytes = 64
)

var (
	logNameRe = regexp.MustCompile(`^(\d{13})-([0-9a-f]{16})-(\d{1,5})\.lb$`)
	cntNameRe = regexp.MustCompile(`^(\d{13})-(\d{4})-([0-9a-f]{16})\.cb$`)
)

// Config is what a Spool needs.
type Config struct {
	// Dir is /var/lib/ctrlz/spool.
	Dir string
	// Now is hub time.
	Now func() time.Time
	// MaxLogBytes is spool_max_bytes of agent.conf. Zero is the smaller of 20 GiB and 20
	// percent of the filesystem.
	MaxLogBytes int64
	// MaxCntBytes bounds the counters directory; zero is 4 GiB. A test sets it small.
	MaxCntBytes int64
	// Alert receives spool_full and spool_bad_file. Nil drops them.
	Alert alert.Alerter
	// FS reports the free and total bytes of the filesystem of a directory; nil is statfs.
	FS func(dir string) (free, total uint64, err error)
}

// Item is one file, read and validated, ready to send.
type Item struct {
	Kind Kind
	Name string
	Rows int // of a log file, from its name
	Log  *telemetryv1.LogBatch
	Cnt  *telemetryv1.CountersBatch
}

// BatchID is the id the hub will name in its Ack.
func (it *Item) BatchID() uint64 {
	if it.Kind == KindLog {
		return it.Log.BatchId
	}
	return it.Cnt.BatchId
}

type entry struct {
	name string
	size int64
	ts   int64 // log: unix ms of the name; cnt: bucket_start
	rows int
	win  uint32
}

// Stats are what the Heartbeat reports (p5-analytics 3.2 item 7).
type Stats struct {
	Bytes       uint64 // the bytes of both spool directories
	DroppedRows uint64 // the rows of log files deleted unsent since the agent started
	Files       [2]int
}

// Spool is the agent's view of the spool directories.
type Spool struct {
	cfg  Config
	root *os.Root

	mu       sync.Mutex
	pending  [2][]entry
	gone     [2]map[string]bool
	inflight map[uint64]*flight
	hold     [2]time.Time
	bytes    [2]int64
	fullAt   time.Time
	pace     struct {
		sec                int64
		files, bytes, rows int64
	}
	// scanLimit is maxScanEntries; mark is writeMarker. Both are fields so that a test can
	// make a listing small and a write fail.
	scanLimit int
	mark      func(start int64, window uint32) error

	// lost holds the windows of counter files that were deleted for want of room to write
	// their markers (a full disk). The markers are written when there is room again.
	lostMu sync.Mutex
	lost   []lostWindow

	badSeq     atomic.Int64
	badAlertAt atomic.Int64 // unix nanoseconds of the last spool_bad_file

	dropped atomic.Uint64
}

type lostWindow struct {
	start  int64
	window uint32
}

type flight struct {
	kind Kind
	e    entry
}

// New opens the spool. The log, cnt and bad directories are made if the install did not
// (a lab or an upgrade from before P5); the install makes them with the modes of dirs.conf.
func New(cfg Config) (*Spool, error) {
	if cfg.Dir == "" || cfg.Now == nil {
		return nil, errors.New("spooler: Dir and Now are required")
	}
	if cfg.Alert == nil {
		cfg.Alert = alert.Discard{}
	}
	if cfg.FS == nil {
		cfg.FS = fsSize
	}
	if err := os.MkdirAll(cfg.Dir, 0o750); err != nil {
		return nil, fmt.Errorf("spooler: %w", err)
	}
	for _, d := range []struct {
		n string
		m os.FileMode
	}{{"log", 0o2770}, {"cnt", 0o2770}, {"bad", 0o700}} {
		p := path.Join(cfg.Dir, d.n)
		if err := os.Mkdir(p, d.m&0o777); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, fmt.Errorf("spooler: %w", err)
		}
	}
	root, err := os.OpenRoot(cfg.Dir)
	if err != nil {
		return nil, fmt.Errorf("spooler: %w", err)
	}
	s := &Spool{cfg: cfg, root: root, inflight: map[uint64]*flight{}, scanLimit: maxScanEntries}
	s.mark = s.writeMarker
	s.gone = [2]map[string]bool{{}, {}}
	return s, nil
}

// Close releases the directory handle.
func (s *Spool) Close() error { return s.root.Close() }

// Stats returns the sizes and the dropped-row count.
func (s *Spool) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return Stats{Bytes: uint64(max(s.bytes[0], 0) + max(s.bytes[1], 0)), DroppedRows: s.dropped.Load(), Files: [2]int{len(s.pending[0]), len(s.pending[1])}}
}

func newID() uint64 {
	for {
		var b [8]byte
		if _, err := rand.Read(b[:]); err != nil {
			panic("spooler: no system randomness")
		}
		if id := binary.BigEndian.Uint64(b[:]); id != 0 {
			return id
		}
	}
}

// Scan lists both directories, moves what does not parse to bad/, applies the caps and the
// age limit, and rebuilds the lists the upload streams take from. Run calls it every 500 ms.
func (s *Spool) Scan() {
	now := s.cfg.Now()
	s.flushLost()
	for _, k := range []Kind{KindLog, KindCnt} {
		s.scanKind(k, now)
	}
	if s.lostWaiting() {
		s.raiseFull(now, "the disk is full: counter files were deleted and the markers of their windows wait for room")
	}
	s.pruneBad(now)
}

func (s *Spool) scanKind(k Kind, now time.Time) {
	d, err := s.root.Open(k.dir())
	if err != nil {
		return
	}
	var ents []fs.DirEntry
	failed, cut := false, false
	for {
		chunk, err := d.ReadDir(scanChunk)
		ents = append(ents, chunk...)
		if len(ents) > s.scanLimit {
			// Not a bad file: a spool that is simply too long. trimCount below brings it
			// back inside the bound, so the next listing is whole.
			ents, cut = ents[:s.scanLimit], true
			break
		}
		if err != nil {
			failed = !errors.Is(err, io.EOF)
			break
		}
	}
	_ = d.Close()
	if failed {
		return
	}
	var list []entry
	var total int64
	for _, de := range ents {
		name := de.Name()
		if name == "" {
			continue
		}
		if name[0] == '.' {
			s.sweepHidden(k, de)
			continue
		}
		// dns writes regular files and nothing else. Anything of another kind (a link, a pipe,
		// a directory) is deleted where it lies: moving a directory needs rights that dns's
		// own 0700 directory withholds, and a name that is never taken away is a name that is
		// listed again and alerted again at every scan.
		if !de.Type().IsRegular() {
			s.discard(k, name, de.IsDir(), now)
			continue
		}
		e, ok := parseName(k, name)
		if !ok {
			s.toBad(k, name, "a name the spool does not hold", now)
			continue
		}
		fi, err := de.Info()
		if err != nil {
			continue
		}
		if !fi.Mode().IsRegular() {
			s.discard(k, name, false, now) // swapped for a link after the listing
			continue
		}
		if fi.Size() == 0 {
			// No batch is empty (a marker is about 25 bytes), and a file of no size is in no
			// cap: a flood of them would stay for good.
			s.toBad(k, name, "an empty file", now)
			continue
		}
		e.size = fi.Size()
		list = append(list, e)
		total += e.size
	}
	sort.Slice(list, func(i, j int) bool { return list[i].name < list[j].name })

	list, total = s.expire(k, list, total, now)
	list, total = s.cap(k, list, total, now)
	if cut {
		list, total = s.trimCount(k, list, total, now)
	}

	s.mu.Lock()
	s.bytes[k] = total
	if cut {
		// Files were left unseen, so total is a part. The directory is at least as full as its
		// cap, and a Heartbeat that said less would hide the backlog.
		s.bytes[k] = max(total, s.limit(k))
	}
	// A name that was acknowledged or refused is skipped until the directory no longer lists it,
	// so a scan that runs between an Ack and the delete never offers the file again.
	listed := make(map[string]bool, len(list))
	out := list[:0:0]
	for _, e := range list {
		listed[e.name] = true
		if !s.gone[k][e.name] && !s.isInflightLocked(k, e.name) {
			out = append(out, e)
		}
	}
	for n := range s.gone[k] {
		if !listed[n] {
			delete(s.gone[k], n)
		}
	}
	s.pending[k] = out
	s.mu.Unlock()
}

func (s *Spool) isInflightLocked(k Kind, name string) bool {
	for _, f := range s.inflight {
		if f.kind == k && f.e.name == name {
			return true
		}
	}
	return false
}

func parseName(k Kind, name string) (entry, bool) {
	if k == KindLog {
		m := logNameRe.FindStringSubmatch(name)
		if m == nil {
			return entry{}, false
		}
		ms, _ := strconv.ParseInt(m[1], 10, 64)
		rows, _ := strconv.Atoi(m[3])
		if rows < 1 || rows > wire.MaxLogRowsPerBatch {
			return entry{}, false
		}
		return entry{name: name, ts: ms, rows: rows}, true
	}
	m := cntNameRe.FindStringSubmatch(name)
	if m == nil {
		return entry{}, false
	}
	start, _ := strconv.ParseInt(m[1], 10, 64)
	win, _ := strconv.Atoi(m[2])
	if win != wire.CounterWindowShort && win != wire.CounterWindowLong {
		return entry{}, false
	}
	return entry{name: name, ts: start, win: uint32(win)}, true
}

func (e entry) age(k Kind, now time.Time) time.Duration {
	if k == KindLog {
		return now.Sub(time.UnixMilli(e.ts))
	}
	return now.Sub(time.Unix(e.ts, 0))
}

// expire deletes what is older than the hub would take: 30 days for a log or a sealed
// counter file, 35 for a lost marker. A counter file leaves a marker in its place, so the
// window shows as lost and not as quiet.
func (s *Spool) expire(k Kind, list []entry, total int64, now time.Time) ([]entry, int64) {
	out := list[:0]
	for _, e := range list {
		age := e.age(k, now)
		switch {
		case age <= maxFileAge, k == KindCnt && s.isMarker(e) && age <= maxLostAge:
			out = append(out, e)
		case k == KindCnt && s.isMarker(e):
			s.remove(k, e.name)
			total -= e.size
		case !s.dropFile(k, e):
			out = append(out, e) // its marker could not be written: it stays, and is tried at the next scan
		default:
			total -= e.size
		}
	}
	return out, total
}

// cap deletes the oldest sealed or log files while a directory is over its cap. A lost
// marker is a few bytes and the one thing that says a window is missing, so it is never the
// one that goes.
func (s *Spool) cap(k Kind, list []entry, total int64, now time.Time) ([]entry, int64) {
	limit := s.limit(k)
	over := false
	out := list[:0]
	for _, e := range list {
		if total > limit && !(k == KindCnt && s.isMarker(e)) && s.dropFile(k, e) {
			total -= e.size
			over = true
			continue
		}
		out = append(out, e)
	}
	list = out
	if over {
		s.raiseFull(now, "the analytics spool is over its cap and the oldest files were deleted")
	}
	return list, total
}

// isMarker says whether a counters file is a lost marker. A marker holds no payload, and a
// sealed file of two hundred bytes is not possible, so the size separates them cheaply (markerBytes); the
// envelope check decides for real when a file is read.
func (s *Spool) isMarker(e entry) bool { return e.size > 0 && e.size < markerBytes }

func (s *Spool) limit(k Kind) int64 {
	if k == KindCnt {
		if s.cfg.MaxCntBytes > 0 {
			return s.cfg.MaxCntBytes
		}
		return maxCntBytes
	}
	if s.cfg.MaxLogBytes > 0 {
		return s.cfg.MaxLogBytes
	}
	_, total, err := s.cfg.FS(s.cfg.Dir)
	if err != nil || total == 0 {
		return maxLogBytes
	}
	return int64(min(uint64(maxLogBytes), total/5))
}

// trimCount runs when a listing was cut at scanLimit: the directory holds more files than the
// agent can list, which is a backlog and no tampering (dns's own writes are what filled it).
// The cap and the age limit were judged on the part that was listed, so the oldest of that
// part are deleted down to nine tenths of the bound, as a byte cap would, and the next listing
// is whole. A log file counts its rows as dropped; a counter file leaves its marker.
func (s *Spool) trimCount(k Kind, list []entry, total int64, now time.Time) ([]entry, int64) {
	keep := s.scanLimit / 10 * 9
	out := list[:0]
	for i, e := range list {
		if len(list)-i > keep && !(k == KindCnt && s.isMarker(e)) && s.dropFile(k, e) {
			total -= e.size
			continue
		}
		out = append(out, e)
	}
	s.raiseFull(now, "the analytics spool holds more files than the agent lists and the oldest were deleted")
	return out, total
}

func (s *Spool) raiseFull(now time.Time, detail string) {
	if now.Sub(s.fullAt) < fullAlertEvery && !s.fullAt.IsZero() {
		return
	}
	s.fullAt = now
	s.cfg.Alert.Alert(alert.Alert{Code: alert.SpoolFull, Detail: detail})
}

// dropFile deletes a file the node will not send and says whether it did. A log file's rows
// are counted. A counter file is replaced by a lost marker of its window, and the marker is
// written first: a crash between the two steps would otherwise leave no trace of the window,
// which the reader then shows as quiet. If the marker cannot be written the file stays, and the
// next scan tries again. The one exception is a disk with no room (ENOSPC, EDQUOT): there every
// marker write fails, so waiting would keep the very bytes that fill the disk, and the counter
// directory is the largest thing the agent can free. The window is held in memory and its marker
// is written when there is room (flushLost); only a restart before that loses it, which the
// reader shows as quiet for that one window.
func (s *Spool) dropFile(k Kind, e entry) bool {
	if k == KindLog {
		s.remove(k, e.name)
		s.dropped.Add(uint64(e.rows))
		return true
	}
	if err := s.mark(e.ts, e.win); err != nil {
		if !errors.Is(err, syscall.ENOSPC) && !errors.Is(err, syscall.EDQUOT) {
			return false
		}
		s.lostMu.Lock()
		if len(s.lost) < maxLostQueue {
			s.lost = append(s.lost, lostWindow{e.ts, e.win})
		}
		s.lostMu.Unlock()
	}
	s.remove(k, e.name)
	return true
}

// flushLost writes the markers that a full disk held back, oldest first, and stops at the first
// failure: the disk still has no room, and the rest wait for the next scan.
func (s *Spool) flushLost() {
	s.lostMu.Lock()
	defer s.lostMu.Unlock()
	n := 0
	for ; n < len(s.lost); n++ {
		if s.mark(s.lost[n].start, s.lost[n].window) != nil {
			break
		}
	}
	s.lost = append(s.lost[:0], s.lost[n:]...)
}

func (s *Spool) lostWaiting() bool {
	s.lostMu.Lock()
	defer s.lostMu.Unlock()
	return len(s.lost) > 0
}

func (s *Spool) remove(k Kind, name string) { _ = s.root.Remove(path.Join(k.dir(), name)) }

// sweepHidden deletes a dot file that has outlived any write of dns (see hiddenAge). A dot
// file is in no cap and no count, so without this a failed write on the rename path, or a
// hostile dns, would fill the disk in a place nothing looks at.
func (s *Spool) sweepHidden(k Kind, de fs.DirEntry) {
	fi, err := de.Info()
	if err != nil {
		return
	}
	if age := time.Since(fi.ModTime()); age >= -hiddenAge && age < hiddenAge {
		return
	}
	s.removeEntry(k, de.Name(), de.IsDir())
}

// discard deletes an entry that is not a file of the spool and says so, within the limit of the
// alert.
func (s *Spool) discard(k Kind, name string, isDir bool, now time.Time) {
	s.alertBad(now, "an entry of a kind the spool does not hold")
	s.removeEntry(k, name, isDir)
}

// removeEntry deletes an entry without following it. A directory that dns made is 0700 and its
// own, so the agent can take it away only while it is empty; one that it cannot remove stays,
// is one entry among the others, and is tried again at the next scan.
func (s *Spool) removeEntry(k Kind, name string, isDir bool) {
	p := path.Join(k.dir(), name)
	if isDir {
		_ = s.root.RemoveAll(p)
		return
	}
	_ = s.root.Remove(p)
}

// alertBad raises spool_bad_file at most once a minute.
func (s *Spool) alertBad(now time.Time, why string) {
	last := s.badAlertAt.Load()
	if last != 0 && now.UnixNano()-last < int64(badAlertEvery) && now.UnixNano() >= last {
		return
	}
	if !s.badAlertAt.CompareAndSwap(last, now.UnixNano()) {
		return
	}
	s.cfg.Alert.Alert(alert.Alert{Code: alert.SpoolBadFile, Detail: "a spool file was refused: " + why})
}

// writeMarker writes the lost marker of a window, named whole like every file.
func (s *Spool) writeMarker(start int64, window uint32) error {
	id := newID()
	data, err := proto.Marshal(&telemetryv1.CountersBatch{BatchId: id, BucketStart: start, Window: window, Lost: true})
	if err != nil {
		return err
	}
	name := fmt.Sprintf("%013d-%04d-%016x.cb", start, window, id)
	tmp := path.Join("cnt", "."+name+".tmp")
	f, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	cerr := f.Close()
	if werr != nil || cerr != nil {
		_ = s.root.Remove(tmp)
		return errors.Join(werr, cerr)
	}
	if err := s.root.Rename(tmp, path.Join("cnt", name)); err != nil {
		_ = s.root.Remove(tmp)
		return err
	}
	return nil
}

// toBad moves a file that must not be sent to bad/, within the bound of 100 files: with the
// directory full the file is deleted instead, so a hostile dns cannot fill the disk through
// the one place that keeps what it wrote.
func (s *Spool) toBad(k Kind, name, why string, now time.Time) {
	s.alertBad(now, why)
	src := path.Join(k.dir(), name)
	if n := s.countBad(); n >= maxBadFiles {
		_ = s.root.Remove(src)
		return
	}
	seq := s.badSeq.Add(1)
	dst := path.Join("bad", fmt.Sprintf("%s-%d-%d", k.dir(), time.Now().UnixNano(), seq))
	if err := s.root.Rename(src, dst); err != nil {
		_ = s.root.Remove(src)
	}
}

func (s *Spool) countBad() int {
	d, err := s.root.Open("bad")
	if err != nil {
		return maxBadFiles
	}
	defer d.Close()
	ents, _ := d.ReadDir(-1)
	return len(ents)
}

// pruneBad removes what has waited 7 days in bad/.
func (s *Spool) pruneBad(now time.Time) {
	d, err := s.root.Open("bad")
	if err != nil {
		return
	}
	ents, _ := d.ReadDir(-1)
	_ = d.Close()
	for _, de := range ents {
		if fi, err := de.Info(); err == nil && now.Sub(fi.ModTime()) > maxBadAge {
			_ = s.root.Remove(path.Join("bad", de.Name()))
		}
	}
}

// read opens a file as 4.5 says and returns it as an Item, or an error that sends it to bad/.
func (s *Spool) read(k Kind, e entry) (*Item, error) {
	f, err := s.root.OpenFile(path.Join(k.dir(), e.name), os.O_RDONLY|openFlags, 0)
	if err != nil {
		return nil, fmt.Errorf("open: %w", err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxFileBytes {
		return nil, errors.New("not a regular file of at most 4 MiB")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil || len(raw) > maxFileBytes {
		return nil, errors.New("unreadable or over 4 MiB")
	}
	now := s.cfg.Now().Unix()
	it := &Item{Kind: k, Name: e.name}
	if k == KindLog {
		var b telemetryv1.LogBatch
		if err := proto.Unmarshal(raw, &b); err != nil {
			return nil, errors.New("envelope does not decode")
		}
		if err := wire.ValidateLogBatch(&b); err != nil {
			return nil, errors.New("envelope refused by the contract")
		}
		if int(b.Count) != e.rows || fmt.Sprintf("%016x", b.BatchId) != logNameRe.FindStringSubmatch(e.name)[2] {
			return nil, errors.New("envelope does not agree with its name")
		}
		it.Log, it.Rows = &b, e.rows
		return it, nil
	}
	var b telemetryv1.CountersBatch
	if err := proto.Unmarshal(raw, &b); err != nil {
		return nil, errors.New("envelope does not decode")
	}
	if len(b.Free) != 0 {
		return nil, errors.New("a spool file holds no free counters")
	}
	if err := wire.ValidateCountersBatch(&b, now); err != nil {
		return nil, errors.New("envelope refused by the contract")
	}
	if b.BucketStart != e.ts || b.Window != e.win || fmt.Sprintf("%016x", b.BatchId) != cntNameRe.FindStringSubmatch(e.name)[3] {
		return nil, errors.New("envelope does not agree with its name")
	}
	it.Cnt = &b
	return it, nil
}

// TakeLogs returns the next log files, oldest first, at most n, inside the pace of the
// stream. They are marked in flight until Ack or Reset. A file that fails its check is moved
// to bad/ and the next is tried.
func (s *Spool) TakeLogs(n int) []*Item {
	var out []*Item
	for len(out) < n {
		e, ok := s.nextLocked(KindLog, true)
		if !ok {
			break
		}
		it, err := s.read(KindLog, e)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				s.markGone(KindLog, e.name) // the cap or the age limit deleted it first
				continue
			}
			s.toBad(KindLog, e.name, err.Error(), s.cfg.Now())
			s.markGone(KindLog, e.name)
			continue
		}
		s.mu.Lock()
		s.inflight[it.BatchID()] = &flight{kind: KindLog, e: e}
		s.mu.Unlock()
		out = append(out, it)
	}
	return out
}

// TakeCounter returns the oldest counters file, or nil.
func (s *Spool) TakeCounter() *Item {
	for {
		e, ok := s.nextLocked(KindCnt, false)
		if !ok {
			return nil
		}
		it, err := s.read(KindCnt, e)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				s.markGone(KindCnt, e.name)
				continue
			}
			s.toBad(KindCnt, e.name, err.Error(), s.cfg.Now())
			s.markGone(KindCnt, e.name)
			continue
		}
		s.mu.Lock()
		s.inflight[it.BatchID()] = &flight{kind: KindCnt, e: e}
		s.mu.Unlock()
		return it
	}
}

// nextLocked pops the oldest pending entry of a kind that is not on hold, and for the log
// kind inside the per-second pace (16 files, 8 MiB and 40,000 rows).
func (s *Spool) nextLocked(k Kind, paced bool) (entry, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if now := s.cfg.Now(); now.Before(s.hold[k]) {
		return entry{}, false
	}
	for len(s.pending[k]) > 0 {
		e := s.pending[k][0]
		if s.gone[k][e.name] {
			s.pending[k] = s.pending[k][1:]
			continue
		}
		if paced {
			sec := time.Now().Unix()
			if s.pace.sec != sec {
				s.pace.sec, s.pace.files, s.pace.bytes, s.pace.rows = sec, 0, 0, 0
			}
			if s.pace.files >= paceFiles || s.pace.bytes+e.size > paceBytes && s.pace.files > 0 || s.pace.rows+int64(e.rows) > paceRows && s.pace.files > 0 {
				return entry{}, false
			}
			s.pace.files++
			s.pace.bytes += e.size
			s.pace.rows += int64(e.rows)
		}
		s.pending[k] = s.pending[k][1:]
		return e, true
	}
	return entry{}, false
}

func (s *Spool) markGone(k Kind, name string) {
	s.mu.Lock()
	s.gone[k][name] = true
	s.mu.Unlock()
}

// Ack applies a hub's Ack to the file in flight under that batch id, and says whether the id
// was one of the spool's (the counters stream also carries free batches). Callers have run
// wire.ValidateAck.
//
//	durable      the file is deleted
//	INVALID      the file is moved to bad/ and never sent again
//	FULL         the directory waits 60 s, the file stays
//	RATE         the directory waits 5 s, the file stays
//	anything else (not durable, not refused) the file stays and is sent again
func (s *Spool) Ack(a *telemetryv1.Ack) bool {
	s.mu.Lock()
	f, ok := s.inflight[a.BatchId]
	if !ok {
		s.mu.Unlock()
		return false
	}
	delete(s.inflight, a.BatchId)
	k, e := f.kind, f.e
	switch {
	case a.Durable:
		s.gone[k][e.name] = true
		s.remove(k, e.name)
	case a.Refused == telemetryv1.AckRefusal_ACK_REFUSAL_INVALID:
		s.gone[k][e.name] = true
		s.toBad(k, e.name, "the hub refused the batch", s.cfg.Now())
	case a.Refused == telemetryv1.AckRefusal_ACK_REFUSAL_FULL:
		s.hold[k] = s.cfg.Now().Add(holdFull)
		s.pending[k] = append([]entry{e}, s.pending[k]...)
	case a.Refused == telemetryv1.AckRefusal_ACK_REFUSAL_RATE:
		s.hold[k] = s.cfg.Now().Add(holdRate)
		s.pending[k] = append([]entry{e}, s.pending[k]...)
	default:
		s.pending[k] = append([]entry{e}, s.pending[k]...)
	}
	s.mu.Unlock()
	return true
}

// Reset forgets what is in flight on a kind after its stream broke: the files stay, and the
// next scan lists them again.
func (s *Spool) Reset(k Kind) {
	s.mu.Lock()
	for id, f := range s.inflight {
		if f.kind == k {
			delete(s.inflight, id)
		}
	}
	s.mu.Unlock()
}

// InFlight is the number of files of a kind sent and not acknowledged.
func (s *Spool) InFlight(k Kind) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, f := range s.inflight {
		if f.kind == k {
			n++
		}
	}
	return n
}

// Run scans every 500 ms until ctx ends.
func (s *Spool) Run(done <-chan struct{}) {
	t := time.NewTicker(500 * time.Millisecond)
	defer t.Stop()
	s.Scan()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			s.Scan()
		}
	}
}
