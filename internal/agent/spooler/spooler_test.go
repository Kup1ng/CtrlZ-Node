package spooler

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
)

var t0 = time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)

type world struct {
	t    *testing.T
	dir  string
	now  atomic.Int64
	al   *alert.Memory
	free atomic.Uint64
	s    *Spool
	seq  atomic.Uint64
}

func newWorld(t *testing.T, mod func(*Config)) *world {
	t.Helper()
	w := &world{t: t, dir: t.TempDir(), al: &alert.Memory{}}
	w.now.Store(t0.UnixNano())
	cfg := Config{Dir: w.dir, Now: func() time.Time { return time.Unix(0, w.now.Load()) }, Alert: w.al,
		FS: func(string) (uint64, uint64, error) { return 50 << 30, 100 << 30, nil }}
	if mod != nil {
		mod(&cfg)
	}
	s, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	w.s = s
	t.Cleanup(func() { s.Close() })
	return w
}

func (w *world) advance(d time.Duration) { w.now.Add(int64(d)) }

func (w *world) put(kind, name string, data []byte) {
	w.t.Helper()
	if err := os.WriteFile(filepath.Join(w.dir, kind, name), data, 0o640); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) ls(kind string) []string {
	ents, err := os.ReadDir(filepath.Join(w.dir, kind))
	if err != nil {
		w.t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// logFile writes a valid log file cut at ms with the given rows and a payload of the given size.
func (w *world) logFile(ms int64, rows int, payload int) (name string, id uint64) {
	w.t.Helper()
	id = w.seq.Add(1) + 1000
	b := &telemetryv1.LogBatch{BatchId: id, Count: uint32(rows), EphemeralPub: bytes.Repeat([]byte{7}, 32), Sealed: bytes.Repeat([]byte{9}, payload)}
	data, _ := proto.Marshal(b)
	name = fmt.Sprintf("%013d-%016x-%d.lb", ms, id, rows)
	w.put("log", name, data)
	return name, id
}

func (w *world) cntFile(start int64, window uint32) (name string, id uint64) {
	w.t.Helper()
	id = w.seq.Add(1) + 5000
	b := &telemetryv1.CountersBatch{BatchId: id, BucketStart: start, Window: window, EphemeralPub: bytes.Repeat([]byte{7}, 32), Sealed: bytes.Repeat([]byte{9}, 100)}
	data, _ := proto.Marshal(b)
	name = fmt.Sprintf("%013d-%04d-%016x.cb", start, window, id)
	w.put("cnt", name, data)
	return name, id
}

func ms(t time.Time) int64 { return t.UnixMilli() }

func ack(id uint64, durable bool, r telemetryv1.AckRefusal) *telemetryv1.Ack {
	return &telemetryv1.Ack{BatchId: id, Durable: durable, Refused: r}
}

func TestTakeOldestFirstAndDeleteOnDurableAck(t *testing.T) {
	w := newWorld(t, nil)
	n2, id2 := w.logFile(ms(t0.Add(-time.Minute)), 5, 100)
	n1, id1 := w.logFile(ms(t0.Add(-2*time.Minute)), 3, 100)
	w.s.Scan()
	got := w.s.TakeLogs(8)
	if len(got) != 2 || got[0].Name != n1 || got[1].Name != n2 || got[0].Rows != 3 || got[0].BatchID() != id1 || got[1].BatchID() != id2 {
		t.Fatalf("%+v", got)
	}
	if w.s.InFlight(KindLog) != 2 {
		t.Fatal("in flight")
	}
	if !w.s.Ack(ack(id1, true, 0)) || w.s.Ack(ack(99, true, 0)) {
		t.Fatal("ack ownership")
	}
	if l := w.ls("log"); len(l) != 1 || l[0] != n2 {
		t.Fatalf("%v", l)
	}
	// A scan between the Ack and the next Take never offers the deleted file again.
	w.s.Scan()
	if got := w.s.TakeLogs(8); len(got) != 0 {
		t.Fatalf("offered again: %+v", got)
	}
	// A stream that broke: the file in flight is offered again.
	w.s.Reset(KindLog)
	w.s.Scan()
	if got := w.s.TakeLogs(8); len(got) != 1 || got[0].Name != n2 {
		t.Fatalf("%+v", got)
	}
}

func TestRefusalsHoldTheDirectoryAndInvalidMovesAside(t *testing.T) {
	w := newWorld(t, nil)
	_, id := w.logFile(ms(t0.Add(-time.Minute)), 2, 100)
	_, cid := w.cntFile(t0.Add(-10*time.Minute).Unix()/300*300, 300)
	w.s.Scan()
	it := w.s.TakeLogs(1)[0]
	// FULL: the log directory waits 60 s; the counters directory goes on.
	w.s.Ack(ack(id, false, telemetryv1.AckRefusal_ACK_REFUSAL_FULL))
	if got := w.s.TakeLogs(1); len(got) != 0 {
		t.Fatal("not held")
	}
	if c := w.s.TakeCounter(); c == nil || c.BatchID() != cid {
		t.Fatal("the other directory must not wait")
	}
	w.advance(59 * time.Second)
	if got := w.s.TakeLogs(1); len(got) != 0 {
		t.Fatal("held for 60 s")
	}
	w.advance(2 * time.Second)
	if got := w.s.TakeLogs(1); len(got) != 1 || got[0].Name != it.Name {
		t.Fatal("not offered after the wait")
	}
	// RATE: 5 s.
	w.s.Ack(ack(id, false, telemetryv1.AckRefusal_ACK_REFUSAL_RATE))
	w.advance(4 * time.Second)
	if got := w.s.TakeLogs(1); len(got) != 0 {
		t.Fatal("held for 5 s")
	}
	w.advance(2 * time.Second)
	got := w.s.TakeLogs(1)
	if len(got) != 1 {
		t.Fatal("not offered after 5 s")
	}
	// Not durable and not refused: the file stays and is sent again.
	w.s.Ack(ack(id, false, 0))
	if got := w.s.TakeLogs(1); len(got) != 1 {
		t.Fatal("a plain nack keeps the file")
	}
	// INVALID: moved to bad, never sent again, with an alert.
	w.s.Ack(ack(id, false, telemetryv1.AckRefusal_ACK_REFUSAL_INVALID))
	if len(w.ls("log")) != 0 || len(w.ls("bad")) != 1 {
		t.Fatalf("log %v bad %v", w.ls("log"), w.ls("bad"))
	}
	w.s.Scan()
	if got := w.s.TakeLogs(1); len(got) != 0 {
		t.Fatal("sent again")
	}
	if w.al.Count(alert.SpoolBadFile) != 1 {
		t.Fatalf("alerts %d", w.al.Count(alert.SpoolBadFile))
	}
}

// Everything dns can write that is not a whole, named, valid envelope goes to bad.
func TestHostileFilesGoToBad(t *testing.T) {
	w := newWorld(t, nil)
	good, _ := w.logFile(ms(t0), 1, 100)
	w.put("log", "not-a-name", []byte("x"))
	w.put("log", fmt.Sprintf("%013d-%016x-1.lb", ms(t0), 77), []byte("junk that is not a proto message \xff\xff\xff"))
	// An envelope that does not agree with its name: the count and the id.
	b := &telemetryv1.LogBatch{BatchId: 5, Count: 9, EphemeralPub: bytes.Repeat([]byte{7}, 32), Sealed: []byte{1}}
	data, _ := proto.Marshal(b)
	w.put("log", fmt.Sprintf("%013d-%016x-2.lb", ms(t0), 5), data) // count 9 against 2 in the name
	w.put("log", fmt.Sprintf("%013d-%016x-9.lb", ms(t0), 6), data) // id 5 against 6 in the name
	// A log file with a nonce, a counters file with a free part, a window that does not match.
	nb := &telemetryv1.LogBatch{BatchId: 8, Count: 1, EphemeralPub: bytes.Repeat([]byte{7}, 32), Sealed: []byte{1}, Nonce: []byte{1}}
	data, _ = proto.Marshal(nb)
	w.put("log", fmt.Sprintf("%013d-%016x-1.lb", ms(t0), 8), data)
	fb := &telemetryv1.CountersBatch{BatchId: 10, BucketStart: t0.Unix(), Free: []*telemetryv1.FreeCounter{{Count: 1}}}
	data, _ = proto.Marshal(fb)
	w.put("cnt", fmt.Sprintf("%013d-0300-%016x.cb", t0.Unix(), 10), data)
	wb := &telemetryv1.CountersBatch{BatchId: 11, BucketStart: t0.Unix(), Window: 300, EphemeralPub: bytes.Repeat([]byte{7}, 32), Sealed: []byte{1}}
	data, _ = proto.Marshal(wb)
	w.put("cnt", fmt.Sprintf("%013d-1800-%016x.cb", t0.Unix(), 11), data)
	// Over 4 MiB.
	w.put("log", fmt.Sprintf("%013d-%016x-1.lb", ms(t0), 12), bytes.Repeat([]byte{1}, 4<<20+1))

	w.s.Scan()
	got := w.s.TakeLogs(16)
	if len(got) != 1 || got[0].Name != good {
		t.Fatalf("%d taken", len(got))
	}
	if c := w.s.TakeCounter(); c != nil {
		t.Fatalf("a hostile counters file was offered: %+v", c)
	}
	if l := w.ls("log"); len(l) != 1 || l[0] != good {
		t.Fatalf("log %v", l)
	}
	if len(w.ls("cnt")) != 0 {
		t.Fatalf("cnt %v", w.ls("cnt"))
	}
	if n := len(w.ls("bad")); n != 8 {
		t.Fatalf("bad has %d", n)
	}
}

func TestPaceOfLogFiles(t *testing.T) {
	w := newWorld(t, nil)
	for i := range 20 {
		w.logFile(ms(t0.Add(-time.Hour+time.Duration(i)*time.Second)), 1, 50)
	}
	w.s.Scan()
	if got := w.s.TakeLogs(100); len(got) != paceFiles {
		t.Fatalf("%d files in a second, want %d", len(got), paceFiles)
	}
	// Rows: 40,000 a second, so two files of 30,000 rows do not go together.
	w2 := newWorld(t, nil)
	w2.logFile(ms(t0.Add(-2*time.Hour)), 20_000, 50)
	w2.logFile(ms(t0.Add(-time.Hour)), 20_000, 50)
	w2.logFile(ms(t0.Add(-time.Minute)), 20_000, 50)
	w2.s.Scan()
	if got := w2.s.TakeLogs(100); len(got) != 2 {
		t.Fatalf("%d files, rows paced at 40,000", len(got))
	}
}

// 4.5: over the log cap the oldest file goes and its rows are counted; spool_full is raised
// at most once an hour.
func TestLogCapDeletesOldestAndCountsRows(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.MaxLogBytes = 700 })
	var names []string
	for i := range 5 {
		n, _ := w.logFile(ms(t0.Add(-time.Duration(5-i)*time.Minute)), 10+i, 200)
		names = append(names, n)
	}
	w.s.Scan()
	left := w.ls("log")
	if len(left) >= 5 {
		t.Fatalf("nothing deleted: %v", left)
	}
	if left[len(left)-1] != names[4] {
		t.Fatalf("the newest must stay: %v", left)
	}
	var want uint64
	for i := range 5 - len(left) {
		want += uint64(10 + i)
	}
	if got := w.s.Stats().DroppedRows; got != want {
		t.Fatalf("dropped %d, want %d", got, want)
	}
	if w.al.Count(alert.SpoolFull) != 1 {
		t.Fatalf("alerts %d", w.al.Count(alert.SpoolFull))
	}
	// More files, still over: no second alert inside the hour, one after it.
	w.logFile(ms(t0), 1, 400)
	w.s.Scan()
	if w.al.Count(alert.SpoolFull) != 1 {
		t.Fatal("alert repeated inside the hour")
	}
	w.advance(61 * time.Minute)
	w.logFile(ms(t0.Add(time.Hour)), 1, 400)
	w.s.Scan()
	if w.al.Count(alert.SpoolFull) != 2 {
		t.Fatal("no alert after the hour")
	}
	if w.s.Stats().Bytes == 0 {
		t.Fatal("bytes")
	}
}

// A counter file over its cap or older than 30 days leaves a lost marker of its window; a
// marker is kept for 35 days and is never the file the cap deletes.
func TestCounterFilesBecomeMarkers(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.MaxCntBytes = 400 })
	var starts []int64
	for i := range 6 {
		s := t0.Add(-time.Duration(60-i*5) * time.Minute).Unix()
		s -= s % 300
		starts = append(starts, s)
		w.cntFile(s, 300)
	}
	w.s.Scan()
	files := w.ls("cnt")
	markers := 0
	for _, f := range files {
		fi, _ := os.Stat(filepath.Join(w.dir, "cnt", f))
		if fi.Size() < markerBytes {
			markers++
		}
	}
	if markers == 0 || markers == len(files) {
		t.Fatalf("%d markers in %d files", markers, len(files))
	}
	// A marker names the window of the file it replaced and passes the hub's door.
	w.s.Scan() // the markers were written after the listing
	taken := map[int64]bool{}
	for {
		c := w.s.TakeCounter()
		if c == nil {
			break
		}
		if c.Cnt.Lost {
			taken[c.Cnt.BucketStart] = true
		}
	}
	if len(taken) == 0 {
		t.Fatal("no marker was offered")
	}

	// Age: 31 days turns a sealed file into a marker, 36 days removes a marker.
	w2 := newWorld(t, nil)
	old := t0.Add(-31 * 24 * time.Hour).Unix()
	old -= old % 300
	n, _ := w2.cntFile(old, 300)
	ln, _ := w2.logFile(ms(t0.Add(-31*24*time.Hour)), 7, 50)
	w2.s.Scan()
	if _, err := os.Stat(filepath.Join(w2.dir, "cnt", n)); err == nil {
		t.Fatal("old counter file kept")
	}
	if _, err := os.Stat(filepath.Join(w2.dir, "log", ln)); err == nil {
		t.Fatal("old log file kept")
	}
	if w2.s.Stats().DroppedRows != 7 {
		t.Fatal("rows of an aged log file are counted")
	}
	if l := w2.ls("cnt"); len(l) != 1 {
		t.Fatalf("a marker was expected: %v", l)
	}
	w2.advance(5 * 24 * time.Hour) // the marker's window is now 36 days old
	w2.s.Scan()
	if l := w2.ls("cnt"); len(l) != 0 {
		t.Fatalf("a marker older than 35 days stays: %v", l)
	}
}

func TestBadDirectoryIsBounded(t *testing.T) {
	w := newWorld(t, nil)
	for i := range 130 {
		w.put("log", fmt.Sprintf("junk-%d", i), []byte("x"))
	}
	w.s.Scan()
	if n := len(w.ls("bad")); n != maxBadFiles {
		t.Fatalf("bad holds %d", n)
	}
	if len(w.ls("log")) != 0 {
		t.Fatal("left in log")
	}
	// After 7 days what waited in bad is removed.
	w.advance(8 * 24 * time.Hour)
	// File times are real; age the files by setting them back.
	for _, n := range w.ls("bad") {
		_ = os.Chtimes(filepath.Join(w.dir, "bad", n), t0.Add(-9*24*time.Hour), t0.Add(-9*24*time.Hour))
	}
	w.s.Scan()
	if n := len(w.ls("bad")); n != 0 {
		t.Fatalf("bad holds %d after 7 days", n)
	}
}

func TestHiddenNamesAreLeftAlone(t *testing.T) {
	w := newWorld(t, nil)
	w.put("log", ".0000000000000-0000000000000001-1.lb.tmp", []byte("being written"))
	w.s.Scan()
	if len(w.ls("bad")) != 0 || len(w.ls("log")) != 1 {
		t.Fatal("a file dns is still naming was moved")
	}
}

// The marker of a window is written before its file is deleted (B1-r1-3): if it cannot be
// written the file stays, and no window is left with no trace.
func TestMarkerIsWrittenBeforeTheFileGoes(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.MaxCntBytes = 200 })
	fail := true
	real := w.s.mark
	w.s.mark = func(start int64, window uint32) error {
		if fail {
			return errors.New("no space left on device")
		}
		return real(start, window)
	}
	for i := range 6 {
		s := t0.Add(-time.Duration(60-i*5) * time.Minute).Unix()
		w.cntFile(s-s%300, 300)
	}
	w.s.Scan()
	if got := len(w.ls("cnt")); got != 6 {
		t.Fatalf("a file was deleted with no marker written: %v", w.ls("cnt"))
	}
	fail = false
	w.s.Scan()
	markers := 0
	for _, f := range w.ls("cnt") {
		if fi, _ := os.Stat(filepath.Join(w.dir, "cnt", f)); fi.Size() < markerBytes {
			markers++
		}
	}
	if markers == 0 {
		t.Fatalf("no marker after the write could be made: %v", w.ls("cnt"))
	}
	// Each file the cap took has its marker: 6 windows, none missing.
	if got := len(w.ls("cnt")); got != 6 {
		t.Fatalf("%d entries for 6 windows: %v", got, w.ls("cnt"))
	}
}

// dns writes in these directories and the agent trusts nothing there (B1-r1-7): what is not a
// regular named file is deleted where it lies, an empty file is no batch, dot files do not
// stay, one listing is bounded and the alert is not raised at every scan.
func TestHostileDirectoriesAreBounded(t *testing.T) {
	w := newWorld(t, nil)
	good, _ := w.logFile(ms(t0), 1, 100)
	valid := func(i int) string { return fmt.Sprintf("%013d-%016x-1.lb", ms(t0), 900+i) }
	// A directory with a valid name, with a file in it, and an empty one.
	for i, fill := range []bool{true, false} {
		d := filepath.Join(w.dir, "log", valid(i))
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
		if fill {
			if err := os.WriteFile(filepath.Join(d, "x"), []byte("x"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	// An empty file with a valid name: in no cap, so it would stay for good.
	w.put("log", valid(5), nil)
	// Hidden files: a fresh one is a write in progress, an old one and one dated in the far
	// future are leftovers.
	w.put("log", ".fresh.tmp", []byte("x"))
	w.put("log", ".old.tmp", []byte("x"))
	w.put("log", ".future.tmp", []byte("x"))
	if err := os.Mkdir(filepath.Join(w.dir, "log", ".dir"), 0o700); err != nil {
		t.Fatal(err)
	}
	old, future := time.Now().Add(-time.Hour), time.Now().Add(48*time.Hour)
	_ = os.Chtimes(filepath.Join(w.dir, "log", ".old.tmp"), old, old)
	_ = os.Chtimes(filepath.Join(w.dir, "log", ".future.tmp"), future, future)
	_ = os.Chtimes(filepath.Join(w.dir, "log", ".dir"), old, old)

	w.s.Scan()
	left := w.ls("log")
	sort.Strings(left)
	want := []string{".fresh.tmp", good}
	sort.Strings(want)
	if fmt.Sprint(left) != fmt.Sprint(want) {
		t.Fatalf("left in log: %v", left)
	}
	if n := w.al.Count(alert.SpoolBadFile); n != 1 {
		t.Fatalf("%d alerts for one scan, want 1", n)
	}
	w.s.Scan()
	if n := w.al.Count(alert.SpoolBadFile); n != 1 {
		t.Fatalf("%d alerts after a second scan within the minute", n)
	}

	// A listing is bounded: the agent reads no more than the limit, deletes what does not
	// belong, and the directory drains over the scans.
	w2 := newWorld(t, nil)
	w2.s.scanLimit = 50
	for i := range 130 {
		w2.put("log", fmt.Sprintf("%013d-%016x-1.lb", ms(t0), 5000+i), nil)
	}
	for range 5 {
		w2.s.Scan()
	}
	if got := len(w2.ls("log")); got != 0 {
		t.Fatalf("%d entries left after the scans", got)
	}
	if len(w2.ls("bad")) > maxBadFiles {
		t.Fatal("bad is not bounded")
	}
}

// A directory with more files than the agent lists is a backlog, not tampering (B1-r2-2,
// B1-r2-4): the oldest are deleted down to nine tenths of the bound, their rows are counted,
// spool_full is raised and spool_bad_file is not, and the next listing is whole.
func TestLongSpoolIsTrimmedNotCalledBad(t *testing.T) {
	w := newWorld(t, nil)
	w.s.scanLimit = 100
	for i := range 130 {
		w.logFile(ms(t0)+int64(i), 2, 50)
	}
	w.s.Scan()
	if n := w.al.Count(alert.SpoolBadFile); n != 0 {
		t.Fatalf("%d spool_bad_file for a long spool", n)
	}
	if n := w.al.Count(alert.SpoolFull); n != 1 {
		t.Fatalf("%d spool_full, want 1", n)
	}
	if got := len(w.ls("log")); got >= 130 {
		t.Fatalf("%d files left, nothing was trimmed", got)
	}
	if w.s.Stats().DroppedRows == 0 {
		t.Fatal("the deleted rows were not counted")
	}
	if st := w.s.Stats(); st.Bytes < uint64(w.s.limit(KindLog)) {
		t.Fatalf("a cut listing reported %d bytes, less than the cap", st.Bytes)
	}
	for range 4 { // the files that were not listed come into view and the directory settles inside the bound
		w.s.Scan()
	}
	if got := len(w.ls("log")); got > 100 || got < 80 {
		t.Fatalf("%d files after the scans, want between 80 and 100", got)
	}
}

// On a full disk no marker can be written, and the counter file must still go (B1-r2-5): its
// window is held in memory and the marker is written when there is room.
func TestFullDiskStillFreesCounterFiles(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.MaxCntBytes = 200 })
	full := true
	real := w.s.mark
	w.s.mark = func(start int64, window uint32) error {
		if full {
			return fmt.Errorf("create: %w", syscall.ENOSPC)
		}
		return real(start, window)
	}
	for i := range 6 {
		s := t0.Add(-time.Duration(60-i*5) * time.Minute).Unix()
		w.cntFile(s-s%300, 300)
	}
	w.s.Scan()
	if got := len(w.ls("cnt")); got >= 6 {
		t.Fatalf("nothing was freed on a full disk: %v", w.ls("cnt"))
	}
	if n := w.al.Count(alert.SpoolFull); n != 1 {
		t.Fatalf("%d spool_full, want 1", n)
	}
	full = false
	w.s.Scan()
	// One entry for each of the 6 windows: a file that stayed, or the marker that took its place.
	if got := len(w.ls("cnt")); got != 6 {
		t.Fatalf("%d entries for 6 windows: %v", got, w.ls("cnt"))
	}
	if w.s.lostWaiting() {
		t.Fatal("markers still wait after there was room")
	}
}
