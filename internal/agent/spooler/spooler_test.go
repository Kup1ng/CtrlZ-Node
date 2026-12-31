package spooler

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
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
		FS: func(string) (Room, error) { return Room{Free: 50 << 30, Total: 100 << 30}, nil }}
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
	// Over 4 MiB: deleted and not kept, since bad/ is under no byte cap.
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
	if n := len(w.ls("bad")); n != 7 {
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
	// The second cut listing in a row goes down to half, so the end is between that and the bound.
	if got := len(w.ls("log")); got > 100 || got < 50 {
		t.Fatalf("%d files after the scans, want between 50 and 100", got)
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

// Nothing that is not a file of dns stays in the spool or goes to bad/ with its bytes: bad/ is
// under no byte cap, and neither are dot files. Mutations caught: the size check of a listing
// or of toBad removed, a long file kept in bad/ (before the fix, or grown after its move), and
// the dot files judged by age alone.
func TestForeignAndOversizedFilesDoNotStay(t *testing.T) {
	w := newWorld(t, nil)
	good, _ := w.logFile(ms(t0), 1, 100)
	long := bytes.Repeat([]byte{1}, maxFileBytes+1)
	w.put("log", "long-and-badly-named", long)
	w.put("log", ".long.tmp", long)
	w.put("cnt", fmt.Sprintf("%013d-0300-%016x.cb", t0.Unix(), 1), long)
	w.put("bad", "from-before", long)
	// Odd names, each one a file of a kind the spool does not hold.
	odd := []string{"with space", "-rf", "name.lb.extra", "Zاسم", strings.Repeat("n", 200) + ".lb"}
	for _, n := range odd {
		w.put("log", n, []byte("x"))
	}
	w.s.Scan()
	if l := w.ls("log"); len(l) != 1 || l[0] != good {
		t.Fatalf("left in log: %v", l)
	}
	if l := w.ls("cnt"); len(l) != 0 {
		t.Fatalf("left in cnt: %v", l)
	}
	if n := len(w.ls("bad")); n != len(odd) {
		t.Fatalf("bad holds %d, want the %d short files: %v", n, len(odd), w.ls("bad"))
	}
	if st := w.s.Stats(); st.Bytes > 1<<10 {
		t.Fatalf("%d bytes counted", st.Bytes)
	}
	// The read of an upload finds a file that grew after the listing: deleted, not kept.
	grown, _ := w.logFile(ms(t0.Add(time.Second)), 1, 100)
	w.s.Scan()
	w.put("log", grown, long)
	for _, it := range w.s.TakeLogs(8) {
		if it.Name == grown {
			t.Fatal("a file over 4 MiB was offered")
		}
	}
	if _, err := os.Stat(filepath.Join(w.dir, "log", grown)); err == nil || len(w.ls("bad")) != len(odd) {
		t.Fatalf("the grown file was kept: %v", w.ls("bad"))
	}
}

// Dot files are in no cap, so only a handful of young ones may wait. Mutations caught: the
// bound of the count removed, and one bound shared by both directories.
func TestYoungDotFilesAreBounded(t *testing.T) {
	w := newWorld(t, nil)
	for i := range maxHidden + 20 {
		w.put("log", fmt.Sprintf(".%d.tmp", i), []byte("x"))
		w.put("cnt", fmt.Sprintf(".%d.tmp", i), []byte("x"))
	}
	w.s.Scan()
	for _, d := range []string{"log", "cnt"} {
		if n := len(w.ls(d)); n != maxHidden {
			t.Errorf("%s: %d dot files stay, want %d", d, n, maxHidden)
		}
	}
}

// A directory the agent cannot remove is told to the admin, at most once an hour, and the
// scan goes on. Mutations caught: the error of the removal dropped again, an alert at every
// scan, and a scan that stops at the directory.
func TestADirectoryTheAgentCannotRemoveIsReported(t *testing.T) {
	w := newWorld(t, nil)
	denied := true
	real := w.s.rmAll
	w.s.rmAll = func(name string) error {
		if denied {
			return &os.PathError{Op: "unlinkat", Path: name, Err: os.ErrPermission}
		}
		return real(name)
	}
	for _, d := range []string{"log", "cnt"} {
		if err := os.Mkdir(filepath.Join(w.dir, d, "theirs"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(w.dir, d, "theirs", "x"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	good, _ := w.logFile(ms(t0), 1, 100)
	w.s.Scan()
	w.s.Scan()
	if n := w.al.Count(alert.SpoolStuck); n != 1 {
		t.Fatalf("%d spool_stuck, want 1", n)
	}
	if got := w.s.TakeLogs(8); len(got) != 1 || got[0].Name != good {
		t.Fatalf("the files beside the directory were not offered: %d", len(got))
	}
	w.advance(fullAlertEvery)
	w.s.Scan()
	if n := w.al.Count(alert.SpoolStuck); n != 2 {
		t.Fatalf("%d spool_stuck an hour later, want 2", n)
	}
	denied = false
	w.s.Scan()
	if l := w.ls("cnt"); len(l) != 0 {
		t.Fatalf("left once it could be removed: %v", l)
	}
}

// A file small enough to pass for a lost marker is in no byte cap, so a listing that is cut
// takes the oldest of them too. Mutations caught: markers exempt from trimCount (the directory
// never comes inside the bound), and markers taken while sealed files could go.
func TestAFloodOfMarkersIsTrimmed(t *testing.T) {
	w := newWorld(t, nil)
	w.s.scanLimit = 100
	base := t0.Add(-time.Hour).Unix()
	base -= base % 300
	for i := range 140 {
		w.put("cnt", fmt.Sprintf("%013d-0300-%016x.cb", base+int64(i), i+1), []byte("tiny"))
	}
	for range 6 { // a cut listing takes a tenth of the bound at each scan
		w.s.Scan()
	}
	if got := len(w.ls("cnt")); got > 100 || got < 80 {
		t.Fatalf("%d markers after the scans, want between 80 and 100", got)
	}

	w2 := newWorld(t, nil)
	w2.s.scanLimit = 100
	w2.s.mark = func(int64, uint32) error { return nil } // no marker takes a dropped file's place
	for i := range 50 {
		w2.put("cnt", fmt.Sprintf("%013d-0300-%016x.cb", base+int64(i), i+1), []byte("tiny"))
	}
	for i := range 80 {
		w2.cntFile(base+300+int64(i), 300)
	}
	w2.s.Scan()
	markers := 0
	for _, f := range w2.ls("cnt") {
		if fi, err := os.Stat(filepath.Join(w2.dir, "cnt", f)); err == nil && fi.Size() < markerBytes {
			markers++
		}
	}
	if markers != 50 {
		t.Fatalf("%d of 50 markers stayed while sealed files could go", markers)
	}
}

// Short is what tells the agent that room went where no listing shows it. Mutations caught: a
// disk with room, or one the listed spool fills, taken for short; the floor gone or not scaled
// to a small disk; a disk with no inode left taken for a healthy one, and a filesystem that
// counts no inodes for one with none; and an unreadable filesystem taken for a full one.
func TestShortIsRoomTheSpoolDoesNotAccountFor(t *testing.T) {
	const gib = 1 << 30
	var room Room
	var fsErr error
	s, err := New(Config{Dir: t.TempDir(), Now: time.Now, FS: func(string) (Room, error) { return room, fsErr }})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	b := func(free, total uint64) Room { return Room{Free: free, Total: total} }
	inodes := func(free, all uint64) Room {
		return Room{Free: 50 * gib, Total: 100 * gib, FreeFiles: free, Files: all}
	}
	cases := []struct {
		name  string
		room  Room
		held  int64
		files int
		want  bool
	}{
		{"room to spare", b(2*gib, 100*gib), 0, 0, false},
		{"at the floor", b(gib, 100*gib), 0, 0, false},
		{"under the floor, nothing listed", b(gib-1, 100*gib), 0, 0, true},
		{"the spool is under half of what is used", b(gib/2, 100*gib), 20 * gib, 1, true},
		{"the spool is most of what is used", b(gib/2, 100*gib), 60 * gib, 1, false},
		{"a small disk with a twentieth free", b(gib/2, 10*gib), 0, 0, false},
		{"a small disk under a twentieth", b(gib/2-1, 10*gib), 0, 0, true},
		{"a twentieth of the inodes free", inodes(50_000, 1_000_000), 0, 0, false},
		{"no inode left, nothing listed", inodes(0, 1_000_000), 0, 0, true},
		{"no inode left, the spool is under half", inodes(49_999, 1_000_000), 0, 400_000, true},
		{"no inode left, the spool is most of them", inodes(0, 1_000_000), 0, 600_000, false},
		{"a filesystem that counts no inodes", inodes(0, 0), 0, 0, false},
	}
	for _, c := range cases {
		room = c.room
		s.mu.Lock()
		s.listed = [2]listing{{held: c.held, files: c.files}, {}}
		s.mu.Unlock()
		if got := s.Short(); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
	// Twice the floor of both is clear of the line; anything less is not. Mutation caught: one
	// floor, or the inodes left out.
	for _, c := range []struct {
		name string
		room Room
		want bool
	}{
		{"twice the floor", b(2*gib, 100*gib), true},
		{"just above the floor", b(gib+1, 100*gib), false},
		{"few inodes", inodes(60_000, 1_000_000), false},
		{"inodes to spare", inodes(100_000, 1_000_000), true},
	} {
		room = c.room
		if got := s.Roomy(); got != c.want {
			t.Errorf("%s: roomy %v, want %v", c.name, got, c.want)
		}
	}
	room, fsErr = b(0, 100*gib), errors.New("statfs")
	if s.Short() || s.Roomy() {
		t.Error("a filesystem that could not be asked was judged")
	}
}

// counterFiles counts cnt/ and the files of it that are small enough to be lost markers.
func (w *world) counterFiles() (all, markers int) {
	for _, f := range w.ls("cnt") {
		all++
		if fi, err := os.Stat(filepath.Join(w.dir, "cnt", f)); err == nil && fi.Size() < markerBytes {
			markers++
		}
	}
	return all, markers
}

// A dns that was taken over floods cnt/ with files too long to pass for markers, under valid
// names. With the real marker writer the directory must still shrink: a marker for each file
// taken would leave it as long as before and use up the inodes (NUNITS-S2-1). Mutations caught:
// a marker for every file of a cut listing, no bound on the markers of a run of them, a cut
// listing that only ever takes a tenth (ten new files a scan then hold the directory where it
// is), and the bound still in force once the listing is whole again.
func TestAFloodOfCounterFilesShrinks(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.ScanLimit = 100 })
	base := t0.Add(-time.Hour).Unix()
	next := 0
	flood := func(n int) {
		for range n {
			next++
			w.put("cnt", fmt.Sprintf("%013d-0300-%016x.cb", base+int64(next), next), make([]byte, markerBytes))
		}
	}
	flood(400)
	for range 12 {
		w.s.Scan()
	}
	all, markers := w.counterFiles()
	if all > 100 || all < 50 {
		t.Fatalf("%d files after the scans, want between 50 and 100", all)
	}
	if markers != 10 { // a tenth of the bound
		t.Fatalf("%d markers for one run of cut listings, want 10", markers)
	}
	for range 30 {
		flood(10)
		w.s.Scan()
	}
	if all, _ := w.counterFiles(); all > 150 {
		t.Fatalf("%d files under a flood of ten a scan", all)
	}

	// The next listing is whole, and a file it drops leaves its marker again.
	w2 := newWorld(t, func(c *Config) { c.ScanLimit = 100 })
	for i := range 130 {
		w2.put("cnt", fmt.Sprintf("%013d-0300-%016x.cb", base+int64(i), i+1), make([]byte, markerBytes))
	}
	for range 4 {
		w2.s.Scan()
	}
	old := t0.Add(-31 * 24 * time.Hour).Unix()
	w2.put("cnt", fmt.Sprintf("%013d-0300-%016x.cb", old, 9999), make([]byte, markerBytes))
	w2.s.Scan()
	found := false
	for _, f := range w2.ls("cnt") {
		found = found || strings.HasPrefix(f, fmt.Sprintf("%013d-0300-", old)) && !strings.HasSuffix(f, fmt.Sprintf("%016x.cb", 9999))
	}
	if !found {
		t.Fatalf("no marker for a window dropped from a whole listing: %d files", len(w2.ls("cnt")))
	}
}

// Files of one window leave one marker between them. Mutation caught: the set of marked windows
// not asked.
func TestACutListingMarksAWindowOnce(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.ScanLimit = 100 })
	start := t0.Add(-time.Hour).Unix()
	for i := range 110 {
		w.put("cnt", fmt.Sprintf("%013d-0300-%016x.cb", start, i+1), make([]byte, markerBytes))
	}
	w.s.Scan()
	if all, markers := w.counterFiles(); markers != 1 || all >= 110 {
		t.Fatalf("%d files and %d markers, want one marker and fewer files", all, markers)
	}
}

// A directory that stays too long to list, scan after scan, is a writer the agent cannot keep up
// with. Mutations caught: no count of cut listings, one that a whole listing does not end, and a
// bound of one scan (a backlog after an outage is cut once).
func TestAListingThatStaysCutIsAnOverrun(t *testing.T) {
	w := newWorld(t, func(c *Config) { c.ScanLimit = 10 })
	next := 0
	for i := range overrunScans {
		for range 12 {
			next++
			w.put("log", fmt.Sprintf("%013d-%016x-1.lb", ms(t0), next), []byte("x"))
		}
		w.s.Scan()
		if got, want := w.s.Overrun(), i == overrunScans-1; got != want {
			t.Fatalf("scan %d: overrun %v, want %v", i+1, got, want)
		}
	}
	for _, f := range w.ls("log") {
		if err := os.Remove(filepath.Join(w.dir, "log", f)); err != nil {
			t.Fatal(err)
		}
	}
	w.s.Scan()
	if w.s.Overrun() {
		t.Fatal("still an overrun with a listing that is whole")
	}
}

// On a small state disk both caps are a share of it, or the spool alone could fill the disk
// while each directory stays inside its own (NUNITS-S3-3). Mutations caught: the fixed 4 GiB
// of the counters kept on a small disk, a share taken of a large disk too, and a set cap
// overridden by the share.
func TestBothCapsAreAShareOfASmallDisk(t *testing.T) {
	var total uint64 = 10 << 30
	fsOf := func(c *Config) {
		c.FS = func(string) (Room, error) { return Room{Free: total, Total: total}, nil }
	}
	w := newWorld(t, fsOf)
	for _, k := range []Kind{KindLog, KindCnt} {
		if got := w.s.limit(k); got != 2<<30 {
			t.Errorf("%s cap on a 10 GiB disk: %d", k.dir(), got)
		}
	}
	total = 1 << 40
	if l, c := w.s.limit(KindLog), w.s.limit(KindCnt); l != maxLogBytes || c != maxCntBytes {
		t.Errorf("caps on a large disk: %d and %d", l, c)
	}
	total = 10 << 30
	w = newWorld(t, func(c *Config) { fsOf(c); c.MaxCntBytes = 3 << 30 })
	if got := w.s.limit(KindCnt); got != 3<<30 {
		t.Errorf("a set cap: %d", got)
	}
}
