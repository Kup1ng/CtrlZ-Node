package catalog

// T-519: the memory and the lookup time of a node whose New Domains table holds
// 11,000,000 names, the size the list was planned for. With CTRLZ_SCALE=1
// (scripts/table-scale.sh, on a GitHub runner with Linux) it runs at that size and
// fails on the limits below; without it, a run of 20,000 names keeps the same
// path working and judges only the answers.
//
// The tables are written by the shared stream writers as the Panel's compiler
// writes them (p6-catalog 6): the two modes of New Domains as filter tables, and
// the category table merged from the broader one, which holds every name of it
// again. The catalogue manager installs them from a source, as on a node, and the
// set is opened as dns opens it. The limits are of memory and of a search in a
// sorted file: neither depends much on the hardware.

import (
	"bufio"
	"context"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"

	"github.com/Kup1ng/CtrlZ-Node/internal/catalog/catalogtest"
)

const (
	scaleNames = 11_000_000
	smokeNames = 20_000

	// The limits (T-519). Resident memory of one set may be its files and a
	// quarter more, plus room for the process's own; during a swap two sets are
	// mapped. The Go heap holds nothing of the tables.
	scaleRSSSlack  = 32 << 20
	scaleHeapLimit = 16 << 20
	scaleLookupP99 = 10 * time.Microsecond
	scaleOpenLimit = 10 * time.Second
	// Lookups are timed in batches and the median batch is judged, so one pause of
	// a shared runner is not a verdict.
	scaleBatches = 10

	newDomainsFilter = 15 // the wire id of the filter, and its category bit
)

var (
	scaleWeek  = policy.FilterWire(newDomainsFilter, 1)
	scaleMonth = policy.FilterWire(newDomainsFilter, 2)
)

// scaleName writes the wire form of the listed name i, d<8 digits>.test, under
// the label www when sub is set.
func scaleName(buf []byte, i int, sub bool) []byte {
	buf = buf[:0]
	if sub {
		buf = append(buf, 3, 'w', 'w', 'w')
	}
	buf = append(buf, 9, 'd', 0, 0, 0, 0, 0, 0, 0, 0)
	for p, v := len(buf)-1, i; p >= len(buf)-8; p, v = p-1, v/10 {
		buf[p] = byte('0' + v%10)
	}
	return append(buf, 4, 't', 'e', 's', 't', 0)
}

// hubDir is the hub's files on disk, named by hash: nothing of them is held in
// this process's memory.
type hubDir string

func (h hubDir) OpenAt(_ context.Context, hash [32]byte, offset uint64, limit int64) (io.ReadCloser, error) {
	f, err := os.Open(PathOf(string(h), hash))
	if err != nil {
		return nil, err
	}
	if _, err := f.Seek(int64(offset), io.SeekStart); err != nil {
		_ = f.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{io.LimitReader(f, limit), f}, nil
}

// add writes one table into the hub and returns its reference.
func (h hubDir) add(t *testing.T, kind policyv1.TableKind, wireID uint32, write func(io.Writer) error) *policyv1.TableRef {
	t.Helper()
	f, err := os.CreateTemp(string(h), "new-*")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sum := sha256.New()
	b := bufio.NewWriterSize(io.MultiWriter(f, sum), 1<<20)
	if err := write(b); err != nil {
		t.Fatal(err)
	}
	if err := b.Flush(); err != nil {
		t.Fatal(err)
	}
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	hash := [32]byte(sum.Sum(nil))
	if err := os.Rename(f.Name(), PathOf(string(h), hash)); err != nil {
		t.Fatal(err)
	}
	return &policyv1.TableRef{Kind: kind, WireId: wireID, Hash: hash[:], Size: uint64(info.Size())}
}

// scaleVersion puts one catalogue version into the hub: the small world of
// catalogtest, the two New Domains modes with the names [first, first+n), and the
// category table merged from the month.
func scaleVersion(t *testing.T, hub hubDir, version uint64, seed byte, first, n int) *policyv1.CatalogRef {
	t.Helper()
	w := catalogtest.New(t, version, seed)
	w.Install(t, string(hub))
	ref := w.Ref
	// The category table of the small world gives way to the merged one.
	ref.Tables = slices.DeleteFunc(ref.Tables, func(tr *policyv1.TableRef) bool {
		return tr.Kind == policyv1.TableKind_TABLE_KIND_CATEGORY
	})

	month := make([]uint64, n)
	buf := make([]byte, 0, 64)
	for i := range month {
		month[i] = names.SuffixKey(names.Hash64(w.Key, scaleName(buf, first+i, false)))
	}
	slices.Sort(month)
	month = slices.Compact(month)
	// Last Week is the first of the four files of Last Month (p6-catalog 7).
	week := make([]uint64, 0, len(month)/4+1)
	for i := 0; i < len(month); i += 4 {
		week = append(week, month[i])
	}
	filter := func(keys []uint64) func(io.Writer) error {
		return func(out io.Writer) error { return gtable.WriteKeys(out, gtable.KindFilter, version, w.Key, 2, keys) }
	}
	wk := hub.add(t, policyv1.TableKind_TABLE_KIND_FILTER, scaleWeek, filter(week))
	mo := hub.add(t, policyv1.TableKind_TABLE_KIND_FILTER, scaleMonth, filter(month))

	data, err := os.ReadFile(PathOf(string(hub), [32]byte(mo.Hash)))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := gtable.Open(data)
	if err != nil {
		t.Fatal(err)
	}
	cat := hub.add(t, policyv1.TableKind_TABLE_KIND_CATEGORY, 0, func(out io.Writer) error {
		return gtable.WriteCategories(out, version, w.Key, []gtable.CategoryInput{{Filter: merged, Mask: 1 << (newDomainsFilter - 1)}})
	})
	ref.Tables = append(ref.Tables, wk, mo, cat)
	return ref
}

// scaleLookup walks the suffixes of n as the evaluator does, in the month's
// filter table and in the category table.
func scaleLookup(c *policy.Catalog, filter *gtable.Table, n *names.Name) (blocked, categorised bool) {
	for k := min(n.Labels(), filter.MaxLabels()); k >= 1 && !blocked; k-- {
		h := names.Hash64(c.Key, n.SuffixWire(k))
		blocked = (k == n.Labels() && filter.Contains(names.ExactKey(h))) || filter.Contains(names.SuffixKey(h))
	}
	for k := min(n.Labels(), c.Category.MaxLabels()); k >= 1 && !categorised; k-- {
		h := names.Hash64(c.Key, n.SuffixWire(k))
		if k == n.Labels() {
			_, _, categorised = c.Category.Category(names.ExactKey(h))
		}
		if !categorised {
			_, _, categorised = c.Category.Category(names.SuffixKey(h))
		}
	}
	return blocked, categorised
}

// scaleLookups looks up count names starting at first, under www, and returns
// the median batch's p50 and p99. listed says what every answer must be.
func scaleLookups(t *testing.T, set *Set, first, count int, listed bool, lat []time.Duration) (p50, p99 time.Duration) {
	t.Helper()
	c := set.Policy.Cat
	filter := c.Filters[scaleMonth]
	if filter == nil || c.Category == nil {
		t.Fatal("the set has no New Domains or no category table")
	}
	var p50s, p99s []time.Duration
	buf := make([]byte, 0, 64)
	per := count / scaleBatches
	wrong := 0
	for b := range scaleBatches {
		lat = lat[:0]
		for i := range per {
			// Spread over the whole table rather than its first names.
			at := first + (b*per+i)*7919%count
			n, err := names.FromCanonicalWire(scaleName(buf, at, true))
			if err != nil {
				t.Fatal(err)
			}
			t0 := time.Now()
			blocked, categorised := scaleLookup(c, filter, &n)
			lat = append(lat, time.Since(t0))
			if blocked != listed || categorised != listed {
				wrong++
			}
		}
		slices.Sort(lat)
		p50s, p99s = append(p50s, lat[len(lat)/2]), append(p99s, lat[len(lat)*99/100])
	}
	if wrong != 0 {
		t.Fatalf("%d of %d names answered wrong, listed=%v", wrong, count, listed)
	}
	slices.Sort(p50s)
	slices.Sort(p99s)
	return p50s[scaleBatches/2], p99s[scaleBatches/2]
}

// procMemory is a figure of /proc/self/status in bytes, VmRSS or VmHWM. It is 0
// where there is no /proc, which only the small run allows.
func procMemory(field string) int64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for line := range strings.Lines(string(b)) {
		if v, ok := strings.CutPrefix(line, field+":"); ok {
			kb, err := strconv.ParseInt(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "kB")), 10, 64)
			if err == nil {
				return kb << 10
			}
		}
	}
	return 0
}

func heapInUse() int64 {
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	return int64(m.HeapAlloc)
}

// Mutations caught at full size: a table read into memory instead of mapped, or
// an index built over it (heap and resident memory), a lookup that scans instead
// of searching (p99), a swap that keeps the old mapping (resident memory after
// it), and an open that does work per entry far beyond reading it (open time).
func TestNewDomainsAtScale(t *testing.T) {
	n, lookups, judged := smokeNames, smokeNames/2, os.Getenv("CTRLZ_SCALE") == "1"
	if judged {
		n, lookups = scaleNames, 1_000_000
		if procMemory("VmRSS") == 0 {
			t.Fatal("CTRLZ_SCALE needs Linux: resident memory is read from /proc")
		}
	}
	root := t.TempDir()
	hub, dir := hubDir(filepath.Join(root, "hub")), filepath.Join(root, "catalog")
	for _, d := range []string{string(hub), dir} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	// Both versions are written first, so what follows is only the node's work.
	// The second has a tenth of the names new, and its own key.
	v1 := scaleVersion(t, hub, 1, 10, 0, n)
	v2 := scaleVersion(t, hub, 2, 60, n/10, n)
	var files int64
	for _, tr := range v1.Tables {
		files += int64(tr.Size)
	}

	var served *policyv1.CatalogRef
	m := New(Config{
		Dir: dir, Source: hub, Decoder: "scale", FreeBytes: FreeBytes,
		Serve: func(ref *policyv1.CatalogRef, _ []string) error { served = ref; return nil },
	})
	install := func(ref *policyv1.CatalogRef) (*Set, time.Duration, time.Duration) {
		served = nil
		start := time.Now()
		m.SetTarget(ref)
		if err := m.Converge(context.Background()); err != nil {
			t.Fatalf("converge: %v", err)
		}
		converge := time.Since(start)
		if served == nil || served.CatalogVersion != ref.CatalogVersion {
			t.Fatalf("the manager did not serve version %d", ref.CatalogVersion)
		}
		start = time.Now()
		set, err := Open(dir, served, OpenOptions{})
		if err != nil {
			t.Fatalf("open: %v", err)
		}
		return set, converge, time.Since(start)
	}

	lat := make([]time.Duration, 0, lookups/scaleBatches)
	debug.FreeOSMemory()
	rss0, heap0 := procMemory("VmRSS"), heapInUse()

	set, converge, open := install(v1)
	debug.FreeOSMemory()
	rssOpen := procMemory("VmRSS") - rss0
	hit50, hit99 := scaleLookups(t, set, 0, lookups, true, lat)
	miss50, miss99 := scaleLookups(t, set, 3*n, lookups, false, lat)
	debug.FreeOSMemory()
	rssLooked := procMemory("VmRSS") - rss0
	heap := heapInUse() - heap0

	// The swap: the new set is fetched, judged and opened while the old one is
	// still mapped, as dns holds it until no query can be using it.
	// VmHWM starts again from VmRSS; without that it still holds what writing the
	// tables took.
	if err := os.WriteFile("/proc/self/clear_refs", []byte("5"), 0o200); err != nil && judged {
		t.Fatalf("reset the peak: %v", err)
	}
	next, converge2, open2 := install(v2)
	peak := procMemory("VmHWM") - rss0
	scaleLookups(t, next, n/10, lookups/10, true, lat)
	if err := set.Close(); err != nil {
		t.Fatal(err)
	}
	debug.FreeOSMemory()
	rssAfter := procMemory("VmRSS") - rss0
	if err := next.Close(); err != nil {
		t.Fatal(err)
	}

	fmt.Printf("SCALE case=memory names=%d file_bytes=%d rss_open=%d rss_looked=%d heap_growth=%d swap_peak=%d rss_after_swap=%d converge=%s swap_converge=%s open=%s swap_open=%s\n",
		n, files, rssOpen, rssLooked, heap, peak, rssAfter, converge.Round(time.Millisecond), converge2.Round(time.Millisecond), open.Round(time.Millisecond), open2.Round(time.Millisecond))
	fmt.Printf("SCALE case=lookup names=%d lookups=%d hit_p50=%s hit_p99=%s miss_p50=%s miss_p99=%s cpus=%d\n",
		n, lookups, hit50, hit99, miss50, miss99, runtime.NumCPU())
	if !judged {
		return
	}

	limit := files + files/4 + scaleRSSSlack
	for what, got := range map[string]int64{"after the open": rssOpen, "after the lookups": rssLooked, "after the swap": rssAfter} {
		if got > limit {
			t.Errorf("resident memory %s grew by %d bytes, limit %d (files %d)", what, got, limit, files)
		}
	}
	if peak > 2*limit {
		t.Errorf("resident memory peaked at %d bytes more during the swap, limit %d", peak, 2*limit)
	}
	// A figure of 0 or less would mean the reading is broken, not that the tables
	// cost nothing: they are touched in full at the open.
	if rssOpen < files/2 {
		t.Errorf("resident memory grew by only %d bytes for %d bytes of tables: the measure is wrong", rssOpen, files)
	}
	if heap > scaleHeapLimit {
		t.Errorf("the Go heap grew by %d bytes, limit %d", heap, scaleHeapLimit)
	}
	for what, got := range map[string]time.Duration{"listed": hit99, "unlisted": miss99} {
		if got > scaleLookupP99 {
			t.Errorf("p99 of a lookup of a %s name is %s, limit %s", what, got, scaleLookupP99)
		}
	}
	if open > scaleOpenLimit || open2 > scaleOpenLimit {
		t.Errorf("the open took %s and %s, limit %s", open, open2, scaleOpenLimit)
	}
}
