package geo

import (
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// The files are built in memory by mmdbwriter, so the repository carries no binary.

var _ policy.GeoView = (*Geo)(nil)

type entry struct {
	cidr string
	rec  mmdbtype.DataType
}

type spec struct {
	typ       string
	ipVersion int
	entries   []entry
}

type sink []byte

func (s *sink) Write(p []byte) (int, error) { *s = append(*s, p...); return len(p), nil }

func (s spec) write(t *testing.T, dir, name string) string {
	t.Helper()
	if s.ipVersion == 0 {
		s.ipVersion = 6
	}
	w, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType: s.typ,
		IPVersion:    s.ipVersion,
		RecordSize:   24,
		BuildEpoch:   time.Now().Add(-time.Hour).Unix(),
		Description:  map[string]string{"en": "fixture"},
		Languages:    []string{"en"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range s.entries {
		_, n, err := net.ParseCIDR(e.cidr)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Insert(n, e.rec); err != nil {
			t.Fatal(err)
		}
	}
	var b sink
	if _, err := w.WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func country(code string) mmdbtype.DataType {
	return mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.String(code)}}
}

func asn(n uint32) mmdbtype.DataType {
	return mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint32(n), "autonomous_system_organization": mmdbtype.String("Org")}
}

func goodPair(t *testing.T, dir string, ir string) (string, string) {
	t.Helper()
	c := spec{typ: "DBIP-Country-Lite", entries: []entry{{"91.99.0.0/16", country(ir)}, {"8.8.8.0/24", country("US")}, {"2a00:1450::/32", country("IE")}}}.write(t, dir, "country.mmdb")
	a := spec{typ: "DBIP-ASN-Lite", entries: []entry{{"8.8.8.0/24", asn(15169)}, {"2a00:1450::/32", asn(15169)}}}.write(t, dir, "asn.mmdb")
	return c, a
}

type retired struct{ cs []io.Closer }

func (r *retired) retire(_ time.Duration, c io.Closer) { r.cs = append(r.cs, c) }

func newGeo(t *testing.T) (*Geo, *retired) {
	t.Helper()
	g, r := New(), &retired{}
	g.retire = r.retire
	t.Cleanup(func() {
		g.Close() // retires the pair in use into r.cs
		for _, c := range r.cs {
			_ = c.Close()
		}
	})
	return g, r
}

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestAnswersCountryAndASN(t *testing.T) {
	dir := t.TempDir()
	c, a := goodPair(t, dir, "IR")
	g, _ := newGeo(t)
	if err := g.Open(c, a); err != nil {
		t.Fatal(err)
	}
	if got := g.Country(ip("91.99.1.1")); got != [2]byte{'I', 'R'} {
		t.Errorf("country %q", got)
	}
	if got := g.Country(ip("2a00:1450::1")); got != [2]byte{'I', 'E'} {
		t.Errorf("v6 country %q", got)
	}
	if got := g.Country(ip("::ffff:8.8.8.8")); got != [2]byte{'U', 'S'} {
		t.Errorf("mapped %q", got)
	}
	if g.ASN(ip("8.8.8.8")) != 15169 || g.ASN(ip("2a00:1450::1")) != 15169 {
		t.Error("asn")
	}
	// Unknown addresses, the zero address and a zoned one never fail.
	if g.Country(ip("9.9.9.9")) != ([2]byte{}) || g.ASN(ip("9.9.9.9")) != 0 {
		t.Error("an address with no record must be unknown")
	}
	if g.Country(netip.Addr{}) != ([2]byte{}) || g.ASN(netip.Addr{}) != 0 {
		t.Error("the zero address must be unknown")
	}
	if g.Country(ip("fe80::1%eth0")) != ([2]byte{}) {
		t.Error("a zoned address must be unknown")
	}
}

func TestNoFilesMeansUnknown(t *testing.T) {
	g, _ := newGeo(t)
	if g.Country(ip("8.8.8.8")) != ([2]byte{}) || g.ASN(ip("8.8.8.8")) != 0 {
		t.Fatal("a Geo with no pair must answer unknown")
	}
}

func TestACountryOverTwoLettersOrNotCapitalsIsUnknown(t *testing.T) {
	dir := t.TempDir()
	c := spec{typ: "DBIP-Country-Lite", entries: []entry{
		{"1.0.0.0/24", country("USA")}, {"2.0.0.0/24", country("us")}, {"3.0.0.0/24", country("DE")},
		{"4.0.0.0/24", mmdbtype.Map{"country": mmdbtype.Map{"iso_code": mmdbtype.Uint32(5)}}},
		{"5.0.0.0/24", mmdbtype.String(strings.Repeat("x", 5000))}, // a record that is not a map
	}}.write(t, dir, "c.mmdb")
	a := spec{typ: "DBIP-ASN-Lite", entries: []entry{
		{"1.0.0.0/24", mmdbtype.Map{"autonomous_system_number": mmdbtype.Uint64(1 << 40)}}, // does not fit 32 bits
		{"3.0.0.0/24", asn(7)},
	}}.write(t, dir, "a.mmdb")
	g, _ := newGeo(t)
	if err := g.Open(c, a); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"1.0.0.1", "2.0.0.1", "4.0.0.1", "5.0.0.1"} {
		if g.Country(ip(s)) != ([2]byte{}) {
			t.Errorf("%s: a bad code was returned", s)
		}
	}
	if g.Country(ip("3.0.0.1")) != [2]byte{'D', 'E'} || g.ASN(ip("3.0.0.1")) != 7 {
		t.Error("the good record was lost")
	}
	if g.ASN(ip("1.0.0.1")) != 0 {
		t.Error("an AS number above 32 bits was returned")
	}
}

func TestOpenRefusesBadFilesAndKeepsThePairInUse(t *testing.T) {
	dir := t.TempDir()
	c, a := goodPair(t, dir, "IR")
	g, r := newGeo(t)
	if err := g.Open(c, a); err != nil {
		t.Fatal(err)
	}
	good, _ := os.ReadFile(c)
	cases := map[string]func() (string, string){
		"missing country": func() (string, string) { return filepath.Join(dir, "nope.mmdb"), a },
		"missing asn":     func() (string, string) { return c, filepath.Join(dir, "nope.mmdb") },
		"a directory":     func() (string, string) { return dir, a },
		"empty file":      func() (string, string) { return write(t, dir, "empty.mmdb", nil), a },
		"garbage":         func() (string, string) { return write(t, dir, "g.mmdb", []byte(strings.Repeat("junk", 500))), a },
		"truncated":       func() (string, string) { return write(t, dir, "t.mmdb", good[:len(good)/2]), a },
		"truncated asn":   func() (string, string) { return c, write(t, dir, "ta.mmdb", good[:40]) },
		"wrong type": func() (string, string) {
			return spec{typ: "GeoLite2-Country", entries: []entry{{"8.8.8.0/24", country("US")}}}.write(t, dir, "wt.mmdb"), a
		},
		"asn offered as country": func() (string, string) { return a, a },
		"country offered as asn": func() (string, string) { return c, c },
		"ip version 4": func() (string, string) {
			return spec{typ: "DBIP-Country-Lite", ipVersion: 4, entries: []entry{{"8.8.8.0/24", country("DE")}}}.write(t, dir, "v4.mmdb"), a
		},
	}
	for name, f := range cases {
		cp, ap := f()
		if err := g.Open(cp, ap); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
		if g.Country(ip("91.99.1.1")) != [2]byte{'I', 'R'} || g.ASN(ip("8.8.8.8")) != 15169 {
			t.Errorf("%s: the pair in use was lost", name)
		}
	}
	if len(r.cs) != 0 {
		t.Fatal("a refused open retired the pair in use")
	}
}

func write(t *testing.T, dir, name string, b []byte) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestASecondFileThatIsGoodButTheFirstIsNotLeavesNoReaderOpen(t *testing.T) {
	dir := t.TempDir()
	c, a := goodPair(t, dir, "IR")
	g, _ := newGeo(t)
	// The country file is good and the ASN file is not: the country reader that was opened must be closed again.
	if err := g.Open(c, write(t, dir, "bad.mmdb", []byte("nope"))); err == nil {
		t.Fatal("accepted")
	}
	if g.cur.Load() != nil {
		t.Fatal("a half pair was stored")
	}
	if err := g.Open(c, a); err != nil {
		t.Fatal(err)
	}
}

func TestOpenRefusesALinkAndAnOversizeFile(t *testing.T) {
	dir := t.TempDir()
	c, a := goodPair(t, dir, "IR")
	g, _ := newGeo(t)
	link := filepath.Join(dir, "link.mmdb")
	if err := os.Symlink(c, link); err == nil {
		if err := g.Open(link, a); !errors.Is(err, ErrRefused) {
			t.Errorf("a link was followed: %v", err)
		}
	}
	// A sparse file over the cap is refused by its size before the library sees it.
	big := filepath.Join(dir, "big.mmdb")
	f, err := os.Create(big)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(maxFile + 1); err != nil {
		t.Skip("no sparse files here")
	}
	_ = f.Close()
	if err := g.Open(big, a); !errors.Is(err, ErrRefused) {
		t.Errorf("an oversize file was taken: %v", err)
	}
}

func TestSwapKeepsTheOldPairOpenUntilItIsRetired(t *testing.T) {
	dir := t.TempDir()
	c, a := goodPair(t, dir, "IR")
	g, r := newGeo(t)
	if err := g.Open(c, a); err != nil {
		t.Fatal(err)
	}
	old := g.cur.Load()
	dir2 := t.TempDir()
	c2, a2 := goodPair(t, dir2, "DE") // the same range is Germany in the new month
	if err := g.Open(c2, a2); err != nil {
		t.Fatal(err)
	}
	if got := g.Country(ip("91.99.1.1")); got != [2]byte{'D', 'E'} {
		t.Fatalf("after the swap %q", got)
	}
	if len(r.cs) != 1 {
		t.Fatalf("%d pairs retired", len(r.cs))
	}
	// The old pair still answers until the delayed close runs, so a query that began on it finishes.
	var rec countryRecord
	if err := old.country.Lookup(ip("91.99.1.1")).Decode(&rec); err != nil || rec.Country.Code != "IR" {
		t.Fatalf("the old pair closed early: %v", err)
	}
	for _, c := range r.cs {
		_ = c.Close()
	}
	if err := old.country.Lookup(ip("91.99.1.1")).Decode(&rec); err == nil {
		t.Fatal("the old pair was never closed")
	}
	if g.Country(ip("91.99.1.1")) != [2]byte{'D', 'E'} {
		t.Fatal("closing the old pair hurt the new one")
	}
	if g.retire == nil || CloseDelay != 60*time.Second {
		t.Fatal("the delay is 60 s")
	}
}

func TestCloseMakesEveryAnswerUnknown(t *testing.T) {
	dir := t.TempDir()
	c, a := goodPair(t, dir, "IR")
	g, _ := newGeo(t)
	if err := g.Open(c, a); err != nil {
		t.Fatal(err)
	}
	g.Close()
	if g.Country(ip("91.99.1.1")) != ([2]byte{}) || g.ASN(ip("8.8.8.8")) != 0 {
		t.Fatal("answered after Close")
	}
}

// A reader that was closed under a lookup, which is what a pair retired too early would be, gives
// unknown and never a panic.
func TestALookupOnAClosedReaderIsUnknown(t *testing.T) {
	dir := t.TempDir()
	c, a := goodPair(t, dir, "IR")
	g, _ := newGeo(t)
	if err := g.Open(c, a); err != nil {
		t.Fatal(err)
	}
	p := g.cur.Load()
	_ = p.Close()
	if g.Country(ip("91.99.1.1")) != ([2]byte{}) || g.ASN(ip("8.8.8.8")) != 0 {
		t.Fatal("a closed reader answered")
	}
}

// Close retires the pair like a swap does: a lookup that loaded it just before Close is still
// reading it, and a reader closed under a lookup is a data race on its fields.
func TestCloseRetiresThePairAndDoesNotCloseItAtOnce(t *testing.T) {
	dir := t.TempDir()
	c, a := goodPair(t, dir, "IR")
	g, r := newGeo(t)
	if err := g.Open(c, a); err != nil {
		t.Fatal(err)
	}
	inUse := g.cur.Load()
	g.Close()
	if len(r.cs) != 1 {
		t.Fatalf("%d pairs retired by Close", len(r.cs))
	}
	var rec countryRecord
	if err := inUse.country.Lookup(ip("91.99.1.1")).Decode(&rec); err != nil || rec.Country.Code != "IR" {
		t.Fatalf("Close unmapped the pair under a lookup: %v", err)
	}
}

// The file is read into memory, not mapped: truncating or rewriting it in place afterwards, which
// would raise SIGBUS on a mapped page, changes no answer.
func TestAFileRewrittenInPlaceAfterOpenChangesNoAnswer(t *testing.T) {
	dir := t.TempDir()
	c, a := goodPair(t, dir, "IR")
	g, _ := newGeo(t)
	if err := g.Open(c, a); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{c, a} {
		if err := os.Truncate(p, 0); err != nil {
			t.Skip("cannot truncate an open fixture here")
		}
	}
	if got := g.Country(ip("91.99.1.1")); got != [2]byte{'I', 'R'} {
		t.Fatalf("answer after the file was truncated: %q", got)
	}
	if g.ASN(ip("8.8.8.8")) != 15169 {
		t.Fatal("asn answer lost after the file was truncated")
	}
}

// Probe says whether a pair would open, and holds nothing: the pair in use is not touched.
func TestProbeJudgesAPairAndChangesNothing(t *testing.T) {
	dir := t.TempDir()
	c, a := goodPair(t, dir, "IR")
	g, _ := newGeo(t)
	if err := g.Open(c, a); err != nil {
		t.Fatal(err)
	}
	if err := Probe(c, a); err != nil {
		t.Fatalf("a good pair was refused: %v", err)
	}
	bad := filepath.Join(dir, "bad.mmdb")
	if err := os.WriteFile(bad, []byte("not a database"), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, pair := range map[string][2]string{
		"country is junk": {bad, a}, "asn is junk": {c, bad}, "country is the asn file": {a, a},
		"missing": {filepath.Join(dir, "none.mmdb"), a},
	} {
		if err := Probe(pair[0], pair[1]); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if g.Country(ip("91.99.1.1")) != [2]byte{'I', 'R'} {
		t.Fatal("a probe changed the pair in use")
	}
}
