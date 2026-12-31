// Package geo is the node's view of the DB-IP Lite Country and ASN files (p6-catalog.md 10.1).
// It answers policy.GeoView: the country of an address, which decides the `#`, `@` and IR rules, and
// its AS number, which fills log rows.
//
// Why the care. The files come from the panel inside a signed bundle, but they are a third party's
// data, and a node that stops answering DNS over a bad GeoIP file is worse than one that does not
// know a country. So nothing here can fail a query: a file is opened under recover, a lookup is
// under recover, a missing or broken file leaves the pair in use (or no pair, which answers
// "unknown"), and a value is decoded under a size tag so a longer one costs no memory.
//
// The node checks DatabaseType and IPVersion and no date: the manifest's version says which set is
// newer, and a rollback has an older build epoch under a new signature.
package geo

import (
	"errors"
	"io"
	"net/netip"
	"strings"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

const (
	// maxFile caps a file by fstat. Country is about 4 MB and ASN 5 MB; 64 MiB is far above both
	// and keeps the address space a hostile file can ask for small.
	maxFile = 64 << 20
	// CloseDelay is how long a replaced reader stays open (10.1: 60 s), so a lookup that began on
	// it has long finished.
	CloseDelay = 60 * time.Second
)

// ErrRefused is every reason a file pair was not taken: it does not open, is too large, is not a
// regular file, or is of the wrong DatabaseType or IPVersion. The error says no more, because
// the file is data from outside.
var ErrRefused = errors.New("geo: the GeoIP file was refused")

// The records, decoded under maxsize so a longer value is an error and costs no memory.
type countryRecord struct {
	Country struct {
		Code string `maxminddb:"iso_code,maxsize:2"`
	} `maxminddb:"country"`
}

type asnRecord struct {
	Number uint32 `maxminddb:"autonomous_system_number"`
}

// pair is the two readers in use. It is never changed after it is stored.
type pair struct {
	country, asn *maxminddb.Reader
}

// Geo implements policy.GeoView over a swappable pair of files. The zero value is not used; New
// returns one that knows nothing until Open succeeds.
type Geo struct {
	cur atomic.Pointer[pair]
	// retire closes c after d. Tests replace it; it is set before the Geo is shared.
	retire func(d time.Duration, c io.Closer)
}

// New returns a Geo with no files: every answer is unknown.
func New() *Geo { return &Geo{retire: closeLater} }

// closeLater closes c after d. The timer's goroutine keeps its own panic: a Close on a reader of
// a hostile file must not end the node.
func closeLater(d time.Duration, c io.Closer) {
	time.AfterFunc(d, func() {
		defer func() { _ = recover() }()
		_ = c.Close()
	})
}

// Open opens both files, checks them, and swaps them in as one pair. On any failure nothing
// changes and the pair in use stays (a node keeps its last good files), and the error is
// ErrRefused. The old pair is closed after CloseDelay.
func (g *Geo) Open(countryPath, asnPath string) (err error) {
	var c, a *maxminddb.Reader
	defer func() {
		if rec := recover(); rec != nil {
			closeBoth(c, a)
			err = ErrRefused
		}
	}()
	if c, err = openChecked(countryPath, "Country"); err != nil {
		return ErrRefused
	}
	if a, err = openChecked(asnPath, "ASN"); err != nil {
		closeBoth(c, a)
		return ErrRefused
	}
	old := g.cur.Swap(&pair{country: c, asn: a})
	if old != nil {
		g.retire(CloseDelay, old)
	}
	return nil
}

func closeBoth(c, a *maxminddb.Reader) {
	if c != nil {
		_ = c.Close()
	}
	if a != nil {
		_ = a.Close()
	}
}

// Close implements io.Closer for the pair, so a retired pair closes with one call.
func (p *pair) Close() error {
	closeBoth(p.country, p.asn)
	return nil
}

// Close makes every later answer unknown. The pair in use is retired like a replaced one, after
// CloseDelay: a lookup that loaded it just before the swap may still be reading it, and a reader
// closed under a lookup is a data race on its fields.
func (g *Geo) Close() {
	if old := g.cur.Swap(nil); old != nil {
		g.retire(CloseDelay, old)
	}
}

// openChecked reads one file of a kind into memory and checks it: a regular file of 1 byte to
// 64 MiB, opened without following a link, DatabaseType beginning with "DBIP-" and holding the
// kind, IPVersion 6, and the library's structural Verify (a few milliseconds for these two files,
// done once at open and never on a query).
//
// Read, not mapped. A mapped file that is truncated or rewritten in place, or that sits on a
// failing sector, raises SIGBUS on the DNS path, which no recover can catch (the same reason
// store/image reads its files). The cost is about 9 MB of heap per pair, twice that while a
// retired pair waits out CloseDelay. All the checks are made on the one descriptor that is read,
// so no path is looked at twice and a swap of the name cannot change what is taken.
func openChecked(path, kind string) (*maxminddb.Reader, error) {
	f, err := openRegular(path)
	if err != nil {
		return nil, ErrRefused
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 1 || st.Size() > maxFile {
		return nil, ErrRefused
	}
	buf := make([]byte, st.Size())
	if _, err := io.ReadFull(f, buf); err != nil {
		return nil, ErrRefused
	}
	// The file must end where fstat said: one more byte means it grew under us.
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return nil, ErrRefused
	}
	// DisableStringCache: a lookup decodes a two letter code, and the 72 KiB table is not worth
	// its memory on a node that holds a pair of readers.
	r, err := maxminddb.OpenBytes(buf, maxminddb.DisableStringCache())
	if err != nil {
		return nil, ErrRefused
	}
	md := r.Metadata
	if !strings.HasPrefix(md.DatabaseType, "DBIP-") || !strings.Contains(md.DatabaseType, kind) || md.IPVersion != 6 || r.Verify() != nil {
		_ = r.Close()
		return nil, ErrRefused
	}
	return r, nil
}

// Country returns the two capital letters of the country of addr, or the zero value when it is
// unknown: no file, no record, a code that is not two capitals, or a panic in the reader.
func (g *Geo) Country(addr netip.Addr) (code [2]byte) {
	p := g.cur.Load()
	if p == nil {
		return code
	}
	defer func() {
		if recover() != nil {
			code = [2]byte{}
		}
	}()
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return code
	}
	var rec countryRecord
	if err := p.country.Lookup(addr).Decode(&rec); err != nil {
		return code
	}
	s := rec.Country.Code
	if len(s) != 2 || s[0] < 'A' || s[0] > 'Z' || s[1] < 'A' || s[1] > 'Z' {
		return code
	}
	return [2]byte{s[0], s[1]}
}

// ASN returns the AS number of addr, or zero when it is unknown.
func (g *Geo) ASN(addr netip.Addr) (n uint32) {
	p := g.cur.Load()
	if p == nil {
		return 0
	}
	defer func() {
		if recover() != nil {
			n = 0
		}
	}()
	addr = addr.Unmap().WithZone("")
	if !addr.IsValid() {
		return 0
	}
	var rec asnRecord
	if err := p.asn.Lookup(addr).Decode(&rec); err != nil {
		return 0
	}
	return rec.Number
}

// Probe opens both files as Open does and closes them at once, changing nothing. The agent calls
// it before it tells dns about a new pair, so a bundle whose files do not open is reported as
// failed where the bundle is installed, and dns is never handed paths it would only refuse. dns
// opens the files again itself: the pair is the one that dns holds, not the one that was probed.
func Probe(countryPath, asnPath string) (err error) {
	var c, a *maxminddb.Reader
	defer func() {
		if rec := recover(); rec != nil {
			err = ErrRefused
		}
		closeBoth(c, a)
	}()
	if c, err = openChecked(countryPath, "Country"); err != nil {
		return ErrRefused
	}
	if a, err = openChecked(asnPath, "ASN"); err != nil {
		return ErrRefused
	}
	return nil
}
