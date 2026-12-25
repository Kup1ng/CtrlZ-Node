// Package rootzone proves a copy of the DNS root zone before anything uses it (p6-ops 8.1 to 8.3, T-026,
// R32).
//
// The panel's worker fetches the zone and a node reads it from a signed `dnsroot` bundle, but neither source
// is trusted for the zone itself: the NS and glue records of the root are unsigned, and the bundle's own
// signature says only that we published the file. So every user runs Check, with the trust anchors it holds
// (the panel has them compiled in, a node reads them from the `dns-root-data` of its signed bundle), and
// takes the zone from the result, never from the bytes it received.
//
// Check accepts a zone only when its ZONEMD digest (RFC 8976, scheme 1, SHA-384) equals the digest computed
// here over the canonical zone, and that digest is itself signed: the apex DNSKEY set verifies to an anchor,
// and the RRSIGs over SOA and over ZONEMD verify with that set. ZONEMD covers every record but its own
// RRset and the RRSIGs over it, so the unsigned NS and glue records and every other RRSIG are bound by
// the signed digest; the RRSIGs over ZONEMD are the one place a forger could add something that the digest
// does not see, so each of them has to verify too.
//
// The package is pure: it reads no clock (the caller passes Now), no file and no network, so the same code
// runs on the panel, on a node and in the golden vectors (group "zonemd"). The signature checks are written
// here instead of calling miekg/dns's Verify because that one reads the wall clock, and a node must be able
// to prove an old zone with the date rule off.
package rootzone

import (
	"fmt"
	"time"
)

// The caps of 8.2. A real root zone is about 2.5 MB and 25,000 records; these leave room to grow and
// still bound what an upload or a fetch can make the parser allocate.
const (
	MaxBytes   = 8 << 20
	MaxRecords = 100_000
	// MaxRRSIGsPerRRset bounds the distinct RRSIGs over one apex RRset (DNSKEY, SOA, ZONEMD) that Check reads. A real
	// root has two or three, even in a rollover. Every RRSIG that carries an anchored key's tag and algorithm costs a
	// signature check before it fails, so an uploaded zone padded with thousands of them would burn CPU for nothing
	// (SH14-r1-7); the refusal comes before the first check.
	MaxRRSIGsPerRRset = 16
)

// MinValidity is the date rule of 8.2: with Options.Dates set, no RRSIG of the zone may expire within it.
const MinValidity = 48 * time.Hour

// Failure codes. A refusal always carries one, so a caller can alert on the kind and a vector can pin it.
type Code string

const (
	CodeSize      Code = "size"        // over MaxBytes, or empty
	CodeRecords   Code = "records"     // over MaxRecords
	CodeDirective Code = "directive"   // a `$` line but $ORIGIN and $TTL
	CodeParse     Code = "parse"       // not a zone file, or a record that is not class IN
	CodeApex      Code = "apex"        // no single SOA, or no DNSKEY
	CodeAnchor    Code = "anchor"      // the DNSKEY set does not verify to an anchor
	CodeSignature Code = "signature"   // an RRSIG over SOA or ZONEMD is missing or does not verify
	CodeZonemd    Code = "zonemd"      // the ZONEMD record is absent, or its digest differs
	CodeSerial    Code = "serial"      // not above (or not at least) the installed serial
	CodeDate      Code = "date"        // an RRSIG that is not valid now, or expires within MinValidity
	CodeInput     Code = "input"       // the caller's options are unusable (no anchors, no clock)
	CodeLive      Code = "live_dnskey" // a live DNSKEY answer that does not prove itself
)

// Error is every refusal of this package. Msg never holds zone content beyond a name or a number.
type Error struct {
	Code Code
	Msg  string
}

func (e *Error) Error() string { return "rootzone: " + string(e.Code) + ": " + e.Msg }

func fail(c Code, format string, a ...any) error {
	return &Error{Code: c, Msg: fmt.Sprintf(format, a...)}
}

// Options says what Check holds the zone against.
type Options struct {
	// Anchors are the trust anchors of the root (ParseAnchors reads the file of dns-root-data).
	Anchors []Anchor
	// Now is the caller's clock. It places the 32-bit RRSIG times (RFC 4034 3.1.5 serial arithmetic) and, with
	// Dates, decides what is valid. It is required even without Dates, because Result.Expires needs it.
	Now time.Time
	// Dates turns on the date rules: every RRSIG that Check relies on is valid at Now, and none of the zone
	// expires within MinValidity. The panel sets it for a fetched zone and leaves it off for an uploaded
	// one (an old zone is the point of an offline file in a cut), and a node leaves it off in every state.
	Dates bool
	// HaveSerial and Serial are the serial already installed. The new serial must be above it (RFC 1982);
	// with EqualOK an equal serial passes as well (a node installs the same zone again after a restart).
	HaveSerial bool
	Serial     uint32
	EqualOK    bool
}

// Result is a proven zone.
type Result struct {
	// Serial is the SOA serial.
	Serial uint32
	// Expires is the earliest expiration of any RRSIG in the zone, each one bound by the signed digest.
	// It is what the node's state machine of 8.3 reads (Decide).
	Expires time.Time
	// Records is the number of records parsed.
	Records int
	// Digest is the ZONEMD digest, as the lower-case hex the record shows.
	Digest string
	// Canonical is the zone written again from the parsed records: one record per line, absolute
	// lower-case names, in canonical order. A node writes this to disk and never the received bytes, so
	// Unbound reads nothing a sender chose beyond what the proof covers.
	Canonical []byte
}
