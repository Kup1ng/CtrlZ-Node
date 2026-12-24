package rootzone

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"strings"

	"github.com/miekg/dns"
)

// Anchor is one trust anchor of the root: a DS record (the form of `root.ds`) or a DNSKEY record (the
// form of `root.key`) of the `dns-root-data` package. Which one it is shows in DigestType: zero means a
// DNSKEY anchor.
type Anchor struct {
	Tag       uint16
	Algorithm uint8
	// DS form.
	DigestType uint8
	Digest     []byte
	// DNSKEY form.
	Flags     uint16
	PublicKey []byte
}

// maxAnchorFile bounds the file a node hands to ParseAnchors. Both files of dns-root-data are under 2 KiB.
const maxAnchorFile = 64 << 10

// ParseAnchors reads trust anchors from zone-file text with one DS or DNSKEY record of the root per
// entry. Anything else is an error: a file we cannot read completely must not pass for a shorter list of
// anchors, and an anchor with a digest type we do not compute (SHA-1 included) must not look usable.
func ParseAnchors(b []byte) ([]Anchor, error) {
	if len(b) == 0 || len(b) > maxAnchorFile {
		return nil, fail(CodeInput, "the anchor file is empty or over %d bytes", maxAnchorFile)
	}
	if err := rejectDirectives(b); err != nil {
		return nil, err
	}
	zp := dns.NewZoneParser(bytes.NewReader(b), ".", "")
	zp.SetIncludeAllowed(false)
	var out []Anchor
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		if rr.Header().Class != dns.ClassINET || rr.Header().Name != "." {
			return nil, fail(CodeInput, "an anchor record is not of the root, class IN")
		}
		switch r := rr.(type) {
		case *dns.DS:
			if r.DigestType != dns.SHA256 && r.DigestType != dns.SHA384 {
				return nil, fail(CodeInput, "the DS of tag %d has digest type %d, which is not used", r.KeyTag, r.DigestType)
			}
			d, err := hex.DecodeString(r.Digest)
			if err != nil {
				return nil, fail(CodeInput, "the DS of tag %d has a bad digest", r.KeyTag)
			}
			out = append(out, Anchor{Tag: r.KeyTag, Algorithm: r.Algorithm, DigestType: r.DigestType, Digest: d})
		case *dns.DNSKEY:
			pk, err := base64.StdEncoding.DecodeString(r.PublicKey)
			if err != nil || len(pk) == 0 {
				return nil, fail(CodeInput, "a DNSKEY anchor has a bad key")
			}
			if r.Protocol != 3 {
				return nil, fail(CodeInput, "a DNSKEY anchor has protocol %d", r.Protocol)
			}
			out = append(out, Anchor{Tag: r.KeyTag(), Algorithm: r.Algorithm, Flags: r.Flags, PublicKey: pk})
		default:
			return nil, fail(CodeInput, "an anchor file holds a record that is neither DS nor DNSKEY")
		}
	}
	if err := zp.Err(); err != nil {
		return nil, fail(CodeInput, "the anchor file does not parse: %v", err)
	}
	if len(out) == 0 {
		return nil, fail(CodeInput, "the anchor file holds no anchor")
	}
	return out, nil
}

// HasTag says whether one anchor has the key tag. The bundle builder and the node refuse a `dns-root-data`
// without tag 38696 (8.1): a bundle that lost the current key must not ship.
func HasTag(anchors []Anchor, tag uint16) bool {
	for _, a := range anchors {
		if a.Tag == tag {
			return true
		}
	}
	return false
}

// vouches says whether the anchor stands for the DNSKEY, which is how a key of the zone becomes trusted.
func (a Anchor) vouches(k *dns.DNSKEY) bool {
	if k.Algorithm != a.Algorithm || k.KeyTag() != a.Tag || k.Protocol != 3 || k.Flags&flagZone == 0 || k.Flags&flagRevoke != 0 {
		return false
	}
	if a.DigestType == 0 {
		pk, err := base64.StdEncoding.DecodeString(k.PublicKey)
		return err == nil && k.Flags == a.Flags && bytes.Equal(pk, a.PublicKey)
	}
	ds := k.ToDS(a.DigestType)
	if ds == nil {
		return false
	}
	d, err := hex.DecodeString(strings.ToLower(ds.Digest))
	return err == nil && bytes.Equal(d, a.Digest)
}

// DNSKEY flag bits (RFC 4034 2.1.1, RFC 5011 for revoke).
const (
	flagZone   = 0x0100
	flagRevoke = 0x0080
)
