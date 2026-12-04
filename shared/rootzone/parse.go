package rootzone

import (
	"bytes"

	"github.com/miekg/dns"
)

// rejectDirectives refuses every line that starts with `$` but $ORIGIN and $TTL (8.2). $INCLUDE would read
// a file of the host and $GENERATE would make a million records out of one line; a root zone needs neither.
// Leading blanks are skipped before the test, so an indented directive is no way around it.
func rejectDirectives(b []byte) error {
	for len(b) > 0 {
		var line []byte
		if i := bytes.IndexByte(b, '\n'); i >= 0 {
			line, b = b[:i], b[i+1:]
		} else {
			line, b = b, nil
		}
		line = bytes.TrimLeft(line, " \t\r")
		if len(line) == 0 || line[0] != '$' {
			continue
		}
		end := bytes.IndexAny(line, " \t\r;")
		if end < 0 {
			end = len(line)
		}
		switch string(bytes.ToUpper(line[:end])) {
		case "$ORIGIN", "$TTL":
		default:
			return fail(CodeDirective, "the zone has a %q directive", string(line[:min(end, 16)]))
		}
	}
	return nil
}

// parseZone parses text as a zone of origin and returns its records in canonical form. It applies the caps
// of 8.2 before the parser can allocate much: the size first, the count while parsing.
func parseZone(zone []byte, origin string) ([]*entry, error) {
	if len(zone) == 0 || len(zone) > MaxBytes {
		return nil, fail(CodeSize, "the zone is empty or over %d bytes", MaxBytes)
	}
	if err := rejectDirectives(zone); err != nil {
		return nil, err
	}
	zp := dns.NewZoneParser(bytes.NewReader(zone), origin, "")
	zp.SetIncludeAllowed(false)
	var out []*entry
	for rr, ok := zp.Next(); ok; rr, ok = zp.Next() {
		if len(out) >= MaxRecords {
			return nil, fail(CodeRecords, "the zone has more than %d records", MaxRecords)
		}
		if rr.Header().Class != dns.ClassINET {
			return nil, fail(CodeParse, "a record is not of class IN")
		}
		e, err := newEntry(rr)
		if err != nil {
			return nil, fail(CodeParse, "a record cannot be put in canonical form: %v", err)
		}
		out = append(out, e)
	}
	if err := zp.Err(); err != nil {
		return nil, fail(CodeParse, "the zone does not parse: %v", err)
	}
	if len(out) == 0 {
		return nil, fail(CodeParse, "the zone holds no record")
	}
	return out, nil
}
