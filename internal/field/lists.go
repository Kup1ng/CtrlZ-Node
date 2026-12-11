package field

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// validHostname is the check for a name that goes into a DNS question. It is plain on
// purpose: letters, digits, hyphen and underscore, labels up to 63 bytes, 253 in all.
func validHostname(n string) bool {
	if n == "" || len(n) > 253 {
		return false
	}
	for _, l := range strings.Split(n, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for _, r := range l {
			ok := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_'
			if !ok {
				return false
			}
		}
	}
	return true
}

func normName(n string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(n)), ".")
}

// dataLines yields each non-empty line of r with its number, after the part from a "#"
// is cut off. A line that is too long is an error, not a silent cut.
func dataLines(r io.Reader, f func(no int, line string) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 4096), 64*1024)
	no := 0
	for sc.Scan() {
		no++
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(strings.TrimPrefix(line, bom))
		if line == "" {
			continue
		}
		if err := f(no, line); err != nil {
			return err
		}
	}
	return sc.Err()
}

// ParseNames reads a list file of names, one per line: blanks and "#" comments are
// skipped, names are lowercased and repeats dropped. More than max names are cut to
// the first max, and truncated says so. An invalid name is an error with its line
// number only: the name itself stays out of the message.
func ParseNames(r io.Reader, max int) (names []string, truncated bool, err error) {
	seen := map[string]bool{}
	err = dataLines(r, func(no int, line string) error {
		if strings.ContainsAny(line, " \t") {
			return fmt.Errorf("line %d: one name per line", no)
		}
		n := normName(line)
		if !validHostname(n) {
			return fmt.Errorf("line %d: not a host name", no)
		}
		if seen[n] {
			return nil
		}
		seen[n] = true
		if max > 0 && len(names) >= max {
			truncated = true
			return nil
		}
		names = append(names, n)
		return nil
	})
	return names, truncated, err
}

// ParseExits reads the exit list: "LABEL KIND NAME" on each line, where KIND is
// loopback (the name resolves to 127.0.0.1) or metadata (169.254.169.254). The label
// is what the report calls the config, so it must be short and plain.
func ParseExits(r io.Reader) ([]ExitProbe, error) {
	var out []ExitProbe
	err := dataLines(r, func(no int, line string) error {
		f := strings.Fields(line)
		if len(f) != 3 {
			return fmt.Errorf("line %d: want LABEL KIND NAME", no)
		}
		if len(f[0]) > 40 || strings.ContainsAny(f[0], "\"\\/") {
			return fmt.Errorf("line %d: the label is too long or holds a bad character", no)
		}
		if f[1] != kindLoopback && f[1] != kindMetadata {
			return fmt.Errorf("line %d: KIND is loopback or metadata", no)
		}
		n := normName(f[2])
		if !validHostname(n) {
			return fmt.Errorf("line %d: not a host name", no)
		}
		out = append(out, ExitProbe{Label: f[0], Kind: f[1], Name: n})
		return nil
	})
	return out, err
}

// bom is the UTF-8 byte order mark that Windows editors put at the top of a file.
const bom = "\xef\xbb\xbf"
