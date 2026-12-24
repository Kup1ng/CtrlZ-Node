package field

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Report is the one JSON file a run writes. No field takes free text from the
// network or from an error: outcomes are the Kind constants, addresses appear only as
// a class or a yes and no, and the Endpoint names and path never appear.
type Report struct {
	Tool       string            `json:"tool"`
	Version    string            `json:"version"`
	Line       string            `json:"line,omitempty"`
	GOOS       string            `json:"goos"`
	GOARCH     string            `json:"goarch"`
	Started    string            `json:"started"`
	Finished   string            `json:"finished"`
	Parts      []string          `json:"parts"`
	HasFree    bool              `json:"has_free_ip"`
	HasFall    bool              `json:"has_fallback_ip"`
	Claim      *ClaimReport      `json:"claim,omitempty"`
	Marks      []Mark            `json:"marks,omitempty"`
	Reach      []ReachRow        `json:"reach,omitempty"`
	Injection  *InjectionReport  `json:"injection,omitempty"`
	SNI        *SNIReport        `json:"sni,omitempty"`
	Exits      []ExitRow         `json:"exits,omitempty"`
	TTL        *TTLReport        `json:"ttl,omitempty"`
	ProxyBlock *ProxyBlockReport `json:"proxy_block,omitempty"`
	Notes      []string          `json:"notes,omitempty"`
}

// ClaimReport says whether Plain DNS on DNS_IP answered this line (D82): a REFUSED
// there means the line is not claimed, which is not a block.
type ClaimReport struct {
	State   string  `json:"state"` // claimed, unclaimed, unreachable
	WaitedS float64 `json:"waited_s,omitempty"`
}

// ErrLeak is returned when a report would hold something it was given. It carries no
// value: the message goes to a terminal.
var ErrLeak = errors.New("the report would hold an address, name or path that was given; nothing was written")

// Marshal encodes the report and refuses it when any secret appears in it, case
// insensitive. The check is the last line of defence: the types hold no free text,
// but a label of the owner (--line, an exit label) could carry a value, and a bug
// could too.
func (r *Report) Marshal(secrets []string) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(r); err != nil {
		return nil, fmt.Errorf("encode report: %w", err)
	}
	if err := CheckLeak(buf.Bytes(), secrets); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// CheckLeak reports ErrLeak when any secret is in data. A secret is also looked for
// without its dots and colons broken by JSON escapes: Go writes neither, so the plain
// comparison is enough.
func CheckLeak(data []byte, secrets []string) error {
	low := strings.ToLower(string(data))
	for _, s := range secrets {
		if s != "" && strings.Contains(low, s) {
			return ErrLeak
		}
	}
	return nil
}

// WriteFile writes the report next to its final name and renames it, so a run that
// is stopped never leaves half a report. The file is for the owner only.
func WriteFile(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".ctrlz-field-*")
	if err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	name := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("write report: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("write report: %w", err)
	}
	if err := os.Rename(name, path); err != nil {
		// The run is over and cannot be repeated cheaply: keep the data where it is.
		return fmt.Errorf("write report: could not rename to the target; the data is kept in %s: %w", name, err)
	}
	return nil
}

// DefaultOut is the report file name when --out is not given.
func DefaultOut(now time.Time) string {
	return "ctrlz-field-" + now.UTC().Format("20060102-150405") + ".json"
}

// stats are the numbers of a list of durations in milliseconds.
type stats struct {
	N     int     `json:"n"`
	MinMs float64 `json:"min_ms,omitempty"`
	MedMs float64 `json:"median_ms,omitempty"`
	P95Ms float64 `json:"p95_ms,omitempty"`
	MaxMs float64 `json:"max_ms,omitempty"`
}

func statsOf(v []float64) stats {
	if len(v) == 0 {
		return stats{}
	}
	s := append([]float64(nil), v...)
	sort.Float64s(s)
	at := func(q float64) float64 { return s[int(q*float64(len(s)-1)+0.5)] }
	return stats{N: len(s), MinMs: s[0], MedMs: at(0.5), P95Ms: at(0.95), MaxMs: s[len(s)-1]}
}
