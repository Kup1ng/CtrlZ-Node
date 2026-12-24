package skew

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/proto"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
)

// The record file holds the state directory of the recorded node: one file, so that one path and
// one reviewed blob cover every binary file of it, and no compression, so that the publisher's
// searches for secrets still read its contents. Each entry is a JSON header line followed by the
// bytes of the file and a newline.
const recordMagic = "CZSKEW1\n"

// Entry is one path of the recorded node. Dir entries have a path ending in "/", a symbolic link
// carries its target and no data.
type Entry struct {
	Path string `json:"path"`
	Len  int    `json:"len,omitempty"`
	Link string `json:"link,omitempty"`
	Data []byte `json:"-"`
}

// The paths of the record. NodeRoot is /var/lib/ctrlz; the others stand for the root-owned files
// outside it.
const (
	NodeRoot     = "root"
	ConfFile     = "etc/agent.conf"
	VersionsDir  = "etc/versions"
	NodeKeyPath  = NodeRoot + "/keys/node.key"
	RecordFile   = "state.rec"
	MetaFile     = "meta.json"
	ZoneCAPath   = "etc/zone-ca.pem" // trusted by the client that asks, not a file of the node
	ReaderSource = "n1"
)

// Meta is what N-1 said about itself while it was recorded.
type Meta struct {
	Commit     string `json:"commit"`
	Shared     string `json:"shared"`
	RecordedAt string `json:"recorded_at"`
	// Shims are the changes the recorder made to the checkout to run it on its host. None of them
	// changes what a file holds.
	Shims []string `json:"shims,omitempty"`

	Answers map[string]string `json:"answers"`
	Node    Facts             `json:"node"`

	// Structs holds the JSON forms of N-1 that this release reads or writes and whose package is
	// not part of the reader: name of the type, then "field type `tag`" lines.
	Structs map[string][]string `json:"structs"`
}

// Facts are what the Heartbeat and the files of N-1 said when it was recorded.
type Facts struct {
	AppliedSeq        uint64 `json:"applied_seq"`
	EntryHash         string `json:"entry_hash"`
	NodeConfigVersion uint64 `json:"node_config_version"`
	CatalogVersion    uint64 `json:"catalog_version"`
	TableVersion      uint64 `json:"table_version"`
}

// Pack writes entries in the record format, sorted by path.
func Pack(entries []Entry) []byte {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Path < entries[j].Path })
	var b bytes.Buffer
	b.WriteString(recordMagic)
	for _, e := range entries {
		e.Len = len(e.Data)
		h, _ := json.Marshal(e)
		b.Write(h)
		b.WriteByte('\n')
		b.Write(e.Data)
		b.WriteByte('\n')
	}
	return b.Bytes()
}

// Unpack reads a record.
func Unpack(raw []byte) ([]Entry, error) {
	rest, ok := bytes.CutPrefix(raw, []byte(recordMagic))
	if !ok {
		return nil, errors.New("skew: not a record")
	}
	var out []Entry
	for len(rest) > 0 {
		line, after, ok := bytes.Cut(rest, []byte{'\n'})
		if !ok {
			return nil, errors.New("skew: a header without an end")
		}
		var e Entry
		if err := json.Unmarshal(line, &e); err != nil {
			return nil, fmt.Errorf("skew: a header: %w", err)
		}
		if e.Len < 0 || e.Len+1 > len(after) || after[e.Len] != '\n' || !local(e.Path) || (e.Link != "" && !local(e.Link)) {
			return nil, fmt.Errorf("skew: entry %s is cut or leaves the record", strconv.Quote(e.Path))
		}
		e.Data = after[:e.Len]
		out = append(out, e)
		rest = after[e.Len+1:]
	}
	return out, nil
}

func local(p string) bool { return filepath.IsLocal(filepath.FromSlash(strings.TrimSuffix(p, "/"))) }

// Load reads the record of a testdata/previous directory.
func Load(dir string) (Meta, []Entry, error) {
	var m Meta
	mb, err := os.ReadFile(filepath.Join(dir, MetaFile))
	if err != nil {
		return m, nil, err
	}
	if err := json.Unmarshal(mb, &m); err != nil {
		return m, nil, fmt.Errorf("skew: %s: %w", MetaFile, err)
	}
	raw, err := os.ReadFile(filepath.Join(dir, RecordFile))
	if err != nil {
		return m, nil, err
	}
	es, err := Unpack(raw)
	return m, es, err
}

// Node is a recorded node put on disk.
type Node struct {
	Dir      string
	Root     string // /var/lib/ctrlz
	Conf     string // /etc/ctrlz/agent.conf
	Versions string // /etc/ctrlz/versions
}

// Materialize writes the recorded node under dir, with the node key derived again.
func Materialize(dir string, entries []Entry) (Node, error) {
	n := Node{Dir: dir, Root: filepath.Join(dir, NodeRoot), Conf: filepath.Join(dir, filepath.FromSlash(ConfFile)),
		Versions: filepath.Join(dir, filepath.FromSlash(VersionsDir))}
	key, err := NodeKeyPEM()
	if err != nil {
		return n, err
	}
	// Links last: a link to a directory needs the directory on hosts that care.
	var links []Entry
	for _, e := range append(entries, Entry{Path: NodeKeyPath, Data: key}) {
		p := filepath.Join(dir, filepath.FromSlash(strings.TrimSuffix(e.Path, "/")))
		switch {
		case strings.HasSuffix(e.Path, "/"):
			if err := os.MkdirAll(p, 0o750); err != nil {
				return n, err
			}
		case e.Link != "":
			links = append(links, e)
		default:
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				return n, err
			}
			mode := fs.FileMode(0o640)
			if strings.HasPrefix(e.Path, NodeRoot+"/keys/") {
				mode = 0o600
			}
			if err := os.WriteFile(p, e.Data, mode); err != nil {
				return n, err
			}
		}
	}
	for _, e := range links {
		p := filepath.Join(dir, filepath.FromSlash(e.Path))
		if err := os.Symlink(path.Clean(e.Link), p); err != nil {
			return n, err
		}
	}
	return n, nil
}

// spoolName is a file of the analytics spool: its name begins with the time it is about, in
// milliseconds for a log file and in seconds for a counter file.
var spoolName = regexp.MustCompile(`^(` + NodeRoot + `/spool/(log|cnt)/)(\d{13})(-.*)$`)

// Redate moves the times in the names of the spool files forward, so that the newest log file is
// less than an hour old at now. A spool drops what is older than thirty days, and the record is
// used for longer than that. The move is of whole hours, which keeps a counter window on its
// boundary. The content of a file is sealed and does not hold its name.
func Redate(entries []Entry, now time.Time) []Entry {
	var newest int64
	for _, e := range entries {
		if m := spoolName.FindStringSubmatch(e.Path); m != nil && m[2] == "log" {
			ms, _ := strconv.ParseInt(m[3], 10, 64)
			newest = max(newest, ms)
		}
	}
	shift := now.Sub(time.UnixMilli(newest)).Truncate(time.Hour)
	out := append([]Entry(nil), entries...)
	if newest == 0 || shift <= 0 {
		return out
	}
	for i, e := range out {
		m := spoolName.FindStringSubmatch(e.Path)
		if m == nil {
			continue
		}
		ts, _ := strconv.ParseInt(m[3], 10, 64)
		if m[2] == "log" {
			ts += shift.Milliseconds()
		} else {
			ts += int64(shift / time.Second)
			// The envelope repeats the start of its window. Data of another kind is left as
			// it is, for the reader of the spool to judge.
			var b telemetryv1.CountersBatch
			if proto.Unmarshal(e.Data, &b) == nil {
				b.BucketStart = ts
				if d, err := (proto.MarshalOptions{Deterministic: true}).Marshal(&b); err == nil {
					out[i].Data = d
				}
			}
		}
		out[i].Path = fmt.Sprintf("%s%013d%s", m[1], ts, m[4])
	}
	return out
}
