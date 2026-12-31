package upgrade

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// DefaultInflight is the unit's note of a run that is not over. It is root's, in root's directory, 0600.
const DefaultInflight = DefaultKeep + "/inflight"

// The two phases a cut run can be in (p7-admin-ops 10.3.1). A power cut, an OOM kill or a stop of the unit
// in the middle of an install, of the 60 s watch or of a rollback would otherwise leave a node that nothing
// judges: the request is gone, node.running already names the new version, and the unit starts only for a
// request. The note is written before the first thing that changes the host and removed after the last
// result is written, so a start of the unit (at boot, or for the next request) that finds one finishes
// what was begun before it looks at anything the agent wrote.
const (
	// phaseApply covers the install and the watch: From is the version that ran, To the one asked for.
	phaseApply = "apply"
	// phaseRollback covers the way back: From is the version being left, To the one that is restored.
	phaseRollback = "rollback"
)

type inflight struct {
	Phase    string
	From, To uint64
	// BySelf and Word describe a rollback: whether the version goes on node.failed and the word of the result.
	BySelf bool
	Word   string
	// Tries counts the starts that resumed this note. It bounds the resume: the path unit starts the
	// unit again at once while a note is there, so a note that never settles would loop for ever.
	Tries int
}

// maxResumes is how many times a cut run is resumed before the unit gives up and says so. A resume is a
// 60 s watch or a rollback, so a few are plenty for a power cut or a stop, and a loop of them is a
// node that trying again cannot help.
const maxResumes = 3

func (f inflight) encode() []byte {
	by := "0"
	if f.BySelf {
		by = "1"
	}
	w := f.Word
	if w == "" {
		w = "-"
	}
	if f.Tries > 0 {
		return []byte(fmt.Sprintf("%s %d %d %s %s %d\n", f.Phase, f.From, f.To, by, w, f.Tries))
	}
	return []byte(fmt.Sprintf("%s %d %d %s %s\n", f.Phase, f.From, f.To, by, w))
}

var errInflight = errors.New("the note of a run is not in the form the unit writes")

func parseInflight(b []byte) (inflight, error) {
	fs := strings.Fields(string(b))
	if (len(fs) != 5 && len(fs) != 6) || (fs[0] != phaseApply && fs[0] != phaseRollback) || (fs[3] != "0" && fs[3] != "1") || len(fs[4]) > 32 {
		return inflight{}, errInflight
	}
	for _, r := range fs[4] {
		if (r < 'a' || r > 'z') && r != '_' && r != '-' {
			return inflight{}, errInflight
		}
	}
	from, err1 := strconv.ParseUint(fs[1], 10, 64)
	to, err2 := strconv.ParseUint(fs[2], 10, 64)
	if err1 != nil || err2 != nil || from == to {
		return inflight{}, errInflight
	}
	f := inflight{Phase: fs[0], From: from, To: to, BySelf: fs[3] == "1", Word: fs[4]}
	if f.Word == "-" {
		f.Word = ""
	}
	if len(fs) == 6 {
		n, err := strconv.Atoi(fs[5])
		if err != nil || n < 1 || n > 1000 {
			return inflight{}, errInflight
		}
		f.Tries = n
	}
	return f, nil
}

func (e Env) setInflight(f inflight) error {
	if e.InflightFile == "" {
		return nil
	}
	if e.writeNote != nil {
		return e.writeNote(e.InflightFile, f.encode())
	}
	return (XrayEnv{}).writeAtomic(e.InflightFile, f.encode(), 0o600)
}

func (e Env) clearInflight() {
	if e.InflightFile != "" {
		_ = os.Remove(e.InflightFile)
		_ = syncDir(filepath.Dir(e.InflightFile))
	}
}

// readInflight returns the note of a cut run. A note that does not parse is removed: root wrote it, so it is
// damage and not an attack, and there is nothing to resume from it.
func (e Env) readInflight() (inflight, bool) {
	if e.InflightFile == "" {
		return inflight{}, false
	}
	b, err := readNoLink(e.InflightFile, 256)
	if err != nil || b == nil {
		return inflight{}, false
	}
	f, err := parseInflight(b)
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-upgrade: %v; it is removed\n", err)
		e.clearInflight()
		return inflight{}, false
	}
	return f, true
}

// writeResult leaves result.json for the agent: root's, 0644, replaced whole.
func (e Env) writeResult(r Result) {
	if e.ResultFile == "" {
		return
	}
	b, err := json.Marshal(r)
	if err != nil {
		return
	}
	if err := (XrayEnv{}).writeAtomic(e.ResultFile, append(b, '\n'), 0o644); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-upgrade: result.json was not written: %v\n", err)
	}
}
