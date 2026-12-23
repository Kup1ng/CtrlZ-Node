package upgrade

// What the runs of an unfinished `upgrade unbound` handed to apt. The script's record says what one
// run did, and it is gone when the run ends; a second run that installs only some of the three
// packages would then take back only those and leave the broken one of the first run in place. So
// the versions are kept with the baseline, for as long as it, and given to the script again. The
// script still puts a package back only when it is at one of those versions (or half installed), so
// a newer one from the host's own apt stays.

import (
	"bytes"
	"fmt"
	"maps"
	"slices"
	"strings"
)

const (
	// handedName is the file under KeepDir that apply-debs.sh writes (`--before`): one line per
	// owned package, its name and the version handed to apt, or "-".
	handedName = "unbound-before"
	// maxBaseline bounds the record of an unfinished upgrade, which gains versions with each retry.
	maxBaseline = 64 << 10
)

// handed is, for each owned package, the versions handed to apt, the latest run's first. A package
// every run left alone has none.
type handed map[string][]string

// add appends version v of pkg, once; "-" names the package and adds no version.
func (h handed) add(pkg, v string) {
	if _, ok := h[pkg]; !ok {
		h[pkg] = nil
	}
	if v != "-" && !slices.Contains(h[pkg], v) {
		h[pkg] = append(h[pkg], v)
	}
}

// then is h followed by what older holds and h does not.
func (h handed) then(older handed) handed {
	all := handed{}
	for _, from := range []handed{h, older} {
		for pkg, vs := range from {
			all.add(pkg, "-")
			for _, v := range vs {
				all.add(pkg, v)
			}
		}
	}
	return all
}

// readHanded reads a record of the script; ok is false when there is none.
func readHanded(path string) (h handed, ok bool) {
	raw, err := readNoLink(path, maxBaseline)
	if err != nil || raw == nil {
		return nil, false
	}
	h = handed{}
	for _, line := range strings.Split(string(raw), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			h.add(f[0], f[1])
		}
	}
	return h, true
}

// lines is h in the form of the script's record. The latest version comes first and "-" stands only
// where there is no version at all: a script of an older bundle reads the first line of a package.
func (h handed) lines() []byte {
	var b bytes.Buffer
	for _, pkg := range slices.Sorted(maps.Keys(h)) {
		if len(h[pkg]) == 0 {
			fmt.Fprintf(&b, "%s -\n", pkg)
		}
		for _, v := range h[pkg] {
			fmt.Fprintf(&b, "%s %s\n", pkg, v)
		}
	}
	return b.Bytes()
}

// noteHanded folds the record the script just wrote at path into the baseline, and rewrites the
// record to hold the earlier runs' versions too, which is what a rollback reads. A script that wrote
// none gets none made up: the caller reads its absence as "this run changed nothing". A write that
// fails leaves this run's own record, which is what a rollback had before.
func (e DebsEnv) noteHanded(was *before, path string) {
	now, ok := readHanded(path)
	if !ok {
		return
	}
	was.Handed = now.then(was.Handed)
	if err := e.writeBaseline(*was); err != nil {
		fmt.Fprintf(e.Stderr, "note: what this run handed to apt could not be kept for a later run: %v\n", err)
	}
	if err := (XrayEnv{}).writeAtomic(path, was.Handed.lines(), 0o600); err != nil {
		fmt.Fprintf(e.Stderr, "note: what earlier runs handed to apt could not be added to the record: %v\n", err)
	}
}
