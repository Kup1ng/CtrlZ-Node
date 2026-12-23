package verify

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"

	"google.golang.org/protobuf/encoding/protojson"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
	"github.com/Kup1ng/CtrlZ-Node/internal/labroot"
	"github.com/Kup1ng/CtrlZ-Node/internal/rootchain"
)

// ExitChain is a root chain that was refused, in whole or from some envelope on
// (p6-ops 4.2 step 4). It is not ExitRoot, which is about the root file itself, so
// an operator and a script can tell "the root I hold is bad" from "the chain the
// agent collected is bad": the second leaves the root where it got to and the
// upgrade goes on from there.
const ExitChain = 15

// MaxChainFile bounds one chain file. The wire bound of an item is 16 KiB of
// protobuf (rootchain.MaxItemBytes); the same envelope as protojson is about a
// third larger, so 64 KiB leaves room without letting a file grow without bound.
const MaxChainFile = 64 << 10

// maxChainEntries bounds how many directory entries are read from the agent's
// directory, so a directory stuffed with names cannot make a root process work
// without bound. A node's own directory holds the newest 16 envelopes.
const maxChainEntries = 256

// chainName is the file the agent writes for a root of version N (p6-ops 4.2 step 3).
var chainName = regexp.MustCompile(`^[0-9]{1,16}\.json$`)

// RootOptions say what `ctrlz-verify root` does.
type RootOptions struct {
	// RootPath is the root-owned root.json. It is rewritten when the chain moves it forward.
	RootPath string
	// ChainDir is the agent's keys/roots: protojson envelopes named <version>.json. It is
	// the agent's directory and so hostile; a missing one is an empty chain.
	ChainDir string
	// Deny is the deny list; Main passes the lab deny list of this build.
	Deny rootchain.Deny
}

// AdvanceRoot is `ctrlz-verify root`: it moves the root-owned root.json forward through the
// chain files with manifest.VerifyRoot, so the manifest check that follows uses the root a
// rotation has led to (closes W5c (b) of P4 7.1). Nothing the agent wrote is trusted but the
// signatures: every envelope is checked against the root held at that step.
//
// It returns the version held at the end, also when an envelope was refused: the envelopes
// before the refused one stay applied. Every applied envelope is kept root-owned as
// roots/<n>.json beside root.json, then root.json is replaced by a rename, so a crash leaves
// either the old root or the new one and a repeat run does the same work again. An flock on
// root.json.lock serialises runs, so a root is never lowered by a slower one.
func AdvanceRoot(o RootOptions) (uint64, error) {
	// One run at a time: the read of root.json, the walk and the rename form one step, and a
	// run that listed the chain earlier must not rename its older result over a newer root.json
	// that a concurrent run wrote (the lock is taken before root.json is read).
	release, err := lockRoot(o.RootPath + ".lock")
	if err != nil {
		return 0, fail(ExitRoot, "root-lock", err)
	}
	defer release()
	cur, err := bundle.ReadRoot(o.RootPath)
	if err != nil {
		return 0, fail(ExitRoot, "root-readable", err)
	}
	deny := o.Deny
	if deny == nil {
		deny = labroot.Check
	}
	if err := deny(cur); err != nil {
		return cur.Version, fail(ExitRoot, "root-lab-key", err)
	}
	// readChain takes at most rootchain.MaxItems files a pass, so the walk goes on until a pass
	// applies nothing: a node that missed more rotations than that ends on the newest root in
	// one run, not on the 16th with exit 0. The directory holds at most maxChainEntries names,
	// which bounds the passes.
	for pass := 0; pass <= maxChainEntries/rootchain.MaxItems; pass++ {
		items, readErr := readChain(o.ChainDir, cur.Version)
		next, steps, applyErr := rootchain.Apply(cur, items, deny)
		if len(steps) > 0 {
			if err := writeRoot(o.RootPath, next, steps); err != nil {
				// Nothing was moved as far as a later reader can tell: root.json is replaced
				// last, and by rename.
				return cur.Version, fail(ExitRoot, "root-write", err)
			}
		}
		cur = next
		if applyErr != nil {
			return cur.Version, fail(ExitChain, classifyChain(applyErr), applyErr)
		}
		if readErr != nil {
			return cur.Version, readErr
		}
		if len(steps) == 0 {
			break
		}
	}
	return cur.Version, nil
}

// classifyChain names the step that refused an envelope, never a value of it.
func classifyChain(err error) string {
	switch {
	case errors.Is(err, labroot.ErrLabRoot):
		return "chain-lab-key"
	case errors.Is(err, manifest.ErrThreshold), errors.Is(err, manifest.ErrRootNotCoSigned), errors.Is(err, manifest.ErrTooManySignatures):
		return "chain-signatures"
	case errors.Is(err, manifest.ErrRootVersion):
		return "chain-gap"
	case errors.Is(err, manifest.ErrNoExpiry), errors.Is(err, manifest.ErrUnsignableRoot):
		return "chain-root-unusable"
	case errors.Is(err, manifest.ErrPayloadType), errors.Is(err, manifest.ErrBadRoot), errors.Is(err, manifest.ErrTooLarge):
		return "chain-malformed"
	}
	return "chain-refused"
}

// readChain reads the files of dir that name a version above have, lowest first, at most
// rootchain.MaxItems. It returns what it read before a fault together with the fault, so the
// good prefix can still be applied. A directory that does not exist is an empty chain: a node
// whose root never rotated has none.
func readChain(dir string, have uint64) ([]*signv1.Envelope, error) {
	d, err := openChainDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fail(ExitChain, "chain-dir", err)
	}
	defer d.Close()
	h, err := d.Open(".")
	if err != nil {
		return nil, fail(ExitChain, "chain-dir", err)
	}
	defer h.Close()
	entries, err := h.ReadDir(maxChainEntries + 1)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, fail(ExitChain, "chain-dir", err)
	}
	if len(entries) > maxChainEntries {
		return nil, fail(ExitChain, "chain-dir-too-large", errors.New("too many entries"))
	}
	type cand struct {
		n    uint64
		name string
	}
	var cands []cand
	for _, e := range entries {
		if !chainName.MatchString(e.Name()) {
			continue
		}
		n, err := strconv.ParseUint(e.Name()[:len(e.Name())-len(".json")], 10, 64)
		if err != nil || n <= have {
			continue
		}
		cands = append(cands, cand{n, e.Name()})
	}
	sort.Slice(cands, func(i, j int) bool { return cands[i].n < cands[j].n })
	if len(cands) > rootchain.MaxItems {
		cands = cands[:rootchain.MaxItems]
	}
	var out []*signv1.Envelope
	for _, c := range cands {
		env, err := readChainFile(d, c.name)
		if err != nil {
			return out, fail(ExitChain, "chain-file", err)
		}
		out = append(out, env)
	}
	return out, nil
}

func readChainFile(d *os.Root, name string) (*signv1.Envelope, error) {
	f, err := openChainFile(d, name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, MaxChainFile+1))
	if err != nil {
		return nil, err
	}
	if len(b) > MaxChainFile {
		return nil, errors.New("over the file size cap")
	}
	env := &signv1.Envelope{}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(b, env); err != nil {
		return nil, errors.New("the envelope does not decode")
	}
	return env, nil
}

// writeRoot keeps each applied envelope as roots/<n>.json and then replaces root.json, in
// that order, each by a rename of a file written in the same directory.
func writeRoot(rootPath string, root *signv1.Root, steps []rootchain.Step) error {
	dir := filepath.Dir(rootPath)
	hist := filepath.Join(dir, "roots")
	if err := os.MkdirAll(hist, 0o755); err != nil {
		return err
	}
	for _, s := range steps {
		b, err := bundle.MarshalEnvelope(s.Envelope)
		if err != nil {
			return err
		}
		if err := writeAtomic(filepath.Join(hist, fmt.Sprintf("%d.json", s.Version)), b); err != nil {
			return err
		}
	}
	b, err := protojson.Marshal(root)
	if err != nil {
		return err
	}
	return writeAtomic(rootPath, b)
}

// writeAtomic writes b to path by a temporary file in the same directory, a sync and a
// rename, mode 0644 (root.json is public: its hash is what the install pins).
func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-root-")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = os.Remove(name)
		}
	}()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync() // best effort: a directory sync is not supported everywhere
		_ = d.Close()
	}
	return nil
}

// WriteRoot keeps each applied envelope as roots/<n>.json and then replaces root.json, in that
// order, each by a rename of a file written in the same directory: the one writer of the root
// files, shared by the root-owned `ctrlz-verify root` and by the agent's own chain step (p6-ops 4.2
// step 3), so a root the two write is the same file.
func WriteRoot(rootPath string, root *signv1.Root, steps []rootchain.Step) error {
	return writeRoot(rootPath, root, steps)
}
