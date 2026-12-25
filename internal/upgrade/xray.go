package upgrade

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"

	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// `sudo ctrlz-node upgrade xray <version>` (p4b-proxy 7.7 steps 3 and 4). Root verifies the bundle
// of the release again, installs its binary root-owned, widens xray.allow, has ctrlz-xrayctl show
// that it accepts the release and test every wanted config against it, and only then writes
// xray.candidate. It writes nothing below /var/lib/ctrlz.

// Production paths of the Xray upgrade.
const (
	// DefaultXrayVersion holds the highest Xray bundle number installed (the rollback floor of
	// SC 13 for this kind of bundle), root-owned beside the node's.
	DefaultXrayVersion = "/etc/ctrlz/versions/xray"
	// DefaultWanted is the manager's wanted.json (agent-owned, read here with no link followed).
	DefaultWanted = "/var/lib/ctrlz/xray/wanted.json"
	DefaultCtl    = "/run/ctrlz-xrayctl/ctl.sock"
)

// maxXrayBinary bounds the binary that is installed: the manifest lists its size, and this stops
// a signed manifest from filling /usr/local/lib. The bundle builder refuses the same size.
const maxXrayBinary = bundle.MaxXrayBinary

// XrayEnv is where things are for the Xray upgrade.
type XrayEnv struct {
	Env
	Layout      xrayrun.Layout
	XrayVersion string // DefaultXrayVersion
	Wanted      string // DefaultWanted
	Proc        string // /proc: the running slots are found by what their exe names
	Ctl         xray.Ctl
	Unbound     string
	// RunID makes the random run id of step 4; a test replaces it.
	RunID func() string
}

// DefaultXray is the production setup.
func DefaultXray() XrayEnv {
	return XrayEnv{
		Env: Default(), Layout: xrayrun.DefaultLayout(), XrayVersion: DefaultXrayVersion, Wanted: DefaultWanted,
		Proc: "/proc", Ctl: &xray.SockCtl{Path: DefaultCtl}, RunID: randomRunID,
	}
}

func randomRunID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// ErrXrayConfigs says some wanted configs failed the release; their ids were printed and written
// to xray.failed.
var ErrXrayConfigs = errors.New("some wanted configs are refused by this release")

// MainXray parses `upgrade xray <version>` (args are what follows "xray") and returns the exit code.
func (e XrayEnv) MainXray(ctx context.Context, args []string) int {
	if len(args) != 1 || !xrayschema.ValidReleaseTag(args[0]) || !xrayrun.ValidVersion(args[0]) {
		fmt.Fprintln(e.Stderr, "usage: ctrlz-node upgrade xray <version>   (v<major>.<minor>.<patch>)")
		return 2
	}
	if err := e.DoXray(ctx, args[0]); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-node upgrade xray: %v\n", err)
		return 1
	}
	return 0
}

// DoXray is steps 3 and 4 of 7.7 for one release.
func (e XrayEnv) DoXray(ctx context.Context, tag string) error {
	if e.Geteuid() != 0 {
		return ErrNotRoot
	}
	allow := e.readAllow()
	_, binErr := os.Lstat(e.Layout.Binary(tag))
	// A release that is already allowed and installed only repeats the test and step 4.
	if !(contains(allow, tag) && binErr == nil) {
		if err := e.installXray(ctx, tag); err != nil {
			return err
		}
		allow = e.readAllow()
	}
	// This release, and those the running slots were started from; with none running, the list
	// as it was.
	next := []string{tag}
	if running := e.runningVersions(); len(running) == 0 {
		next = append(append([]string(nil), allow...), tag)
	} else {
		next = append(next, running...)
	}
	if err := e.writeAtomic(e.Layout.Allow(), []byte(joinSorted(next)), 0o644); err != nil {
		return fmt.Errorf("writing xray.allow: %w", err)
	}
	// The control service must accept the release before anything is offered to the agent, also
	// when no config is wanted and CheckWanted below asks it nothing.
	if err := xray.CheckRelease(ctx, e.Ctl, e.Layout, e.Unbound, tag); err != nil {
		return err // nothing was judged: neither file is written
	}

	wanted, err := readNoLink(e.Wanted, xray.MaxWantedBytes)
	if err != nil {
		return fmt.Errorf("wanted.json: %w", err)
	}
	failed, err := xray.CheckWanted(ctx, e.Ctl, e.Layout, e.Unbound, tag, wanted)
	if err != nil {
		return err // nothing was judged: neither file is written
	}
	if len(failed) > 0 {
		body := tag + "\n" + strings.Join(failed, "\n") + "\n"
		if err := e.writeAtomic(e.Layout.Failed(), []byte(body), 0o644); err != nil {
			return fmt.Errorf("writing xray.failed: %w", err)
		}
		for _, id := range failed {
			fmt.Fprintln(e.Stderr, "refused by "+tag+": config "+id)
		}
		return ErrXrayConfigs
	}
	// A success clears an older failure, or the agent would go on reporting it.
	if err := os.Remove(e.Layout.Failed()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("removing xray.failed: %w", err)
	}
	id := e.RunID
	if id == nil {
		id = randomRunID
	}
	if err := e.writeAtomic(e.Layout.Candidate(), []byte(tag+" "+id()+"\n"), 0o644); err != nil {
		return fmt.Errorf("writing xray.candidate: %w", err)
	}
	return nil
}

// installXray is step 3 up to the binary: the same staging and root-owned verification as a node
// bundle, then bin/xray is installed to <lib>/<tag>/xray. Nothing in the agent's directory is
// trusted, and the signed tag must be the one asked for.
func (e XrayEnv) installXray(ctx context.Context, tag string) error {
	installed, err := e.installedNumber()
	if err != nil {
		return err
	}
	e.sweepStaleStages()
	stage, err := os.MkdirTemp(e.StageParent, "ctrlz-upgrade-")
	if err != nil {
		return fmt.Errorf("staging directory: %w", err)
	}
	defer os.RemoveAll(stage)
	if err := os.Chmod(stage, 0o700); err != nil {
		return err
	}
	src, err := openPlainRoot(e.Bundles, "xray", tag)
	if err != nil {
		return errors.New("no downloaded bundle of that release")
	}
	defer src.Close()
	m, err := e.stageBundle(ctx, src, stage, []string{"--kind", "xray", "--tag", tag, "--installed", fmt.Sprint(installed)})
	if err != nil {
		return err
	}
	if err := e.putBinary(filepath.Join(stage, "bin", "xray"), tag, m); err != nil {
		return err
	}
	if m.Version > installed {
		if err := e.writeAtomic(e.XrayVersion, []byte(fmt.Sprintf("%d\n", m.Version)), 0o644); err != nil {
			return fmt.Errorf("writing the installed number: %w", err)
		}
	}
	return nil
}

// installedNumber is the highest Xray bundle number installed; a node with none has 0.
func (e XrayEnv) installedNumber() (uint64, error) {
	b, err := os.ReadFile(e.XrayVersion)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, errors.New("the installed Xray number does not read")
	}
	var v uint64
	if _, err := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &v); err != nil {
		return 0, errors.New("the installed Xray number is not a number")
	}
	return v, nil
}

// putBinary copies the staged binary to its root-owned place, mode 0755, through a temporary file
// and a rename so a running slot of the same release never sees half of it.
func (e XrayEnv) putBinary(from, tag string, m *signv1.Manifest) error {
	var listed bool
	var want uint64
	for _, f := range m.Files {
		if f.Path == "bin/xray" {
			listed, want = true, f.Size
		}
	}
	if !listed {
		return errors.New("the bundle holds no bin/xray")
	}
	// The verifier admits a file up to 4 GiB. A larger binary is refused, never cut: a shortened
	// executable would be installed and allowed, and every config would then fail on exec.
	if want > maxXrayBinary {
		return errors.New("bin/xray is over the size this node installs")
	}
	in, err := os.Open(from)
	if err != nil {
		return errors.New("the staged binary is missing")
	}
	defer in.Close()
	dir := filepath.Dir(e.Layout.Binary(tag))
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".xray-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	// The limit also bounds a staged file that grew after it was verified; the length is then
	// checked against the signed size, so nothing but the whole file is installed.
	n, err := io.Copy(tmp, io.LimitReader(in, maxXrayBinary+1))
	if err != nil {
		return err
	}
	if uint64(n) != want {
		return errors.New("the staged bin/xray is not the size the manifest lists")
	}
	if err := tmp.Chmod(0o755); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, e.Layout.Binary(tag)); err != nil {
		return err
	}
	ok = true
	return nil
}

// readAllow reads xray.allow, one tag a line; what does not read is empty.
func (e XrayEnv) readAllow() []string {
	b, err := os.ReadFile(e.Layout.Allow())
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Fields(string(b)) {
		if xrayrun.ValidVersion(l) {
			out = append(out, l)
		}
	}
	return out
}

// runningVersions are the releases the processes of the running slots were started from, read
// from what /proc/<pid>/exe names under the lib directory: the slot file says what a slot was
// told, the exe says what it runs.
func (e XrayEnv) runningVersions() []string {
	ents, err := os.ReadDir(e.Proc)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	prefix := filepath.ToSlash(e.Layout.Lib) + "/"
	for _, d := range ents {
		n := d.Name()
		if n == "" || n[0] < '0' || n[0] > '9' {
			continue
		}
		exe, err := os.Readlink(filepath.Join(e.Proc, n, "exe"))
		if err != nil {
			continue
		}
		exe = strings.TrimSuffix(filepath.ToSlash(exe), " (deleted)")
		rest, ok := strings.CutPrefix(exe, prefix)
		if !ok {
			continue
		}
		v, base, ok := strings.Cut(rest, "/")
		if ok && base == "xray" && xrayrun.ValidVersion(v) {
			seen[v] = true
		}
	}
	var out []string
	for v := range seen {
		out = append(out, v)
	}
	sort.Strings(out)
	return out
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// joinSorted is the allow file's text: the tags once each, sorted, a line each.
func joinSorted(tags []string) string {
	seen := map[string]bool{}
	var out []string
	for _, t := range tags {
		if !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	sort.Strings(out)
	return strings.Join(out, "\n") + "\n"
}

// writeAtomic writes a root-owned file in /etc/ctrlz/versions through a temporary file and a
// rename: the agent reads these files at any time and must see the old text or the new, never
// half of one.
func (e XrayEnv) writeAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		return err
	}
	// The data is on disk before the name is: a new file renamed over another can otherwise come back
	// empty after a power cut, and the note of a cut run is the one thing that lets the unit finish it.
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(name, path); err != nil {
		return err
	}
	ok = true
	return syncDir(dir)
}

// readNoLink reads a regular file of at most max bytes without following a link: the directory
// is the agent's, so the open refuses any symlink and never blocks, and the handle is judged
// after it is held (the same rule as copyBounded). A missing file is no wanted configs.
func readNoLink(path string, max int64) ([]byte, error) {
	dir := filepath.Dir(path)
	plain, err := os.Lstat(dir)
	if err != nil || plain.Mode()&os.ModeSymlink != 0 || !plain.IsDir() {
		return nil, errors.New("the directory is not a plain directory")
	}
	// The directory is the agent's too: it is held as a root and the file is opened below that
	// handle, so a swap of the directory for a link after this point is not followed. The handle
	// is checked to be the directory Lstat saw, which closes the swap between the two calls.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, errors.New("the directory cannot be opened")
	}
	defer root.Close()
	if held, err := root.Stat("."); err != nil || !os.SameFile(plain, held) {
		return nil, errors.New("the directory changed while it was opened")
	}
	f, err := openRegular(root, filepath.Base(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, errors.New("the file cannot be opened")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return nil, errors.New("the file is not a regular file")
	}
	if fi.Size() > max {
		return nil, errors.New("the file is over its size")
	}
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil || int64(len(b)) > max {
		return nil, errors.New("the file cannot be read")
	}
	return b, nil
}
