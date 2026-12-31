// Package bundles is how the agent fetches the signed bundles the hub wants this node to hold
// (p6-ops 7.1, 7.2): `geoip`, `dnsroot`, `node`, `xray`, `unbound` and `os_debs`. It replaces the
// fetch of one Xray release that P4b ordered through NodeConfig field 18 (D92; the field is
// reserved since O13b) and generalises what bundledl does for a node bundle.
//
// The agent only downloads and verifies (R16). Nothing here installs a binary: the root-owned
// `ctrlz-node upgrade ...` copies the files again and verifies them again before it trusts a
// byte. What this package settles is where bytes may come from and go:
//
//   - From the hub alone, through FetchBundle on the node's own transfer connection. There is no
//     HTTP client here (TestNoHTTPClient), so a URL, a redirect or a mirror cannot be followed.
//   - Only what NodeConfig.wanted_bundles lists. The hub answers nothing else, and this side
//     asks nothing else, so a signed `services` bundle (which holds the never-proxied list in
//     plain text, D42) is never on a node.
//   - Into <dir>/<kind>/ alone: staged in `.staging/<version>`, the manifest first, every file
//     resumed by offset and hashed, the whole tree checked against the signed manifest, then one
//     rename. Names come from the signed manifest and have passed manifest.CheckPath; the one
//     directory name that is not a version, the Xray release tag, passes xrayschema.ValidReleaseTag.
//   - One bundle at a time. A failure is a state of the Heartbeat with a code, and the retry
//     waits 1, 5 and then 30 minutes.
package bundles

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog"
	"github.com/Kup1ng/CtrlZ-Node/internal/verify"
)

// Production paths.
const (
	DefaultDir      = "/var/lib/ctrlz/bundles"
	DefaultVersions = "/etc/ctrlz/versions"
)

// Limits of one fetch.
const (
	// IdleTimeout is how long one FetchBundle stream may go without a chunk.
	IdleTimeout = 30 * time.Second
	// MinRate is the slowest transfer, in bytes a second, one file may take: a hub that sends a
	// byte every few seconds keeps the idle timer alive for ever, so each file also has a
	// whole-file deadline of Idle plus its size at this rate.
	MinRate = 16 << 10
	// maxManifest bounds manifest.json, the one file whose size no manifest states (4.3: 6 MiB).
	maxManifest = 6 << 20
	// SpareBytes is the room left on the disk beyond the bundle itself (7.2).
	SpareBytes = 1 << 30
	// Keep is how many versions of a kind stay on disk.
	Keep = 2
)

// Codes of a failed fetch, the words of p6-ops 6.6 that fit a node (at most 32 bytes in a Heartbeat).
const (
	CodeUnreachable = "unreachable"      // the hub did not serve, or the stream broke
	CodeRefused     = "refused"          // the hub answered NOT_FOUND: the bundle is not wanted of this node (any more)
	CodeSignature   = "signature"        // the manifest is not signed by the root for this kind
	CodeNotFresh    = "not_fresh"        // expired, from the future, or below the highest version held
	CodeBadFile     = "bad_file"         // a file that does not match its manifest, or a manifest the node will not take
	CodeKindRefused = "kind_refused"     // a file the closed list of a data kind does not allow
	CodeConflict    = "version_conflict" // the manifest is of another version than the one wanted
	CodeNoSpace     = "no_space"
	CodeZone        = "zone_invalid"  // the dnsroot zone did not prove itself
	CodeImport      = "import_failed" // the step after the rename (the geoip pair) failed
)

// Hub is the one call of the node's hub client the fetch uses.
type Hub interface {
	FetchBundle(ctx context.Context, in *hubv1.FetchBundleRequest, opts ...grpc.CallOption) (grpc.ServerStreamingClient[hubv1.BlobChunk], error)
}

// Ready is called once a bundle of a data kind is in its directory: the geoip pair goes to dns, the
// root zone to the root zone part. It runs again after a restart for the version already held (the
// state it sets lives in other processes), so it must be repeatable. dir is the bundle's directory.
// An error is the code of the failure and the bundle stays on disk.
type Ready func(ctx context.Context, kind signv1.Kind, version uint64, dir string, m *signv1.Manifest) (code string, err error)

// Config is what a Manager needs.
type Config struct {
	// Hub returns the current transfer client, so a replaced connection is used.
	Hub func() Hub
	// Root is the root of trust.
	Root func() (*signv1.Root, error)
	// Dir is the bundles directory and Versions the root-owned /etc/ctrlz/versions.
	Dir, Versions string
	// Now is the hub-corrected clock in Unix seconds.
	Now func() int64
	// Ready is the step after the rename of a data kind; nil for none.
	Ready Ready
	// FreeBytes is the room a non-root process has on the disk of dir; nil takes catalog.FreeBytes.
	FreeBytes func(dir string) (uint64, error)
	Alert     alert.Alerter
	// Idle, MinRate and Backoff replace the package values, for tests.
	Idle    time.Duration
	MinRate int64
	Backoff []time.Duration
}

// entry is what the manager knows about one wanted kind.
type entry struct {
	version  uint64
	state    hubv1.BundleReportState
	code     string
	failures int
	nextTry  time.Time
	// readyAt is the version whose directory is on disk and whose Ready step has run (or none is
	// needed). A restart starts with none, so a held geoip pair is given to dns again.
	readyAt uint64
	// heldHi is the highest version of the kind held on disk, for installed_version of a data kind.
	heldHi uint64
}

// Manager fetches what the hub wants. It is an agent Part.
type Manager struct {
	cfg  Config
	wake chan struct{}

	mu     sync.Mutex
	wanted map[signv1.Kind]*entry
	// configured is set by the first Config. Until then the wanted list is empty because it is not
	// known yet, not because the hub wants nothing, so no staging area may be called unwanted.
	configured bool
}

// New returns a Manager.
func New(cfg Config) *Manager {
	if cfg.Dir == "" {
		cfg.Dir = DefaultDir
	}
	if cfg.Versions == "" {
		cfg.Versions = DefaultVersions
	}
	if cfg.Idle == 0 {
		cfg.Idle = IdleTimeout
	}
	if cfg.MinRate <= 0 {
		cfg.MinRate = MinRate
	}
	if cfg.Now == nil {
		cfg.Now = func() int64 { return time.Now().Unix() }
	}
	if cfg.FreeBytes == nil {
		cfg.FreeBytes = catalog.FreeBytes
	}
	if cfg.Alert == nil {
		cfg.Alert = alert.Discard{}
	}
	if len(cfg.Backoff) == 0 {
		cfg.Backoff = []time.Duration{time.Minute, 5 * time.Minute, 30 * time.Minute}
	}
	return &Manager{cfg: cfg, wake: make(chan struct{}, 1), wanted: map[signv1.Kind]*entry{}}
}

// KindDir is the directory name of a kind under the bundles directory, and the file name under
// /etc/ctrlz/versions of the root-owned record of what is installed. ok is false for a kind a node
// does not fetch.
func KindDir(k signv1.Kind) (string, bool) {
	switch k {
	case signv1.Kind_KIND_GEOIP:
		return "geoip", true
	case signv1.Kind_KIND_DNSROOT:
		return "dnsroot", true
	case signv1.Kind_KIND_NODE:
		return "node", true
	case signv1.Kind_KIND_XRAY:
		return "xray", true
	case signv1.Kind_KIND_UNBOUND:
		return "unbound", true
	case signv1.Kind_KIND_OS_DEBS:
		return "os_debs", true
	}
	return "", false
}

// Config takes the wanted list of an applied NodeConfig (Part). A kind that is no longer listed is
// forgotten; one whose wanted version changed starts again with no failure on record. It returns
// at once: the work is done by Run.
func (m *Manager) Config(nc *hubv1.NodeConfig) {
	next := map[signv1.Kind]*entry{}
	m.mu.Lock()
	for _, w := range nc.GetWantedBundles() {
		if _, ok := KindDir(w.Kind); !ok || w.Version == 0 {
			continue // a kind this node does not know, or a malformed item: the validator refuses these; skip anyway
		}
		if e, ok := m.wanted[w.Kind]; ok && e.version == w.Version {
			next[w.Kind] = e
			continue
		}
		next[w.Kind] = &entry{version: w.Version, state: hubv1.BundleReportState_BUNDLE_REPORT_STATE_FETCHING}
	}
	m.wanted = next
	m.configured = true
	m.mu.Unlock()
	select {
	case m.wake <- struct{}{}:
	default:
	}
}

// Heartbeat fills `bundles` (7.4): one report for each wanted kind. It copies the state under the
// lock and reads the root-owned version files after it, so a slow disk never holds up a report
// or the work.
func (m *Manager) Heartbeat(hb *hubv1.Heartbeat) {
	type row struct {
		k signv1.Kind
		e entry
	}
	m.mu.Lock()
	rows := make([]row, 0, len(m.wanted))
	for k, e := range m.wanted {
		rows = append(rows, row{k, *e})
	}
	m.mu.Unlock()
	sort.Slice(rows, func(i, j int) bool { return rows[i].k < rows[j].k })
	for _, r := range rows {
		rep := &hubv1.BundleReport{Kind: r.k, Version: r.e.version, State: r.e.state, InstalledVersion: r.e.heldHi}
		if name, _ := KindDir(r.k); r.k != signv1.Kind_KIND_GEOIP && r.k != signv1.Kind_KIND_DNSROOT {
			rep.InstalledVersion = m.installed(name)
		}
		if r.e.state == hubv1.BundleReportState_BUNDLE_REPORT_STATE_FAILED {
			rep.Code = r.e.code
		}
		hb.Bundles = append(hb.Bundles, rep)
	}
}

// installed is what runs. For the node it is node.running, which root writes next to the floor in
// "node" and which falls below it after a rollback (p7-admin-ops 10.3); a host from before that file
// has the floor alone, and the floor is then what runs.
func (m *Manager) installed(name string) uint64 {
	if name == "node" {
		if v, ok := m.versionFile("node.running"); ok {
			return v
		}
	}
	v, _ := m.versionFile(name)
	return v
}

func (m *Manager) versionFile(name string) (uint64, bool) {
	b, err := os.ReadFile(filepath.Join(m.cfg.Versions, name))
	if err != nil {
		return 0, false
	}
	v, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	return v, err == nil
}

// NodeReady says the node bundle of this version is the wanted one and is on disk, verified: what the
// upgrade part needs before it writes a request. It is false while the bundle is being fetched, after a
// failure, and for any version the hub does not want now.
func (m *Manager) NodeReady(version uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	e := m.wanted[signv1.Kind_KIND_NODE]
	return e != nil && version != 0 && e.version == version && e.state == hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY
}

// Run works until ctx ends: a pass over the wanted list on each change and when a backoff ends.
func (m *Manager) Run(ctx context.Context) {
	for {
		next := m.pass(ctx)
		var timer <-chan time.Time
		if !next.IsZero() {
			t := time.NewTimer(time.Until(next))
			defer t.Stop()
			timer = t.C
		}
		select {
		case <-ctx.Done():
			return
		case <-m.wake:
		case <-timer:
		}
	}
}

// pass takes each wanted kind that is due, one fetch at a time, and returns when the earliest
// failed kind may be tried again (zero for none).
func (m *Manager) pass(ctx context.Context) time.Time {
	// pass is the only caller of fetch, so no stage is being written while this runs.
	m.sweepUnwanted()
	for {
		k, e, ok := m.nextDue()
		if !ok {
			break
		}
		if ctx.Err() != nil {
			return time.Time{}
		}
		m.work(ctx, k, e)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var next time.Time
	for _, e := range m.wanted {
		if e.state == hubv1.BundleReportState_BUNDLE_REPORT_STATE_FAILED && (next.IsZero() || e.nextTry.Before(next)) {
			next = e.nextTry
		}
	}
	return next
}

// nextDue picks a wanted kind that is not ready and not in its backoff. Kinds go in kind order, so
// the order is the same on every node and in every test.
func (m *Manager) nextDue() (signv1.Kind, entry, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	kinds := make([]signv1.Kind, 0, len(m.wanted))
	for k := range m.wanted {
		kinds = append(kinds, k)
	}
	sort.Slice(kinds, func(i, j int) bool { return kinds[i] < kinds[j] })
	now := time.Now()
	for _, k := range kinds {
		e := m.wanted[k]
		if e.readyAt == e.version {
			continue
		}
		if e.state == hubv1.BundleReportState_BUNDLE_REPORT_STATE_FAILED && now.Before(e.nextTry) {
			continue
		}
		return k, *e, true
	}
	return 0, entry{}, false
}

// work makes one wanted bundle ready: found on disk, or fetched, and then its Ready step.
func (m *Manager) work(ctx context.Context, k signv1.Kind, e entry) {
	m.set(k, e.version, hubv1.BundleReportState_BUNDLE_REPORT_STATE_FETCHING, "")
	code, err := m.make(ctx, k, e.version)
	hi := m.highest(k)
	m.finish(k, e.version, hi, code, err)
}

func (m *Manager) set(k signv1.Kind, version uint64, st hubv1.BundleReportState, code string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if e := m.wanted[k]; e != nil && e.version == version {
		e.state, e.code = st, code
	}
}

func (m *Manager) finish(k signv1.Kind, version, hi uint64, code string, err error) {
	m.mu.Lock()
	e := m.wanted[k]
	if e == nil || e.version != version {
		m.mu.Unlock()
		return // the list moved on while this ran
	}
	e.heldHi = hi
	if err == nil {
		e.state, e.code, e.failures, e.readyAt = hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY, "", 0, version
		m.mu.Unlock()
		alert.Clear(m.cfg.Alert, alert.BundleFailed)
		return
	}
	e.failures++
	e.state, e.code = hubv1.BundleReportState_BUNDLE_REPORT_STATE_FAILED, code
	back := m.cfg.Backoff[min(e.failures-1, len(m.cfg.Backoff)-1)]
	e.nextTry = time.Now().Add(back)
	m.mu.Unlock()
	// The detail is the kind and the code, never what the hub said or a path.
	name, _ := KindDir(k)
	m.cfg.Alert.Alert(alert.Alert{Code: alert.BundleFailed, Detail: name + ": " + code})
}

// make returns the code of a failure with the error. An error carries no secret and no path from
// the hub: it is for the test and the journal at most.
func (m *Manager) make(ctx context.Context, k signv1.Kind, version uint64) (string, error) {
	name, _ := KindDir(k)
	// A kind root installs is not fetched again once the number root recorded is at or above the
	// wanted one: the bundle is on the host already, and root's own copy under
	// /var/lib/ctrlz-upgrade is what a rollback uses.
	if k != signv1.Kind_KIND_GEOIP && k != signv1.Kind_KIND_DNSROOT && m.installed(name) >= version {
		return "", nil
	}
	held := m.held(k)
	dir, have := held[version]
	if !have {
		var code string
		var err error
		dir, code, err = m.fetch(ctx, k, version)
		if err != nil {
			return code, err
		}
	}
	dest := filepath.Join(m.cfg.Dir, name, dir)
	if m.cfg.Ready != nil && (k == signv1.Kind_KIND_GEOIP || k == signv1.Kind_KIND_DNSROOT) {
		man, err := readManifest(dest)
		if err != nil {
			return CodeBadFile, err
		}
		if code, err := m.cfg.Ready(ctx, k, version, dest, man); err != nil {
			return code, err
		}
	}
	m.prune(k)
	return "", nil
}

// held maps each version on disk to its directory name. The manifests are read as they are: the
// directory is the agent's own and was verified when it was fetched, and this only decides what
// need not be fetched again and what the rollback floor is. Root verifies again before it installs.
func (m *Manager) held(k signv1.Kind) map[uint64]string {
	name, _ := KindDir(k)
	ents, err := os.ReadDir(filepath.Join(m.cfg.Dir, name))
	if err != nil {
		return nil
	}
	out := map[uint64]string{}
	for _, d := range ents {
		if !d.IsDir() || strings.HasPrefix(d.Name(), ".") {
			continue
		}
		man, err := readManifest(filepath.Join(m.cfg.Dir, name, d.Name()))
		if err != nil || man.Kind != k {
			continue
		}
		out[man.Version] = d.Name()
	}
	return out
}

func readManifest(dir string) (*signv1.Manifest, error) {
	env, err := bundle.ReadEnvelope(filepath.Join(dir, bundle.ManifestFile))
	if err != nil {
		return nil, err
	}
	man := &signv1.Manifest{}
	if err := proto.Unmarshal(env.Payload, man); err != nil {
		return nil, err
	}
	return man, nil
}

// highest is the rollback floor of a kind: the highest version held or installed.
func (m *Manager) highest(k signv1.Kind) uint64 {
	name, _ := KindDir(k)
	hi := m.installed(name)
	if f, ok := m.versionFile(name); ok {
		hi = max(hi, f) // after a rollback the floor is above what runs
	}
	for v := range m.held(k) {
		hi = max(hi, v)
	}
	return hi
}

// prune keeps the two newest versions of a kind, and the one root has installed.
func (m *Manager) prune(k signv1.Kind) {
	name, _ := KindDir(k)
	held := m.held(k)
	vs := make([]uint64, 0, len(held))
	for v := range held {
		vs = append(vs, v)
	}
	sort.Slice(vs, func(i, j int) bool { return vs[i] > vs[j] })
	inst := m.installed(name)
	for i, v := range vs {
		if i < Keep || v == inst {
			continue
		}
		_ = os.RemoveAll(filepath.Join(m.cfg.Dir, name, held[v]))
	}
}

// ---- the fetch

// fetch brings a bundle into its directory and returns the directory's name.
func (m *Manager) fetch(ctx context.Context, k signv1.Kind, version uint64) (dirName, code string, err error) {
	name, _ := KindDir(k)
	kdir := filepath.Join(m.cfg.Dir, name)
	mode := os.FileMode(0o700)
	if k == signv1.Kind_KIND_GEOIP {
		mode = 0o755 // dns reads this one; the umask and the setgid directory make it 0750 group ctrlz
	}
	stage := filepath.Join(kdir, ".staging", strconv.FormatUint(version, 10))
	if err := os.MkdirAll(stage, mode); err != nil {
		return "", CodeNoSpace, fmt.Errorf("bundles: %w", err)
	}
	if k != signv1.Kind_KIND_GEOIP {
		// bundles/ is group ctrlz and dns is in the group: only the geoip directory may be entered by
		// it. A kind directory an older agent made looser is tightened (p6-catalog 10.1).
		_ = os.Chmod(kdir, 0o700)
	}
	// A partial of a version that is no longer the one wanted will never be resumed: it goes, so
	// abandoned stages cannot add up to the free-space floor.
	m.sweepStaging(kdir, strconv.FormatUint(version, 10))
	root, err := os.OpenRoot(stage)
	if err != nil {
		return "", CodeBadFile, fmt.Errorf("bundles: %w", err)
	}
	defer root.Close()
	wipe := func() { _ = root.Close(); _ = os.RemoveAll(stage) }

	// The manifest is fetched afresh on every attempt: it is small, and what resumes is the files.
	_ = root.Remove(bundle.ManifestFile)
	if code, err := m.fetchTo(ctx, root, k, version, bundle.ManifestFile, 0, maxManifest, mode); err != nil {
		if code == CodeBadFile {
			wipe()
		}
		return "", code, err
	}
	man, code, err := m.verifyManifest(stage, k, version)
	if err != nil {
		wipe()
		return "", code, err
	}
	var total, have uint64
	for _, f := range man.Files {
		total += f.Size
		if st, err := root.Stat(filepath.FromSlash(f.Path)); err == nil && st.Mode().IsRegular() && uint64(st.Size()) <= f.Size {
			have += uint64(st.Size())
		}
	}
	// Room first: what is still to come plus 1 GiB, so a node never fills its disk with a bundle.
	if free, err := m.cfg.FreeBytes(m.cfg.Dir); err == nil && free < total-have+SpareBytes {
		return "", CodeNoSpace, errors.New("bundles: not enough room")
	}
	for _, f := range man.Files {
		if code, err := m.fetchFile(ctx, root, k, version, f, mode); err != nil {
			if code == CodeBadFile {
				// A hub that sends more than the manifest lists, or a name that is no name: nothing of
				// this attempt is worth resuming.
				wipe()
			}
			return "", code, err
		}
	}
	if err := verify.Dir(man, stage); err != nil {
		// A resumed file whose first part was wrong fails here: start again from nothing.
		wipe()
		return "", CodeBadFile, fmt.Errorf("bundles: the staged bundle does not match its manifest: %w", err)
	}
	_ = root.Close()
	dirName = strconv.FormatUint(version, 10)
	if k == signv1.Kind_KIND_XRAY {
		// `ctrlz-node upgrade xray <tag>` opens the bundle by the release it carries (7.7 step 3).
		dirName = man.Tag
	}
	dest := filepath.Join(kdir, dirName)
	if err := os.RemoveAll(dest); err != nil {
		return "", CodeBadFile, fmt.Errorf("bundles: %w", err)
	}
	if err := os.Rename(stage, dest); err != nil {
		return "", CodeBadFile, fmt.Errorf("bundles: %w", err)
	}
	return dirName, "", nil
}

// sweepStaging removes every .staging entry of a kind directory except keep ("" removes all).
func (m *Manager) sweepStaging(kdir, keep string) {
	sdir := filepath.Join(kdir, ".staging")
	ents, err := os.ReadDir(sdir)
	if err != nil {
		return
	}
	for _, d := range ents {
		if d.Name() != keep {
			_ = os.RemoveAll(filepath.Join(sdir, d.Name()))
		}
	}
}

// sweepUnwanted removes the staging area of every kind the hub does not want any more.
func (m *Manager) sweepUnwanted() {
	m.mu.Lock()
	if !m.configured {
		// Run's first pass comes before the hub has handed over any config. Sweeping now would delete
		// the partial download of a version that is still wanted on every agent start, and a download
		// slower than the restarts would never finish.
		m.mu.Unlock()
		return
	}
	want := map[signv1.Kind]bool{}
	for k := range m.wanted {
		want[k] = true
	}
	m.mu.Unlock()
	for _, k := range []signv1.Kind{signv1.Kind_KIND_GEOIP, signv1.Kind_KIND_DNSROOT, signv1.Kind_KIND_NODE,
		signv1.Kind_KIND_XRAY, signv1.Kind_KIND_UNBOUND, signv1.Kind_KIND_OS_DEBS} {
		if name, ok := KindDir(k); ok && !want[k] {
			m.sweepStaging(filepath.Join(m.cfg.Dir, name), "")
		}
	}
}

// verifyManifest checks the manifest the hub sent against the trusted root, the clock and the
// rollback floor, and that it is the version asked for: the hub is not trusted to say which
// version it serves.
func (m *Manager) verifyManifest(stage string, k signv1.Kind, version uint64) (*signv1.Manifest, string, error) {
	env, err := bundle.ReadEnvelope(filepath.Join(stage, bundle.ManifestFile))
	if err != nil {
		return nil, CodeBadFile, fmt.Errorf("bundles: the manifest does not read: %w", err)
	}
	trust, err := m.cfg.Root()
	if err != nil {
		return nil, CodeSignature, fmt.Errorf("bundles: no trusted root: %w", err)
	}
	now := m.cfg.Now()
	man, err := manifest.VerifyManifest(env, trust, k, now)
	if err != nil {
		return nil, CodeSignature, fmt.Errorf("bundles: the manifest is not signed by the root: %w", err)
	}
	if err := manifest.CheckManifestFresh(man, now, m.highest(k)); err != nil {
		return nil, CodeNotFresh, fmt.Errorf("bundles: %w", err)
	}
	if man.Version != version {
		return nil, CodeConflict, errors.New("bundles: the manifest is of another version than the one wanted")
	}
	if err := manifest.CheckNodeFiles(man); err != nil {
		return nil, CodeKindRefused, fmt.Errorf("bundles: %w", err)
	}
	if k == signv1.Kind_KIND_XRAY && !xrayschema.ValidReleaseTag(man.Tag) {
		return nil, CodeBadFile, errors.New("bundles: an Xray manifest without a release tag")
	}
	var total uint64
	for _, f := range man.Files {
		if total += f.Size; total > verify.MaxBundleTotal {
			return nil, CodeBadFile, errors.New("bundles: the listed sizes are over the cap")
		}
	}
	return man, "", nil
}

// fetchFile brings one listed file, resuming from what a failed attempt left.
func (m *Manager) fetchFile(ctx context.Context, root *os.Root, k signv1.Kind, version uint64, f *signv1.FileEntry, mode os.FileMode) (string, error) {
	have := int64(0)
	if st, err := root.Stat(filepath.FromSlash(f.Path)); err == nil && st.Mode().IsRegular() {
		have = st.Size()
	}
	if uint64(have) > f.Size {
		if err := root.Remove(filepath.FromSlash(f.Path)); err != nil {
			return CodeBadFile, fmt.Errorf("bundles: %w", err)
		}
		have = 0
	}
	if uint64(have) == f.Size && f.Size > 0 {
		return "", nil
	}
	return m.fetchTo(ctx, root, k, version, f.Path, have, int64(f.Size), mode)
}

// fetchTo streams one named file into the staging root from offset on, at most limit bytes in all.
func (m *Manager) fetchTo(ctx context.Context, root *os.Root, k signv1.Kind, version uint64, name string, offset, limit int64, mode os.FileMode) (string, error) {
	if err := CheckRef(name); err != nil {
		return CodeBadFile, err
	}
	if dir := filepath.Dir(filepath.FromSlash(name)); dir != "." {
		if err := root.MkdirAll(dir, mode); err != nil {
			return CodeBadFile, fmt.Errorf("bundles: %w", err)
		}
	}
	// The deadline bounds the whole file; the idle timer below only catches a stall.
	ctx, cancel := context.WithTimeout(ctx, m.cfg.Idle+time.Duration(limit-offset)*time.Second/time.Duration(m.cfg.MinRate))
	defer cancel()
	idle := time.AfterFunc(m.cfg.Idle, cancel)
	defer idle.Stop()

	hub := m.cfg.Hub()
	if hub == nil {
		return CodeUnreachable, errors.New("bundles: no hub connection")
	}
	st, err := hub.FetchBundle(ctx, &hubv1.FetchBundleRequest{Kind: k, Version: version, Path: name, Offset: uint64(offset)})
	if err != nil {
		return codeOf(err), fmt.Errorf("bundles: the hub would not serve a file: %w", err)
	}
	f, err := root.OpenFile(filepath.FromSlash(name), os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o644)
	if err != nil {
		return CodeBadFile, fmt.Errorf("bundles: %w", err)
	}
	defer f.Close()
	off := offset
	for {
		ch, err := st.Recv()
		if err == io.EOF {
			break
		}
		if err != nil {
			return codeOf(err), fmt.Errorf("bundles: the transfer broke: %w", err)
		}
		if int64(ch.Offset) != off {
			return CodeBadFile, errors.New("bundles: a chunk at an unexpected offset")
		}
		// Only data counts as progress: an empty chunk that ends nothing is refused, so a hub
		// that sends empty chunks cannot keep the idle timer alive.
		if len(ch.Data) == 0 && !ch.Last {
			return CodeBadFile, errors.New("bundles: an empty chunk that is not the last")
		}
		idle.Reset(m.cfg.Idle)
		if off+int64(len(ch.Data)) > limit {
			return CodeBadFile, ErrTooBig
		}
		if _, err := f.Write(ch.Data); err != nil {
			return CodeNoSpace, fmt.Errorf("bundles: %w", err)
		}
		off += int64(len(ch.Data))
		if ch.Last {
			break
		}
	}
	return "", f.Close()
}

// codeOf is the code a transport error gets: a NOT_FOUND is the hub saying this bundle is not
// wanted of this node, which is not an outage.
func codeOf(err error) string {
	if status.Code(err) == codes.NotFound {
		return CodeRefused
	}
	return CodeUnreachable
}

// ErrOutsideHub is a URL, an absolute or a network path: anything that is not a name inside the
// bundle the hub serves.
var ErrOutsideHub = errors.New("bundles: a bundle is fetched from the hub by a relative name only")

// ErrTooBig is a file that grows past the size its manifest lists.
var ErrTooBig = errors.New("bundles: the hub sent more than the listed size")

// CheckRef refuses what is not a relative name inside the bundle. A URL has a colon or starts with
// slashes, which manifest.CheckPath refuses too, but the answer says why.
func CheckRef(ref string) error {
	if strings.Contains(ref, ":") || strings.HasPrefix(ref, "/") || strings.HasPrefix(ref, `\`) {
		return ErrOutsideHub
	}
	if err := manifest.CheckPath(ref); err != nil {
		return fmt.Errorf("bundles: %w", err)
	}
	return nil
}
