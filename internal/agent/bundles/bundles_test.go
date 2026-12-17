package bundles

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
)

const (
	kGeo  = signv1.Kind_KIND_GEOIP
	kRoot = signv1.Kind_KIND_DNSROOT
	kNode = signv1.Kind_KIND_NODE
	kXray = signv1.Kind_KIND_XRAY
	kUnb  = signv1.Kind_KIND_UNBOUND
	kOS   = signv1.Kind_KIND_OS_DEBS
)

var t0 = time.Now().Unix()

// fixture is a root with a bundle role (two of three offline keys) and a catalog role (one
// online key), which is how P6 splits code from data (SC 13).
type fixture struct {
	root    *signv1.Root
	offline []ed25519.PrivateKey
	catalog ed25519.PrivateKey
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	fx := &fixture{}
	r := &signv1.Root{Version: 1, ExpiresAt: time.Now().Add(48 * time.Hour).Unix(), Threshold: 2}
	var ids [][]byte
	for i := 0; i < 3; i++ {
		_, k, err := ed25519.GenerateKey(rand.Reader)
		must(t, err)
		fx.offline = append(fx.offline, k)
		pub := k.Public().(ed25519.PublicKey)
		r.Keys = append(r.Keys, &signv1.PublicKey{KeyId: manifest.KeyID(pub), Ed25519: pub})
		ids = append(ids, manifest.KeyID(pub))
	}
	_, ck, err := ed25519.GenerateKey(rand.Reader)
	must(t, err)
	fx.catalog = ck
	cpub := ck.Public().(ed25519.PublicKey)
	r.Keys = append(r.Keys, &signv1.PublicKey{KeyId: manifest.KeyID(cpub), Ed25519: cpub})
	r.RootKeyIds = ids
	r.Roles = []*signv1.RoleGrant{
		{Role: signv1.Role_ROLE_BUNDLE, KeyIds: ids, Threshold: 2, ExpiresAt: r.ExpiresAt},
		{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{manifest.KeyID(cpub)}, Threshold: 1, ExpiresAt: r.ExpiresAt},
	}
	fx.root = r
	return fx
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// served is one bundle as the hub holds it.
type served struct {
	manifest []byte
	files    map[string][]byte
}

type spec struct {
	kind    signv1.Kind
	version uint64
	tag     string
	created int64
	expires int64
	files   map[string]string
	signers []ed25519.PrivateKey // nil: the right ones for the kind
}

func (fx *fixture) build(t *testing.T, s spec) *served {
	t.Helper()
	if s.created == 0 {
		s.created = t0
	}
	if s.expires == 0 {
		s.expires = t0 + 3600
	}
	m := &signv1.Manifest{Kind: s.kind, Version: s.version, MinVersion: 1, CreatedAt: s.created, ExpiresAt: s.expires, Tag: s.tag}
	sv := &served{files: map[string][]byte{}}
	names := make([]string, 0, len(s.files))
	for n := range s.files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b := []byte(s.files[n])
		h := sha256.Sum256(b)
		m.Files = append(m.Files, &signv1.FileEntry{Path: n, Sha256: h[:], Size: uint64(len(b))})
		sv.files[n] = b
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	must(t, err)
	env := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(s.kind), Payload: payload}
	signers := s.signers
	if signers == nil {
		if role, _ := manifest.RoleFor(env.PayloadType); role == signv1.Role_ROLE_CATALOG {
			signers = []ed25519.PrivateKey{fx.catalog}
		} else {
			signers = fx.offline[:2]
		}
	}
	bundle.Sign(env, signers...)
	raw, err := bundle.MarshalEnvelope(env)
	must(t, err)
	sv.manifest = raw
	return sv
}

type req struct {
	kind    signv1.Kind
	version uint64
	path    string
	offset  uint64
}

// fakeHub is the hub's side of FetchBundle: it answers only a kind and version of the node's
// wanted list at the moment of the call and NOT_FOUND for every other, the way O5's gate does.
type fakeHub struct {
	mu     sync.Mutex
	bundle map[[2]uint64]*served
	wanted map[[2]uint64]bool
	reqs   []req
	// cutAfter makes the stream of a path end with an error after this many bytes of the file.
	cutAfter map[string]int
	tamper   func(path string, b []byte) []byte
	stall    string
}

func newHub() *fakeHub {
	return &fakeHub{bundle: map[[2]uint64]*served{}, wanted: map[[2]uint64]bool{}, cutAfter: map[string]int{}}
}

func (h *fakeHub) put(s spec, sv *served) {
	h.mu.Lock()
	defer h.mu.Unlock()
	k := [2]uint64{uint64(s.kind), s.version}
	h.bundle[k] = sv
	h.wanted[k] = true
}

func (h *fakeHub) requests() []req {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]req(nil), h.reqs...)
}

func (h *fakeHub) FetchBundle(ctx context.Context, in *hubv1.FetchBundleRequest, _ ...grpc.CallOption) (grpc.ServerStreamingClient[hubv1.BlobChunk], error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.reqs = append(h.reqs, req{in.Kind, in.Version, in.Path, in.Offset})
	k := [2]uint64{uint64(in.Kind), in.Version}
	sv := h.bundle[k]
	if sv == nil || !h.wanted[k] {
		return nil, status.Error(codes.NotFound, "not found")
	}
	var b []byte
	if in.Path == bundle.ManifestFile {
		b = sv.manifest
	} else if f, ok := sv.files[in.Path]; ok {
		b = f
	} else {
		return nil, status.Error(codes.NotFound, "not found")
	}
	if h.tamper != nil {
		b = h.tamper(in.Path, b)
	}
	if in.Offset > uint64(len(b)) {
		return nil, status.Error(codes.OutOfRange, "offset")
	}
	cut := -1
	if n, ok := h.cutAfter[in.Path]; ok {
		cut = n
	}
	return &stream{ctx: ctx, b: b, off: int(in.Offset), cut: cut, stall: h.stall == in.Path}, nil
}

type stream struct {
	grpc.ClientStream
	ctx   context.Context
	b     []byte
	off   int
	cut   int // total bytes of the file after which the stream breaks, -1 for never
	stall bool
	done  bool
}

func (s *stream) Recv() (*hubv1.BlobChunk, error) {
	if s.stall {
		<-s.ctx.Done()
		return nil, s.ctx.Err()
	}
	if s.done {
		return nil, io.EOF
	}
	if s.cut >= 0 && s.off >= s.cut {
		return nil, errors.New("the connection broke")
	}
	n := min(len(s.b)-s.off, 5)
	if s.cut >= 0 {
		n = min(n, s.cut-s.off)
	}
	ch := &hubv1.BlobChunk{Offset: uint64(s.off), Data: s.b[s.off : s.off+n]}
	s.off += n
	if s.off == len(s.b) {
		ch.Last, s.done = true, true
	}
	return ch, nil
}

type rig struct {
	t     *testing.T
	fx    *fixture
	hub   *fakeHub
	m     *Manager
	dir   string
	vers  string
	al    *alert.Memory
	ready []string
	// readyCode makes the Ready step fail with this code.
	readyCode string
	free      uint64
	clock     int64
}

func newRig(t *testing.T) *rig {
	t.Helper()
	r := &rig{t: t, fx: newFixture(t), hub: newHub(), dir: filepath.Join(t.TempDir(), "bundles"), vers: t.TempDir(), al: &alert.Memory{}, free: 1 << 40, clock: t0}
	r.m = r.manager()
	return r
}

func (r *rig) manager() *Manager {
	return New(Config{
		Hub: func() Hub { return r.hub }, Root: func() (*signv1.Root, error) { return r.fx.root, nil },
		Dir: r.dir, Versions: r.vers, Now: func() int64 { return r.clock },
		Ready: func(_ context.Context, k signv1.Kind, v uint64, dir string, m *signv1.Manifest) (string, error) {
			r.ready = append(r.ready, k.String()+":"+strconv.FormatUint(v, 10)+":"+filepath.Base(dir))
			if r.readyCode != "" {
				return r.readyCode, errors.New("ready failed")
			}
			return "", nil
		},
		FreeBytes: func(string) (uint64, error) { return r.free, nil },
		Alert:     r.al, Idle: 300 * time.Millisecond, Backoff: []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond},
	})
}

func want(items ...*hubv1.WantedBundle) *hubv1.NodeConfig {
	return &hubv1.NodeConfig{WantedBundles: items}
}

func w(k signv1.Kind, v uint64) *hubv1.WantedBundle { return &hubv1.WantedBundle{Kind: k, Version: v} }

func (r *rig) report(k signv1.Kind) *hubv1.BundleReport {
	hb := &hubv1.Heartbeat{}
	r.m.Heartbeat(hb)
	for _, b := range hb.Bundles {
		if b.Kind == k {
			return b
		}
	}
	return nil
}

func (r *rig) pass() { r.m.pass(context.Background()) }

func (r *rig) tree(kind string) []string {
	var out []string
	_ = filepath.WalkDir(filepath.Join(r.dir, kind), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(filepath.Join(r.dir, kind), p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

func (r *rig) requireFailed(k signv1.Kind, code string) {
	r.t.Helper()
	rep := r.report(k)
	if rep == nil || rep.State != hubv1.BundleReportState_BUNDLE_REPORT_STATE_FAILED || rep.Code != code {
		r.t.Fatalf("report %v, want failed with %q", rep, code)
	}
}

func kindName(k signv1.Kind) string { n, _ := KindDir(k); return n }

func dirNames(t *testing.T, dir string) string {
	t.Helper()
	var out []string
	es, _ := os.ReadDir(dir)
	for _, e := range es {
		if !strings.HasPrefix(e.Name(), ".") {
			out = append(out, e.Name())
		}
	}
	return strings.Join(out, ",")
}

// Every fetchable kind comes into <dir>/<kind>/<version>, the Xray one by its release tag, with
// the files the manifest lists and nothing else, and reports READY.
func TestEachKindIsFetchedAndVerified(t *testing.T) {
	r := newRig(t)
	cases := []spec{
		{kind: kNode, version: 7, files: map[string]string{"bin/ctrlz-node": "NODE", "packaging/install/apply.sh": "sh"}},
		{kind: kXray, version: 4, tag: "v26.11.9", files: map[string]string{"bin/xray": "XRAYBINARY"}},
		{kind: kUnb, version: 3, files: map[string]string{"debs/unbound.deb": "DEB"}},
		{kind: kOS, version: 2, files: map[string]string{"debs/a.deb": "A", "debs/b.deb": "B"}},
		{kind: kGeo, version: 20261205, files: map[string]string{"country.mmdb": "COUNTRY", "asn.mmdb": "ASN"}},
		{kind: kRoot, version: 202612051200, files: map[string]string{"root.zone": "ZONE"}},
	}
	var items []*hubv1.WantedBundle
	for _, c := range cases {
		r.hub.put(c, r.fx.build(t, c))
		items = append(items, w(c.kind, c.version))
	}
	r.m.Config(want(items...))
	r.pass()
	for _, c := range cases {
		name := kindName(c.kind)
		dirName := strconv.FormatUint(c.version, 10)
		if c.kind == kXray {
			dirName = c.tag
		}
		for n, content := range c.files {
			got, err := os.ReadFile(filepath.Join(r.dir, name, dirName, filepath.FromSlash(n)))
			if err != nil || string(got) != content {
				t.Errorf("%s/%s/%s: %q %v", name, dirName, n, got, err)
			}
		}
		if _, err := os.Stat(filepath.Join(r.dir, name, dirName, bundle.ManifestFile)); err != nil {
			t.Errorf("%s: no manifest kept", name)
		}
		if rep := r.report(c.kind); rep == nil || rep.State != hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY || rep.Version != c.version {
			t.Errorf("%s: report %v", name, rep)
		}
		// Nothing is left in staging.
		if es, _ := os.ReadDir(filepath.Join(r.dir, name, ".staging")); len(es) != 0 {
			t.Errorf("%s: staging holds %d entries", name, len(es))
		}
	}
	// The Ready step ran for the two data kinds and for no other.
	sort.Strings(r.ready)
	if strings.Join(r.ready, ",") != "KIND_DNSROOT:202612051200:202612051200,KIND_GEOIP:20261205:20261205" {
		t.Errorf("Ready calls: %v", r.ready)
	}
	hb := &hubv1.Heartbeat{}
	r.m.Heartbeat(hb)
	hb.BlobMajorMax = 1 // the other fields of a Heartbeat are the agent's
	if err := wire.ValidateHeartbeat(hb); err != nil {
		t.Errorf("the Heartbeat does not validate: %v", err)
	}
}

// What is not in the wanted list is never asked for, and a kind a node does not fetch is not
// taken from a list (the hub's validator refuses it; this side skips it as well).
func TestOnlyWhatIsWantedIsAsked(t *testing.T) {
	r := newRig(t)
	s := spec{kind: kNode, version: 7, files: map[string]string{"bin/x": "x"}}
	r.hub.put(s, r.fx.build(t, s))
	other := spec{kind: signv1.Kind_KIND_SERVICES, version: 1, files: map[string]string{"never.txt": "n"}}
	r.hub.put(other, r.fx.build(t, other))
	r.m.Config(want(w(kNode, 7), w(signv1.Kind_KIND_SERVICES, 1), w(signv1.Kind_KIND_FILTERS, 1), w(kGeo, 0)))
	r.pass()
	for _, q := range r.hub.requests() {
		if q.kind != kNode {
			t.Errorf("a request for %v", q.kind)
		}
	}
	hb := &hubv1.Heartbeat{}
	r.m.Heartbeat(hb)
	if len(hb.Bundles) != 1 {
		t.Errorf("reports: %v", hb.Bundles)
	}
}

// Every way a bundle can be wrong leaves nothing on disk, reports a failure with its code, and
// raises the alert with no hub text in it.
func TestRefusals(t *testing.T) {
	good := map[string]string{"bin/x": "xx"}
	cases := []struct {
		name  string
		build func(r *rig) spec
		code  string
	}{
		{"signed by one key of two", func(r *rig) spec {
			return spec{kind: kNode, version: 7, files: good, signers: r.fx.offline[:1]}
		}, CodeSignature},
		{"signed by the catalog key, a code kind", func(r *rig) spec {
			return spec{kind: kNode, version: 7, files: good, signers: []ed25519.PrivateKey{r.fx.catalog}}
		}, CodeSignature},
		{"a data kind signed by the offline keys alone", func(r *rig) spec {
			return spec{kind: kGeo, version: 7, files: map[string]string{"country.mmdb": "c"}, signers: r.fx.offline[:2]}
		}, CodeSignature},
		{"expired", func(r *rig) spec {
			return spec{kind: kNode, version: 7, files: good, created: t0 - 7200, expires: t0 - 3600}
		}, CodeNotFresh},
		{"from the future", func(r *rig) spec {
			return spec{kind: kNode, version: 7, files: good, created: t0 + 3*86400}
		}, CodeNotFresh},
		{"another version than wanted", func(r *rig) spec { return spec{kind: kNode, version: 8, files: good} }, CodeConflict},
		{"a geoip manifest that lists another file", func(r *rig) spec {
			return spec{kind: kGeo, version: 7, files: map[string]string{"country.mmdb": "c", "authorized_keys": "k"}}
		}, CodeKindRefused},
		{"a dnsroot manifest with two files", func(r *rig) spec {
			return spec{kind: kRoot, version: 7, files: map[string]string{"root.zone": "z", "extra": "e"}}
		}, CodeKindRefused},
		{"an Xray bundle with no release tag", func(r *rig) spec { return spec{kind: kXray, version: 7, files: good} }, CodeBadFile},
		{"an Xray tag that is a path", func(r *rig) spec { return spec{kind: kXray, version: 7, tag: "../x", files: good} }, CodeBadFile},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			s := c.build(r)
			served := r.fx.build(t, s)
			// The hub files it under the version asked, so a manifest of another version is a lie of the hub.
			sp := s
			sp.version = 7
			r.hub.put(sp, served)
			r.m.Config(want(w(s.kind, 7)))
			r.pass()
			r.requireFailed(s.kind, c.code)
			if left := r.tree(kindName(s.kind)); len(left) != 0 {
				t.Errorf("files left behind: %v", left)
			}
			if r.al.Count(alert.BundleFailed) != 1 || !strings.Contains(r.al.Last(alert.BundleFailed), c.code) {
				t.Errorf("alert %q", r.al.Last(alert.BundleFailed))
			}
		})
	}
}

// A bundle whose version is not above what the node holds is a rollback and is refused, whoever
// signed it; the one held stays.
func TestRollbackBelowAHeldVersionIsRefused(t *testing.T) {
	r := newRig(t)
	newer := spec{kind: kGeo, version: 20261206, files: map[string]string{"country.mmdb": "new"}}
	r.hub.put(newer, r.fx.build(t, newer))
	r.m.Config(want(w(kGeo, 20261206)))
	r.pass()
	older := spec{kind: kGeo, version: 20261201, files: map[string]string{"country.mmdb": "old"}}
	r.hub.put(older, r.fx.build(t, older))
	r.m.Config(want(w(kGeo, 20261201)))
	r.pass()
	r.requireFailed(kGeo, CodeNotFresh)
	if b, _ := os.ReadFile(filepath.Join(r.dir, "geoip", "20261206", "country.mmdb")); string(b) != "new" {
		t.Error("the newer bundle is gone")
	}
}

func TestATamperedOrLongerFileIsRefusedAndStagingIsWiped(t *testing.T) {
	for name, tamper := range map[string]func(string, []byte) []byte{
		"flipped byte": func(p string, b []byte) []byte {
			if p == "bin/x" {
				b = append([]byte(nil), b...)
				b[0] ^= 1
			}
			return b
		},
		"longer file": func(p string, b []byte) []byte {
			if p == "bin/x" {
				return append(append([]byte(nil), b...), 'x')
			}
			return b
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			s := spec{kind: kNode, version: 7, files: map[string]string{"bin/x": "abcdefghij"}}
			r.hub.put(s, r.fx.build(t, s))
			r.hub.tamper = tamper
			r.m.Config(want(w(kNode, 7)))
			r.pass()
			r.requireFailed(kNode, CodeBadFile)
			if left := r.tree("node"); len(left) != 0 {
				t.Errorf("left behind: %v", left)
			}
		})
	}
}

// The transport failures: NOT_FOUND is the hub saying the bundle is not wanted, a break is an
// outage, a stall ends at the idle timeout.
func TestTransportCodes(t *testing.T) {
	s := spec{kind: kNode, version: 7, files: map[string]string{"bin/x": "abcdefghij"}}
	t.Run("not found", func(t *testing.T) {
		r := newRig(t)
		r.hub.put(s, r.fx.build(t, s))
		r.hub.wanted = map[[2]uint64]bool{}
		r.m.Config(want(w(kNode, 7)))
		r.pass()
		r.requireFailed(kNode, CodeRefused)
	})
	t.Run("broken stream", func(t *testing.T) {
		r := newRig(t)
		r.hub.put(s, r.fx.build(t, s))
		r.hub.cutAfter["bin/x"] = 3
		r.m.Config(want(w(kNode, 7)))
		r.pass()
		r.requireFailed(kNode, CodeUnreachable)
	})
	t.Run("stalled stream", func(t *testing.T) {
		r := newRig(t)
		r.hub.put(s, r.fx.build(t, s))
		r.hub.stall = "bin/x"
		start := time.Now()
		r.m.Config(want(w(kNode, 7)))
		r.pass()
		r.requireFailed(kNode, CodeUnreachable)
		if time.Since(start) > 5*time.Second {
			t.Error("the stall was not cut at the idle timeout")
		}
	})
	t.Run("no hub connection", func(t *testing.T) {
		r := newRig(t)
		r.m.cfg.Hub = func() Hub { return nil }
		r.m.Config(want(w(kNode, 7)))
		r.pass()
		r.requireFailed(kNode, CodeUnreachable)
	})
}

// A fetch that broke in the middle of a file is resumed from the byte it reached: the staged part
// is kept, the next request names that offset, and the result is the whole file. The backoff is
// the waiting between.
func TestAFailedFetchResumesByOffsetAfterTheBackoff(t *testing.T) {
	r := newRig(t)
	s := spec{kind: kNode, version: 7, files: map[string]string{"bin/x": "0123456789abcdefghij"}}
	r.hub.put(s, r.fx.build(t, s))
	r.hub.cutAfter["bin/x"] = 8
	r.m.Config(want(w(kNode, 7)))
	r.pass()
	r.requireFailed(kNode, CodeUnreachable)
	r.hub.mu.Lock()
	delete(r.hub.cutAfter, "bin/x")
	r.hub.mu.Unlock()
	// Inside the backoff nothing is asked.
	before := len(r.hub.requests())
	r.pass()
	if len(r.hub.requests()) != before {
		t.Fatal("a failed bundle was asked again inside its backoff")
	}
	time.Sleep(30 * time.Millisecond)
	r.pass()
	if rep := r.report(kNode); rep.State != hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY {
		t.Fatalf("report %v", rep)
	}
	var offsets []uint64
	for _, q := range r.hub.requests() {
		if q.path == "bin/x" {
			offsets = append(offsets, q.offset)
		}
	}
	if len(offsets) != 2 || offsets[0] != 0 || offsets[1] != 8 {
		t.Errorf("offsets of the file: %v, want [0 8]", offsets)
	}
	if b, _ := os.ReadFile(filepath.Join(r.dir, "node", "7", "bin", "x")); string(b) != "0123456789abcdefghij" {
		t.Errorf("file %q", b)
	}
}

// A resumed file whose first part was wrong is found by the hash of the whole and started again.
func TestAResumedFileWithAWrongPrefixIsWipedAndFetchedAgain(t *testing.T) {
	r := newRig(t)
	s := spec{kind: kNode, version: 7, files: map[string]string{"bin/x": "0123456789abcdefghij"}}
	r.hub.put(s, r.fx.build(t, s))
	stage := filepath.Join(r.dir, "node", ".staging", "7", "bin")
	must(t, os.MkdirAll(stage, 0o755))
	must(t, os.WriteFile(filepath.Join(stage, "x"), []byte("EVIL------"), 0o644))
	r.m.Config(want(w(kNode, 7)))
	r.pass()
	r.requireFailed(kNode, CodeBadFile)
	if left := r.tree("node"); len(left) != 0 {
		t.Fatalf("a staged file with a wrong prefix survived: %v", left)
	}
	time.Sleep(30 * time.Millisecond)
	r.pass()
	if rep := r.report(kNode); rep.State != hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY {
		t.Fatalf("the second attempt did not succeed: %v", rep)
	}
}

func TestNoSpaceStopsBeforeAnyFile(t *testing.T) {
	r := newRig(t)
	s := spec{kind: kNode, version: 7, files: map[string]string{"bin/x": "abcdefghij"}}
	r.hub.put(s, r.fx.build(t, s))
	r.free = SpareBytes + 5 // the bundle is 10 bytes
	r.m.Config(want(w(kNode, 7)))
	r.pass()
	r.requireFailed(kNode, CodeNoSpace)
	for _, q := range r.hub.requests() {
		if q.path != bundle.ManifestFile {
			t.Errorf("a file was asked for with no room: %s", q.path)
		}
	}
	r.free = SpareBytes + 10
	time.Sleep(30 * time.Millisecond)
	r.pass()
	if rep := r.report(kNode); rep.State != hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY {
		t.Errorf("exactly enough room was refused: %v", rep)
	}
}

// Two versions stay, and the one root installed.
func TestTheTwoNewestAndTheInstalledVersionStay(t *testing.T) {
	r := newRig(t)
	for v := uint64(1); v <= 5; v++ {
		s := spec{kind: kUnb, version: v, files: map[string]string{"debs/a.deb": "v" + strconv.FormatUint(v, 10)}}
		r.hub.put(s, r.fx.build(t, s))
	}
	for v := uint64(1); v <= 4; v++ {
		r.m.Config(want(w(kUnb, v)))
		r.pass()
	}
	if got := dirNames(t, filepath.Join(r.dir, "unbound")); got != "3,4" {
		t.Errorf("kept %q, want 3,4", got)
	}
	// Root installed 3, which is no longer among the two newest once 5 arrives: it stays.
	must(t, os.WriteFile(filepath.Join(r.vers, "unbound"), []byte("3\n"), 0o644))
	r.m.Config(want(w(kUnb, 5)))
	r.pass()
	if got := dirNames(t, filepath.Join(r.dir, "unbound")); got != "3,4,5" {
		t.Errorf("kept %q, want 3,4,5: the installed 3 stays", got)
	}
}

// A kind that root installed at or above the wanted number is not fetched again; the report says it.
func TestAnInstalledVersionIsNotFetchedAgain(t *testing.T) {
	r := newRig(t)
	must(t, os.WriteFile(filepath.Join(r.vers, "node"), []byte("7\n"), 0o644))
	r.m.Config(want(w(kNode, 7)))
	r.pass()
	if len(r.hub.requests()) != 0 {
		t.Error("the hub was asked for what root already installed")
	}
	rep := r.report(kNode)
	if rep.State != hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY || rep.InstalledVersion != 7 {
		t.Errorf("report %v", rep)
	}
}

// The Ready step runs again for a bundle already on disk after a restart, with no fetch, so dns gets
// its geoip pair again; and a failing step is the bundle's failure, with the code the step gave.
func TestReadyStepAfterARestartAndItsFailure(t *testing.T) {
	r := newRig(t)
	s := spec{kind: kGeo, version: 20261205, files: map[string]string{"country.mmdb": "c", "asn.mmdb": "a"}}
	r.hub.put(s, r.fx.build(t, s))
	r.m.Config(want(w(kGeo, 20261205)))
	r.pass()
	asked := len(r.hub.requests())
	// A new manager over the same directory: the agent restarted.
	r.ready = nil
	r.m = r.manager()
	r.m.Config(want(w(kGeo, 20261205)))
	r.pass()
	if len(r.hub.requests()) != asked {
		t.Error("a held bundle was fetched again")
	}
	if len(r.ready) != 1 {
		t.Errorf("Ready ran %d times after the restart", len(r.ready))
	}
	if rep := r.report(kGeo); rep.InstalledVersion != 20261205 {
		t.Errorf("installed_version %d", rep.InstalledVersion)
	}
	// A pair that does not open is the bundle's failure, and the files stay on disk.
	r2 := newRig(t)
	r2.readyCode = CodeImport
	r2.hub.put(s, r2.fx.build(t, s))
	r2.m.Config(want(w(kGeo, 20261205)))
	r2.pass()
	r2.requireFailed(kGeo, CodeImport)
	if len(r2.tree("geoip")) != 3 {
		t.Errorf("the bundle was removed: %v", r2.tree("geoip"))
	}
}

// A new wanted version replaces the old one's failure; a kind that leaves the list leaves the report.
func TestConfigChangesTheWantedList(t *testing.T) {
	r := newRig(t)
	r.m.Config(want(w(kNode, 7), w(kGeo, 20261205)))
	r.pass() // nothing is on the hub: both fail
	r.requireFailed(kNode, CodeRefused)
	s := spec{kind: kNode, version: 8, files: map[string]string{"bin/x": "x"}}
	r.hub.put(s, r.fx.build(t, s))
	r.m.Config(want(w(kNode, 8)))
	if rep := r.report(kGeo); rep != nil {
		t.Errorf("a kind that left the list is still reported: %v", rep)
	}
	if rep := r.report(kNode); rep.Version != 8 || rep.State != hubv1.BundleReportState_BUNDLE_REPORT_STATE_FETCHING {
		t.Errorf("a new version carries the old failure: %v", rep)
	}
	r.pass()
	if rep := r.report(kNode); rep.State != hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY {
		t.Errorf("report %v", rep)
	}
}

// Run retries a failed bundle by itself when its backoff ends, and stops with its context.
func TestRunRetriesAfterTheBackoff(t *testing.T) {
	r := newRig(t)
	s := spec{kind: kNode, version: 7, files: map[string]string{"bin/x": "abcdefghij"}}
	r.hub.put(s, r.fx.build(t, s))
	r.hub.cutAfter["bin/x"] = 2
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.m.Run(ctx); close(done) }()
	r.m.Config(want(w(kNode, 7)))
	time.Sleep(60 * time.Millisecond)
	r.hub.mu.Lock()
	delete(r.hub.cutAfter, "bin/x")
	r.hub.mu.Unlock()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rep := r.report(kNode); rep != nil && rep.State == hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rep := r.report(kNode); rep == nil || rep.State != hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY {
		t.Fatalf("Run did not retry: %v", rep)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run does not stop with its context")
	}
}

func TestBackoffGrows(t *testing.T) {
	r := newRig(t)
	r.m.Config(want(w(kNode, 7)))
	// Nothing is on the hub, so every pass fails; each failure waits one step longer than the last
	// and the last step stays.
	steps := []time.Duration{20 * time.Millisecond, 40 * time.Millisecond, 80 * time.Millisecond, 80 * time.Millisecond}
	for i, step := range steps {
		r.pass()
		r.m.mu.Lock()
		e := r.m.wanted[kNode]
		wait := time.Until(e.nextTry)
		failures := e.failures
		e.nextTry = time.Time{} // let the next pass run now
		r.m.mu.Unlock()
		if failures != i+1 || wait > step || wait < step-15*time.Millisecond {
			t.Errorf("failure %d: waits %v, want about %v", i+1, wait, step)
		}
	}
	if def := New(Config{}).cfg.Backoff; len(def) != 3 || def[0] != time.Minute || def[1] != 5*time.Minute || def[2] != 30*time.Minute {
		t.Errorf("the default backoff is %v, want 1, 5 and 30 minutes", def)
	}
}

func TestCheckRefRefusesWhatIsNotAName(t *testing.T) {
	for _, bad := range []string{"https://x/y", "//host/a", `\\h\a`, "/etc/passwd", "../x", "a/../b", "C:/x", ""} {
		if CheckRef(bad) == nil {
			t.Errorf("%q passed", bad)
		}
	}
	if CheckRef("bin/ctrlz-node") != nil {
		t.Error("a plain name was refused")
	}
}

// There is no way to follow a URL: the package imports no network code at all.
func TestNoHTTPClient(t *testing.T) {
	fs := token.NewFileSet()
	pkgs, err := parser.ParseDir(fs, ".", func(fi os.FileInfo) bool { return !strings.HasSuffix(fi.Name(), "_test.go") }, parser.ImportsOnly)
	must(t, err)
	for _, p := range pkgs {
		for name, f := range p.Files {
			for _, im := range f.Imports {
				switch strings.Trim(im.Path.Value, `"`) {
				case "net/http", "net", "net/url", "crypto/tls", "os/exec":
					t.Errorf("%s imports %s", name, im.Path.Value)
				}
			}
		}
	}
}

// A partial of a version that is no longer wanted is removed: when the wanted version moves on,
// at the next fetch of the kind, and when the kind leaves the list, at the next pass. The partial of
// the version that is still wanted stays, for the resume.
func TestAbandonedStagingIsRemoved(t *testing.T) {
	r := newRig(t)
	stale := func(kind, v string) string {
		p := filepath.Join(r.dir, kind, ".staging", v)
		if err := os.MkdirAll(p, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(p, "part"), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	oldNode := stale("node", "6")
	gone := stale("unbound", "3")
	s := spec{kind: kNode, version: 7, files: map[string]string{"bin/x": "x"}}
	r.hub.put(s, r.fx.build(t, s))
	r.m.Config(want(w(kNode, 7)))
	r.pass()
	for _, p := range []string{oldNode, gone} {
		if _, err := os.Stat(p); err == nil {
			t.Errorf("%s is still there", p)
		}
	}
	if rep := r.report(kNode); rep.State != hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY {
		t.Fatalf("report %v", rep)
	}
}

// Run's first pass comes before any NodeConfig: the wanted list is unknown then, and a partial
// download must survive it (O7-r2-2, O7-r2-4). After the first Config the same directory of a kind
// the hub does not want goes.
func TestStagingSurvivesThePassBeforeTheFirstConfig(t *testing.T) {
	r := newRig(t)
	p := filepath.Join(r.dir, "xray", ".staging", "9")
	if err := os.MkdirAll(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(p, "part"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	r.pass()
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("the partial download was removed before any config arrived: %v", err)
	}
	r.m.Config(want())
	r.pass()
	if _, err := os.Stat(p); err == nil {
		t.Fatal("the staging of a kind the hub does not want is still there after the config")
	}
}

// The kind directories other than geoip are entered by the agent alone, even when an older agent
// made one looser (bundles/ is group ctrlz and dns is in the group).
func TestKindDirectoryIsTightened(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("directory modes are Linux")
	}
	r := newRig(t)
	if err := os.MkdirAll(filepath.Join(r.dir, "node"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(r.dir, "node"), 0o750); err != nil {
		t.Fatal(err)
	}
	s := spec{kind: kNode, version: 7, files: map[string]string{"bin/x": "x"}}
	r.hub.put(s, r.fx.build(t, s))
	r.m.Config(want(w(kNode, 7)))
	r.pass()
	st, err := os.Stat(filepath.Join(r.dir, "node"))
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("bundles/node: %v %v", st, err)
	}
}

// After a rollback the floor ("node") is above what runs ("node.running"). What runs is the installed
// version: it is reported, and it decides what is fetched; the floor stays the rollback bar for a manifest
// (p7-admin-ops 10.3).
func TestNodeRunningVersionIsTheInstalledOne(t *testing.T) {
	r := newRig(t)
	must(t, os.WriteFile(filepath.Join(r.vers, "node"), []byte("24\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(r.vers, "node.running"), []byte("22\n"), 0o644))
	s := spec{kind: kNode, version: 25, files: map[string]string{"bin/ctrlz-node": "NODE"}}
	r.hub.put(s, r.fx.build(t, s))
	r.m.Config(want(w(kNode, 25)))
	if r.m.NodeReady(25) {
		t.Fatal("ready before anything was fetched")
	}
	r.pass()
	rep := r.report(kNode)
	if rep.State != hubv1.BundleReportState_BUNDLE_REPORT_STATE_READY || rep.InstalledVersion != 22 {
		t.Fatalf("report %v: the installed version must be what runs, not the floor", rep)
	}
	if !r.m.NodeReady(25) || r.m.NodeReady(24) || r.m.NodeReady(0) {
		t.Fatal("NodeReady must hold for the wanted version once it is on disk, and for no other")
	}
	if len(r.hub.requests()) == 0 {
		t.Fatal("version 25 is above what runs and must have been fetched")
	}
	// A version below the floor is refused even though it is above what runs.
	r2 := newRig(t)
	must(t, os.WriteFile(filepath.Join(r2.vers, "node"), []byte("24\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(r2.vers, "node.running"), []byte("22\n"), 0o644))
	low := spec{kind: kNode, version: 23, files: map[string]string{"bin/ctrlz-node": "NODE"}}
	r2.hub.put(low, r2.fx.build(t, low))
	r2.m.Config(want(w(kNode, 23)))
	r2.pass()
	if r2.m.NodeReady(23) {
		t.Fatal("a bundle below the floor was taken")
	}
	r2.requireFailed(kNode, CodeNotFresh)
}

func TestNodeReadyIsFalseForAnotherKindAndAfterAFailure(t *testing.T) {
	r := newRig(t)
	s := spec{kind: kXray, version: 4, tag: "v26.11.9", files: map[string]string{"bin/xray": "X"}}
	r.hub.put(s, r.fx.build(t, s))
	r.m.Config(want(w(kXray, 4)))
	r.pass()
	if r.m.NodeReady(4) {
		t.Fatal("an Xray bundle is not a node bundle")
	}
	r.m.Config(want(w(kNode, 9))) // not on the hub
	r.pass()
	if r.m.NodeReady(9) {
		t.Fatal("ready after a failed fetch")
	}
}
