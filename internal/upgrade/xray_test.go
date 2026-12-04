package upgrade

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

const (
	xrayTag = "v26.11.9"
	goodID  = "00000000000000000000000000000001"
	badID   = "00000000000000000000000000000002"
)

// fragment is one that the allow list of the release passes; the host tells configs apart.
func fragment(host string) string {
	return fmt.Sprintf(`{"outbounds":[{"protocol":"vless","settings":{"address":%q,"port":443,"id":"5783a3e7-e373-51cd-8642-c83782b807c5","encryption":"none"},"streamSettings":{"security":"tls","tlsSettings":{"serverName":"example.com"}}}]}`, host)
}

// fakeCtl is ctrlz-xrayctl: it refuses the test of any config whose text names bad.example.
type fakeCtl struct {
	tests int
	down  bool
}

func (f *fakeCtl) Do(_ context.Context, r sock.CtlRun) error {
	f.tests++
	if f.down {
		return fmt.Errorf("no socket")
	}
	if r.Op != sock.OpTest || r.Version != xrayTag {
		return fmt.Errorf("unexpected %s %s", r.Op, r.Version)
	}
	if strings.Contains(string(r.Stdin), "bad.example") {
		return &xray.CtlError{Exit: 23, Text: "no"}
	}
	return nil
}

type xhost struct {
	env XrayEnv
	ctl *fakeCtl
	d   string
}

// newXrayHost makes a root-owned tree, a signed Xray bundle of number 5 in the agent's download
// directory and a wanted.json with two configs.
func newXrayHost(t *testing.T, wanted ...string) *xhost {
	t.Helper()
	d := t.TempDir()
	exp := time.Now().Add(24 * time.Hour).Unix()
	var keys []ed25519.PrivateKey
	r := &signv1.Root{Version: 1, ExpiresAt: exp, Threshold: 2}
	var ids [][]byte
	for i := 0; i < 3; i++ {
		k := newKey(t)
		keys = append(keys, k)
		r.Keys = append(r.Keys, pub(k))
		ids = append(ids, pub(k).KeyId)
	}
	r.RootKeyIds = ids
	r.Roles = []*signv1.RoleGrant{{Role: signv1.Role_ROLE_BUNDLE, KeyIds: ids, Threshold: 2, ExpiresAt: exp}}
	rb, _ := protojson.Marshal(r)
	write(t, filepath.Join(d, "etc/ctrlz/root.json"), string(rb))

	bin := "XRAY-BINARY"
	sum := sha256.Sum256([]byte(bin))
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_XRAY, Version: 5, MinVersion: 1, CreatedAt: 1, ExpiresAt: exp, Tag: xrayTag,
		Files: []*signv1.FileEntry{{Path: "bin/xray", Sha256: sum[:], Size: uint64(len(bin))}}}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	e := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(signv1.Kind_KIND_XRAY), Payload: payload}
	bundle.Sign(e, keys[0], keys[1])
	raw, _ := bundle.MarshalEnvelope(e)
	src := filepath.Join(d, "var/lib/ctrlz/bundles/xray", xrayTag)
	write(t, filepath.Join(src, "bin/xray"), bin)
	write(t, filepath.Join(src, bundle.ManifestFile), string(raw))

	type rec struct {
		ID       string `json:"id"`
		Location uint32 `json:"loc"`
		Tag      string `json:"tag"`
		Priority uint32 `json:"prio"`
		Fragment []byte `json:"frag"`
	}
	var recs []rec
	for i, h := range wanted {
		id := fmt.Sprintf("%032x", i+1)
		recs = append(recs, rec{ID: id, Location: 1, Fragment: []byte(fragment(h))})
	}
	wj, _ := json.Marshal(map[string]any{"configs": recs})
	write(t, filepath.Join(d, "var/lib/ctrlz/xray/wanted.json"), string(wj))
	write(t, filepath.Join(d, "etc/ctrlz/versions/xray"), "4\n")

	runner := &fakeRunner{verify: "ctrlz-verify-under-test"}
	ctl := &fakeCtl{}
	layout := xrayrun.Layout{Etc: filepath.Join(d, "etc/ctrlz"), Lib: filepath.Join(d, "lib/xray"), Run: filepath.Join(d, "run/x")}
	h := &xhost{ctl: ctl, d: d}
	h.env = XrayEnv{
		Env: Env{Bundles: filepath.Join(d, "var/lib/ctrlz/bundles"), RootJSON: filepath.Join(d, "etc/ctrlz/root.json"),
			Verify: "ctrlz-verify-under-test", StageParent: d, Runner: runner, Geteuid: func() int { return 0 },
			Stdout: io.Discard, Stderr: io.Discard},
		Layout: layout, XrayVersion: filepath.Join(d, "etc/ctrlz/versions/xray"),
		Wanted: filepath.Join(d, "var/lib/ctrlz/xray/wanted.json"), Proc: filepath.Join(d, "proc"),
		Ctl: ctl, RunID: func() string { return "run-1" },
	}
	return h
}

func (h *xhost) read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		return "<none>"
	}
	return string(b)
}

// A release that verifies is installed root-owned, allowed, tested against every wanted config
// and only then offered as the candidate; the installed number moves up.
func TestUpgradeXrayInstallsTestsAndWritesTheCandidate(t *testing.T) {
	h := newXrayHost(t, "ok1.example", "ok2.example")
	if err := h.env.DoXray(context.Background(), xrayTag); err != nil {
		t.Fatal(err)
	}
	if b := h.read(t, h.env.Layout.Binary(xrayTag)); b != "XRAY-BINARY" {
		t.Fatalf("binary %q", b)
	}
	if fi, _ := os.Stat(h.env.Layout.Binary(xrayTag)); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o755 {
		t.Fatalf("mode %v", fi.Mode())
	}
	if got := h.read(t, h.env.Layout.Allow()); got != xrayTag+"\n" {
		t.Fatalf("allow %q", got)
	}
	if got := h.read(t, h.env.Layout.Candidate()); got != xrayTag+" run-1\n" {
		t.Fatalf("candidate %q", got)
	}
	if got := h.read(t, h.env.XrayVersion); got != "5\n" {
		t.Fatalf("installed number %q", got)
	}
	if h.ctl.tests != 2 {
		t.Fatalf("%d configs tested, want 2", h.ctl.tests)
	}
	if got := h.read(t, h.env.Layout.Failed()); got != "<none>" {
		t.Fatalf("failed %q", got)
	}
	// A second run only repeats the test and step 4: nothing is verified or staged again.
	r := h.env.Runner.(*fakeRunner)
	n := len(r.calls)
	h.env.RunID = func() string { return "run-2" }
	if err := h.env.DoXray(context.Background(), xrayTag); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != n || h.read(t, h.env.Layout.Candidate()) != xrayTag+" run-2\n" {
		t.Fatalf("a release already allowed was verified again: %d calls", len(r.calls)-n)
	}
}

// A config the release refuses stops the upgrade: its id is in xray.failed with the release, no
// candidate is written, and a later success clears the failure.
func TestUpgradeXrayRefusedConfigIsReportedAndNoCandidate(t *testing.T) {
	h := newXrayHost(t, "ok.example", "bad.example")
	err := h.env.DoXray(context.Background(), xrayTag)
	if err != ErrXrayConfigs {
		t.Fatalf("got %v", err)
	}
	if got := h.read(t, h.env.Layout.Failed()); got != xrayTag+"\n"+badID+"\n" {
		t.Fatalf("failed %q", got)
	}
	if got := h.read(t, h.env.Layout.Candidate()); got != "<none>" {
		t.Fatalf("a candidate was written: %q", got)
	}
	// The admin edits the config; the next run clears the failure.
	wj, _ := json.Marshal(map[string]any{"configs": []map[string]any{{"id": goodID, "loc": 1, "frag": []byte(fragment("ok.example"))}}})
	if err := os.WriteFile(h.env.Wanted, wj, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := h.env.DoXray(context.Background(), xrayTag); err != nil {
		t.Fatal(err)
	}
	if h.read(t, h.env.Layout.Failed()) != "<none>" || h.read(t, h.env.Layout.Candidate()) == "<none>" {
		t.Fatal("a success must clear xray.failed and write the candidate")
	}
}

// ctrlz-xrayctl that does not answer says nothing about any config: no id is blamed and no file
// is written but the allow list.
func TestUpgradeXrayCtlDownBlamesNoConfig(t *testing.T) {
	h := newXrayHost(t, "ok.example")
	h.ctl.down = true
	if err := h.env.DoXray(context.Background(), xrayTag); err == nil {
		t.Fatal("the test could not be made")
	}
	if h.read(t, h.env.Layout.Failed()) != "<none>" || h.read(t, h.env.Layout.Candidate()) != "<none>" {
		t.Fatal("neither file may be written when nothing was judged")
	}
}

// What the agent downloaded is not trusted: a bundle that names another release, an unsigned one
// and a symlinked wanted.json are all refused, and nothing is installed.
func TestUpgradeXrayRefusesWhatDoesNotVerify(t *testing.T) {
	h := newXrayHost(t, "ok.example")
	// The directory of v26.11.7 holds a manifest that names v26.11.9: it must not pass as v26.11.7.
	bdir := filepath.Join(h.d, "var/lib/ctrlz/bundles/xray")
	if err := os.Rename(filepath.Join(bdir, xrayTag), filepath.Join(bdir, "v26.11.7")); err != nil {
		t.Fatal(err)
	}
	if err := h.env.DoXray(context.Background(), "v26.11.7"); err == nil {
		t.Fatal("a manifest of another release passed")
	}
	if _, err := os.Lstat(h.env.Layout.Binary("v26.11.7")); err == nil {
		t.Fatal("a binary was installed")
	}
	if h.read(t, h.env.Layout.Allow()) != "<none>" {
		t.Fatal("the allow list was written for a bundle that did not verify")
	}
}

func TestUpgradeXrayRefusesALinkedWantedFile(t *testing.T) {
	h := newXrayHost(t, "ok.example")
	if runtime.GOOS == "windows" {
		t.Skip("the open that refuses a link is the unix one")
	}
	real := h.env.Wanted + ".real"
	if err := os.Rename(h.env.Wanted, real); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(real, h.env.Wanted); err != nil {
		t.Skip("no symlinks here")
	}
	if err := h.env.DoXray(context.Background(), xrayTag); err == nil {
		t.Fatal("a symlinked wanted.json was read")
	}
	if h.read(t, h.env.Layout.Candidate()) != "<none>" {
		t.Fatal("a candidate was written")
	}
}

// xray.allow holds this release and the ones the running slots were started from, and with none
// running the list as it was.
func TestUpgradeXrayAllowListFollowsTheRunningSlots(t *testing.T) {
	h := newXrayHost(t, "ok.example")
	if err := os.MkdirAll(filepath.Dir(h.env.Layout.Allow()), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(h.env.Layout.Allow(), []byte("v26.10.1\nv26.10.2\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := h.env.DoXray(context.Background(), xrayTag); err != nil {
		t.Fatal(err)
	}
	if got := h.read(t, h.env.Layout.Allow()); got != "v26.10.1\nv26.10.2\n"+xrayTag+"\n" {
		t.Fatalf("with none running the list stays and grows: %q", got)
	}
	// A slot runs v26.10.2: only it and the new release stay.
	pid := filepath.Join(h.env.Proc, "123")
	if err := os.MkdirAll(pid, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(h.env.Layout.Binary("v26.10.2"), filepath.Join(pid, "exe")); err != nil {
		t.Skip("no symlinks here")
	}
	if err := h.env.DoXray(context.Background(), xrayTag); err != nil {
		t.Fatal(err)
	}
	if got := h.read(t, h.env.Layout.Allow()); got != "v26.10.2\n"+xrayTag+"\n" {
		t.Fatalf("with a slot running: %q", got)
	}
}

func TestUpgradeXrayNeedsRootAndAReleaseTag(t *testing.T) {
	h := newXrayHost(t, "ok.example")
	h.env.Geteuid = func() int { return 1000 }
	if err := h.env.DoXray(context.Background(), xrayTag); err != ErrNotRoot {
		t.Fatalf("got %v", err)
	}
	h.env.Geteuid = func() int { return 0 }
	for _, args := range [][]string{nil, {"26.11.9"}, {"v26.11.9", "x"}, {"../x"}} {
		if code := h.env.MainXray(context.Background(), args); code != 2 {
			t.Errorf("%v: exit %d", args, code)
		}
	}
}

// G-NG2-6: a bin/xray larger than the node installs is refused, never cut and installed, and a
// staged file that is not the size the manifest lists is refused too.
func TestUpgradeXrayRefusesABinaryThatWouldBeCut(t *testing.T) {
	h := newXrayHost(t, "ok.example")
	staged := filepath.Join(h.d, "staged-xray")
	write(t, staged, "XRAY-BINARY")
	for name, size := range map[string]uint64{"over the limit": maxXrayBinary + 1, "not the listed size": 3} {
		m := &signv1.Manifest{Files: []*signv1.FileEntry{{Path: "bin/xray", Size: size}}}
		if err := h.env.putBinary(staged, xrayTag, m); err == nil {
			t.Fatalf("%s: a binary was installed", name)
		}
		if _, err := os.Lstat(h.env.Layout.Binary(xrayTag)); err == nil {
			t.Fatalf("%s: a file stands at the binary's place", name)
		}
	}
	m := &signv1.Manifest{Files: []*signv1.FileEntry{{Path: "bin/xray", Size: uint64(len("XRAY-BINARY"))}}}
	if err := h.env.putBinary(staged, xrayTag, m); err != nil {
		t.Fatalf("the listed size must install: %v", err)
	}
}

// G-NG2-7: an id in the agent's wanted.json that is not 32 hex characters stops the upgrade
// before anything is printed or written, and blames no config.
func TestUpgradeXrayRefusesAWantedIdThatIsNotHex(t *testing.T) {
	h := newXrayHost(t, "ok.example")
	wj, _ := json.Marshal(map[string]any{"configs": []map[string]any{{"id": "\x1b[2J\nv26.11.9", "loc": 1, "frag": []byte(fragment("bad.example"))}}})
	if err := os.WriteFile(h.env.Wanted, wj, 0o644); err != nil {
		t.Fatal(err)
	}
	err := h.env.DoXray(context.Background(), xrayTag)
	if err == nil || err == ErrXrayConfigs {
		t.Fatalf("got %v", err)
	}
	if h.read(t, h.env.Layout.Failed()) != "<none>" || h.read(t, h.env.Layout.Candidate()) != "<none>" {
		t.Fatal("a file was written for an unreadable wanted.json")
	}
}

// G-NG2-7: the directory of wanted.json is the agent's, so a link in its place is not followed.
func TestUpgradeXrayRefusesALinkedWantedDirectory(t *testing.T) {
	h := newXrayHost(t, "ok.example")
	if runtime.GOOS == "windows" {
		t.Skip("the open that refuses a link is the unix one")
	}
	dir := filepath.Dir(h.env.Wanted)
	if err := os.Rename(dir, dir+".real"); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(dir+".real", dir); err != nil {
		t.Skip("no symlinks here")
	}
	if b, err := readNoLink(h.env.Wanted, 1<<20); err == nil {
		t.Fatalf("a linked directory was read: %d bytes", len(b))
	}
	// A plain directory reads, and a missing file is no wanted configs.
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir+".real", dir); err != nil {
		t.Fatal(err)
	}
	if b, err := readNoLink(h.env.Wanted, 1<<20); err != nil || len(b) == 0 {
		t.Fatalf("a plain directory must read: %v", err)
	}
	if b, err := readNoLink(filepath.Join(dir, "missing.json"), 1<<20); err != nil || b != nil {
		t.Fatalf("a missing file is no configs: %v", err)
	}
}
