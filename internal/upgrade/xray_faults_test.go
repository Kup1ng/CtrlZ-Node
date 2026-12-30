package upgrade

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/verify"
	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayctl"
)

// The faults of p4b-proxy 15.6 for `ctrlz-node upgrade xray`, run against a fake release: a
// bundle the release job's builder wrote (bundle.BuildXray), signed with the test's own keys.

// files lists every regular file below dir, relative and slash-separated; none when dir is absent.
func files(t *testing.T, dir string) []string {
	t.Helper()
	var out []string
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			rel, _ := filepath.Rel(dir, p)
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	return out
}

// assertRefusedClean says an upgrade that did not verify left the node as it was: no binary under
// the lib directory, no allow, failed or candidate file, the installed number still 4, no
// config tested and no staging directory left in root's space.
func (h *xhost) assertRefusedClean(t *testing.T, name string, err error) {
	t.Helper()
	if err == nil {
		t.Fatalf("%s: the upgrade succeeded", name)
	}
	if f := files(t, h.env.Layout.Lib); len(f) != 0 {
		t.Errorf("%s: installed %v", name, f)
	}
	for _, p := range []string{h.env.Layout.Allow(), h.env.Layout.Failed(), h.env.Layout.Candidate()} {
		if h.read(t, p) != "<none>" {
			t.Errorf("%s: %s was written", name, filepath.Base(p))
		}
	}
	if got := h.read(t, h.env.XrayVersion); got != "4\n" {
		t.Errorf("%s: installed number %q", name, got)
	}
	if h.ctl.tests != 0 {
		t.Errorf("%s: %d configs tested", name, h.ctl.tests)
	}
	if m, _ := filepath.Glob(filepath.Join(h.d, "ctrlz-upgrade-*")); len(m) != 0 {
		t.Errorf("%s: staging left behind", name)
	}
}

// The bundle the builder writes is exactly what ctrlz-verify and the upgrade accept; the verifier
// takes it for its kind and tag only, and an unlisted file the agent dropped beside it is never
// copied into the install.
func TestXrayBundleRoundTripThroughVerifyAndUpgrade(t *testing.T) {
	h := newXrayHost(t, "ok.example")
	h.publish(t, xrayBuild{tamper: func(dir string) {
		if err := os.WriteFile(filepath.Join(dir, "bin", "evil"), []byte("EVIL"), 0o755); err != nil {
			t.Fatal(err)
		}
	}})
	src := filepath.Join(h.d, "var/lib/ctrlz/bundles/xray", xrayTag)
	// ctrlz-verify wants a directory of exactly the listed files, so check a clean build of the same.
	clean := newXrayHost(t, "ok.example")
	clean.publish(t, xrayBuild{})
	csrc := filepath.Join(clean.d, "var/lib/ctrlz/bundles/xray", xrayTag)
	check := func(tag, kind string, installed string) int {
		var out, errb bytes.Buffer
		return verify.Main([]string{"check", "--root", clean.env.RootJSON, "--manifest", filepath.Join(csrc, "manifest.json"),
			"--dir", csrc, "--kind", kind, "--tag", tag, "--installed", installed}, &out, &errb)
	}
	if code := check(xrayTag, "xray", "4"); code != 0 {
		t.Fatalf("ctrlz-verify refused the builder's bundle: exit %d", code)
	}
	if code := check("v26.11.8", "xray", "4"); code != verify.ExitFresh {
		t.Errorf("a bundle of another release passed: exit %d", code)
	}
	if code := check(xrayTag, "node", "4"); code != verify.ExitManifest {
		t.Errorf("an Xray manifest passed as a node bundle: exit %d", code)
	}
	if code := check(xrayTag, "xray", "6"); code != verify.ExitFresh {
		t.Errorf("a manifest below the installed number passed: exit %d", code)
	}

	if err := h.env.DoXray(context.Background(), xrayTag); err != nil {
		t.Fatal(err)
	}
	if got := files(t, h.env.Layout.Lib); !reflect.DeepEqual(got, []string{xrayTag + "/xray"}) {
		t.Fatalf("installed %v: only bin/xray goes in, not the licence nor what the agent added", got)
	}
	if _, err := os.Stat(filepath.Join(src, "bin", "evil")); err != nil {
		t.Fatal("the agent's own directory was changed")
	}
}

// verify refuses every bundle that is not exactly what the owner signed for this release, and the
// upgrade then changes nothing.
func TestUpgradeXrayRefusesABundleThatDoesNotVerify(t *testing.T) {
	cases := map[string]xrayBuild{
		"wrong hash": {tamper: func(dir string) {
			// Same length, other bytes: only the hash can tell.
			if err := os.WriteFile(filepath.Join(dir, "bin", "xray"), []byte("XRAY-BINARZ"), 0o644); err != nil {
				panic(err)
			}
		}},
		"file grown after signing": {tamper: func(dir string) {
			if err := os.WriteFile(filepath.Join(dir, "bin", "xray"), []byte("XRAY-BINARY+"), 0o644); err != nil {
				panic(err)
			}
		}},
		"file missing": {tamper: func(dir string) {
			if err := os.Remove(filepath.Join(dir, "bin", "xray")); err != nil {
				panic(err)
			}
		}},
		"manifest of another release":  {tag: "v26.11.8"},
		"directory of another release": {dirTag: "v26.11.7"},
		"expired manifest":             {expires: 1},
		"one signature of two":         {signers: []int{0}},
		"no signature":                 {signers: []int{}},
		"signed by keys outside root":  {signers: []int{}, foreign: true},
		"below the installed number":   {version: 3},
	}
	for name, b := range cases {
		h := newXrayHost(t, "ok.example")
		// publish puts the bundle in the directory of the release asked; a manifest that names
		// another release, or a directory of another release, is what the agent could have done.
		h.publish(t, b)
		ask := xrayTag
		if b.dirTag != "" {
			ask = b.dirTag
		}
		err := h.env.DoXray(context.Background(), ask)
		h.assertRefusedClean(t, name, err)
	}
}

// serverCtl is ctrlz-xrayctl's own server called in the process, so the upgrade meets the real
// checks of the allow file, the argument list and the exit mapping, and only the binary is fake.
type serverCtl struct{ s *xrayctl.Server }

func (c serverCtl) Do(ctx context.Context, r sock.CtlRun) error {
	if res := c.s.Exec(ctx, &r); res.Exit != 0 {
		return &xray.CtlError{Exit: res.Exit, Text: res.Error}
	}
	return nil
}

// fakeRelease stands for the installed release binary: it runs only if the file at its place holds
// the bytes that were signed, and refuses a config that names bad.example with the binary's own
// status 23.
type fakeRelease struct {
	args  [][]string
	noRun bool
}

func (f *fakeRelease) Run(_ context.Context, bin string, args []string, stdin []byte) (int, []byte, error) {
	f.args = append(f.args, args)
	if f.noRun {
		return -1, nil, errors.New("exec format error")
	}
	if b, err := os.ReadFile(bin); err != nil || string(b) != "XRAY-BINARY" {
		return -1, nil, errors.New("no such release")
	}
	if bytes.Contains(stdin, []byte("bad.example")) {
		return 23, []byte("Failed to start: bad config"), nil
	}
	return 0, []byte("Configuration OK."), nil
}

// With ctrlz-xrayctl in the chain: the release must be installed and allowed before its test, a
// config the binary refuses lands in xray.failed with the release and stops the candidate, and a
// binary that cannot run at all blames no config.
func TestUpgradeXrayThroughXrayctlRefusesAConfigAndWritesFailed(t *testing.T) {
	h := newXrayHost(t, "ok.example", "bad.example")
	rel := &fakeRelease{}
	h.env.Ctl = serverCtl{&xrayctl.Server{Layout: h.env.Layout, Runner: rel}}

	err := h.env.DoXray(context.Background(), xrayTag)
	if !errors.Is(err, ErrXrayConfigs) {
		t.Fatalf("got %v", err)
	}
	if got := h.read(t, h.env.Layout.Failed()); got != xrayTag+"\n"+badID+"\n" {
		t.Fatalf("failed %q", got)
	}
	if h.read(t, h.env.Layout.Candidate()) != "<none>" {
		t.Fatal("a candidate was written for a release that refuses a wanted config")
	}
	// The release first, then each of the two configs.
	if len(rel.args) != 3 || !slices.Equal(rel.args[0], []string{"run", "-test", "-c", "stdin:"}) {
		t.Fatalf("the binary ran %v", rel.args)
	}

	// The admin fixes the config: the failure is cleared and the candidate written.
	write(t, h.env.Wanted, `{"configs":[]}`)
	if err := h.env.DoXray(context.Background(), xrayTag); err != nil {
		t.Fatal(err)
	}
	if h.read(t, h.env.Layout.Failed()) != "<none>" || h.read(t, h.env.Layout.Candidate()) != xrayTag+" run-1\n" {
		t.Fatal("a success must clear xray.failed and write the candidate")
	}

	// A release that cannot be executed is a fact about the release: no config is blamed, no
	// candidate is offered, and the upgrade fails.
	h2 := newXrayHost(t, "ok.example")
	h2.env.Ctl = serverCtl{&xrayctl.Server{Layout: h2.env.Layout, Runner: &fakeRelease{noRun: true}}}
	if err := h2.env.DoXray(context.Background(), xrayTag); err == nil || errors.Is(err, ErrXrayConfigs) {
		t.Fatalf("got %v", err)
	}
	if h2.read(t, h2.env.Layout.Failed()) != "<none>" || h2.read(t, h2.env.Layout.Candidate()) != "<none>" {
		t.Fatal("a binary that does not run blamed a config or offered a candidate")
	}
}

// panicCtl dies at its call of number `at`: the first is the test of the release itself, the
// next the test of a wanted config.
type panicCtl struct{ calls, at int }

func (p *panicCtl) Do(context.Context, sock.CtlRun) error {
	if p.calls++; p.calls == p.at {
		panic("crash")
	}
	return nil
}

func crashed(f func()) (died bool) {
	defer func() { died = recover() != nil }()
	f()
	return false
}

// A crash at any step leaves the running release alone: no candidate is written (so the agent
// never starts the new release), the old release is still allowed and its binary and process
// untouched, and a crash before the allow list is written leaves that file byte for byte. A second
// run then completes the upgrade.
func TestUpgradeXrayCrashLeavesTheOldReleaseRunning(t *testing.T) {
	const old = "v26.10.1"
	for name, crash := range map[string]func(h *xhost){
		"in the verifier, before anything is installed": func(h *xhost) {
			h.env.Runner.(*fakeRunner).hook = func(c call) {
				if len(c.args) > 0 && c.args[0] == "check" {
					panic("crash")
				}
			}
		},
		"while the release is tested":     func(h *xhost) { h.env.Ctl = &panicCtl{at: 1} },
		"while a wanted config is tested": func(h *xhost) { h.env.Ctl = &panicCtl{at: 2} },
		"before the candidate is written": func(h *xhost) { h.env.RunID = func() string { panic("crash") } },
	} {
		h := newXrayHost(t, "ok.example")
		if err := os.MkdirAll(filepath.Dir(h.env.Layout.Allow()), 0o755); err != nil {
			t.Fatal(err)
		}
		write(t, h.env.Layout.Allow(), old+"\n")
		write(t, h.env.Layout.Binary(old), "OLD")
		pid := filepath.Join(h.env.Proc, "123")
		if err := os.MkdirAll(pid, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(h.env.Layout.Binary(old), filepath.Join(pid, "exe")); err != nil {
			t.Skip("no symlinks here")
		}
		good := h.env.Ctl
		goodRun := h.env.RunID
		crash(h)
		if !crashed(func() { _ = h.env.DoXray(context.Background(), xrayTag) }) {
			t.Fatalf("%s: the fault was not reached", name)
		}
		if h.read(t, h.env.Layout.Candidate()) != "<none>" || h.read(t, h.env.Layout.Failed()) != "<none>" {
			t.Errorf("%s: a file was written that starts the new release", name)
		}
		if b := h.read(t, h.env.Layout.Binary(old)); b != "OLD" {
			t.Errorf("%s: the running binary changed: %q", name, b)
		}
		if got := h.env.runningVersions(); !slices.Equal(got, []string{old}) {
			t.Errorf("%s: running %v", name, got)
		}
		allow := h.read(t, h.env.Layout.Allow())
		if !strings.Contains(allow, old+"\n") {
			t.Errorf("%s: the old release left the allow list: %q", name, allow)
		}
		if strings.HasPrefix(name, "in the verifier") && allow != old+"\n" {
			t.Errorf("%s: xray.allow changed: %q", name, allow)
		}
		if m, _ := filepath.Glob(filepath.Join(filepath.Dir(h.env.Layout.Allow()), ".tmp-*")); len(m) != 0 {
			t.Errorf("%s: a half-written file stays beside the allow list", name)
		}

		// The same command, run again once the fault is gone, finishes the job.
		h.env.Runner.(*fakeRunner).hook, h.env.Ctl, h.env.RunID = nil, good, goodRun
		if err := h.env.DoXray(context.Background(), xrayTag); err != nil {
			t.Fatalf("%s: the rerun failed: %v", name, err)
		}
		if h.read(t, h.env.Layout.Candidate()) != xrayTag+" run-1\n" || h.read(t, h.env.Layout.Allow()) != old+"\n"+xrayTag+"\n" {
			t.Errorf("%s: the rerun left allow %q candidate %q", name, h.read(t, h.env.Layout.Allow()), h.read(t, h.env.Layout.Candidate()))
		}
	}
}
