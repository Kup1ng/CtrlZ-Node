package upgrade

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/unbound"
	"github.com/Kup1ng/CtrlZ-Node/internal/bundle"
	"github.com/Kup1ng/CtrlZ-Node/internal/verify"
)

// exitErr is what exec gives for a command that exited with a code.
type exitErr struct{ code int }

func (e *exitErr) Error() string { return fmt.Sprintf("exit %d", e.code) }
func (e *exitErr) ExitCode() int { return e.code }

// debsRunner stands in for ctrlz-verify (the real one, in-process), for `sh apply-debs.sh`, and for
// systemctl. Every command is one line of the event log, in order.
type debsRunner struct {
	mu     sync.Mutex
	events []string
	// onSh is called for each `sh <script> <mode> --stage <dir>`; its error is the script's exit.
	onSh func(mode, stage string, stdout io.Writer) error
	// restart says whether a unit restarts; a nil one always does.
	restart func(unit string) error
	// rootCode is the exit code of `ctrlz-verify root` when not 0.
	rootCode int
	// noRecord makes the fake `unbound` script die before it writes its record of the host, as the
	// real one does on a bad argument.
	noRecord bool
	// shArgs is every script call's arguments after the script path.
	shArgs [][]string
}

func (r *debsRunner) log(s string) {
	r.mu.Lock()
	r.events = append(r.events, s)
	r.mu.Unlock()
}

func (r *debsRunner) Run(ctx context.Context, stdout, stderr io.Writer, name string, args ...string) error {
	// exec.CommandContext does not start a command on a context that is done; so does this.
	if name != "ctrlz-verify-under-test" {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	switch name {
	case "ctrlz-verify-under-test":
		r.log("verify " + args[0])
		if args[0] == "root" && r.rootCode != 0 {
			return &exitErr{r.rootCode}
		}
		if code := verify.Main(args, stdout, stderr); code != 0 {
			return &exitErr{code}
		}
		return nil
	case "sh":
		mode, stage := args[1], args[3]
		r.log("apply " + mode)
		r.mu.Lock()
		r.shArgs = append(r.shArgs, append([]string(nil), args[1:]...))
		r.mu.Unlock()
		// The real script writes, just before apt runs, the version it hands to apt for each owned package.
		if mode == "unbound" && !r.noRecord && len(args) == 6 && args[4] == "--before" {
			if err := os.WriteFile(args[5], []byte("unbound 1.19.2-1ubuntu3.4\nlibunbound8 1.19.2-1ubuntu3.4\ndns-root-data 2024071801~ubuntu0.24.04.1\n"), 0o600); err != nil {
				return err
			}
		}
		if r.onSh != nil {
			return r.onSh(mode, stage, stdout)
		}
		return nil
	case "systemctl":
		if args[0] == "restart" {
			r.log("restart " + args[1])
			if r.restart != nil {
				return r.restart(args[1])
			}
			return nil
		}
		r.log("show " + args[len(args)-1])
		fmt.Fprintln(stdout, "4242")
		return nil
	}
	return fmt.Errorf("unexpected command %s", name)
}

func (r *debsRunner) seen() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return strings.Join(r.events, "|")
}

type dhost struct {
	env    DebsEnv
	runner *debsRunner
	d      string
	keys   []ed25519.PrivateKey
	exp    int64
	out    *bytes.Buffer
	// healthy says whether a resolver answers; stale whether its process runs a replaced binary.
	healthy map[string]bool
	stale   bool
	clock   time.Duration
	mu      sync.Mutex
}

func newDebsHost(t *testing.T) *dhost {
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
	if err := os.MkdirAll(filepath.Join(d, "etc/ctrlz/versions"), 0o755); err != nil {
		t.Fatal(err)
	}
	h := &dhost{d: d, keys: keys, exp: exp, runner: &debsRunner{}, out: &bytes.Buffer{},
		healthy: map[string]bool{"127.0.0.10:5300": true, "127.0.0.11:5300": true}}
	h.env = DebsEnv{
		Env: Env{Bundles: filepath.Join(d, "var/lib/ctrlz/bundles"), VersionFile: filepath.Join(d, "etc/ctrlz/versions/node"),
			RootJSON: filepath.Join(d, "etc/ctrlz/root.json"), Verify: "ctrlz-verify-under-test", StageParent: d,
			ChainDir: filepath.Join(d, "var/lib/ctrlz/keys/roots"), Runner: h.runner, Geteuid: func() int { return 0 },
			Stdout: h.out, Stderr: io.Discard},
		VersionsDir: filepath.Join(d, "etc/ctrlz/versions"), KeepDir: filepath.Join(d, "var/lib/ctrlz-upgrade"),
		ServingFile: filepath.Join(d, "var/lib/ctrlz/serving"), Proc: filepath.Join(d, "proc"),
		// No configuration file and no hints until a test writes them: then nothing is served
		// from a local root, and the walk outside is the fake below.
		ConfDir: filepath.Join(d, "etc/ctrlz/unbound"), RootHints: filepath.Join(d, "usr/share/dns/root.hints"),
		Outside: func(context.Context, []netip.AddrPort) error { return nil },
		Probe: func(_ context.Context, addr string) error {
			h.mu.Lock()
			defer h.mu.Unlock()
			if !h.healthy[addr] {
				return errors.New("no answer")
			}
			return nil
		},
		Stale:  func(int) bool { h.mu.Lock(); defer h.mu.Unlock(); return h.stale },
		Health: 3 * time.Second, Poll: time.Second,
		Sleep: func(d time.Duration) { h.advance(d) }, Now: h.now,
	}
	// A healthy resolver of the fake host resolves too.
	h.env.Root, h.env.Name = h.env.Probe, h.env.Probe
	return h
}

func (h *dhost) setHealthy(addr string, ok bool) {
	h.mu.Lock()
	h.healthy[addr] = ok
	h.mu.Unlock()
}

// advance and now are the fake clock of the health budget: a sleep and a slow probe move it.
func (h *dhost) advance(d time.Duration) { h.mu.Lock(); h.clock += d; h.mu.Unlock() }
func (h *dhost) now() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return time.Unix(1_000_000, 0).Add(h.clock)
}

func (h *dhost) setStale(s bool) { h.mu.Lock(); h.stale = s; h.mu.Unlock() }

// goodFiles is a package bundle of the layout of 9.1.
func goodFiles(tag string) map[string]string {
	return map[string]string{
		"apply-debs.sh":          "#!/bin/sh\necho " + tag + "\n",
		"packages.txt":           "unbound 1\nlibunbound8 1\ndns-root-data 1\n",
		"debs/unbound.deb":       "UNBOUND-" + tag,
		"debs/libunbound8.deb":   "LIB-" + tag,
		"debs/dns-root-data.deb": "ROOT-" + tag,
	}
}

// publish signs a bundle of kind k (listed under dir in the agent's directory) with the given
// signers, the first two when nil.
func (h *dhost) publish(t *testing.T, k signv1.Kind, dir string, version uint64, files map[string]string, signers ...int) {
	t.Helper()
	if signers == nil {
		signers = []int{0, 1}
	}
	out := filepath.Join(h.d, "var/lib/ctrlz/bundles", dir, fmt.Sprint(version))
	if err := os.RemoveAll(out); err != nil {
		t.Fatal(err)
	}
	m := &signv1.Manifest{Kind: k, Version: version, MinVersion: 1, CreatedAt: 1, ExpiresAt: h.exp}
	var names []string
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		write(t, filepath.Join(out, filepath.FromSlash(n)), files[n])
		sum := sha256.Sum256([]byte(files[n]))
		m.Files = append(m.Files, &signv1.FileEntry{Path: n, Sha256: sum[:], Size: uint64(len(files[n]))})
	}
	if err := manifest.CheckManifest(m); err != nil {
		t.Fatal(err)
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	e := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(k), Payload: payload}
	for _, i := range signers {
		bundle.Sign(e, h.keys[i])
	}
	raw, err := bundle.MarshalEnvelope(e)
	if err != nil {
		t.Fatal(err)
	}
	write(t, filepath.Join(out, bundle.ManifestFile), string(raw))
}

// withPrevious gives the host what the first upgrade of a node has: the copy of the running node
// bundle apply.sh kept, holding the Unbound the node was installed with.
func (h *dhost) withPreviousNodeCopy(t *testing.T) {
	t.Helper()
	write(t, filepath.Join(h.d, "etc/ctrlz/versions/node"), "3\n")
	write(t, filepath.Join(h.d, "var/lib/ctrlz-upgrade/node/3/debs/unbound.deb"), "OLD")
	write(t, filepath.Join(h.d, "var/lib/ctrlz-upgrade/node/3/manifest.json"), "{}")
}

func (h *dhost) number(t *testing.T, kind string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(h.env.VersionsDir, kind))
	if err != nil {
		return "<none>"
	}
	return strings.TrimSpace(string(b))
}

func (h *dhost) kept(t *testing.T) []string {
	t.Helper()
	es, _ := os.ReadDir(filepath.Join(h.env.KeepDir, "unbound"))
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out
}

const unbound1, unbound2 = "127.0.0.10:5300", "127.0.0.11:5300"

func TestUpgradeUnboundVerifiesKeepsInstallsAndRestartsInOrder(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	var stage string
	h.runner.onSh = func(mode, st string, _ io.Writer) error {
		stage = st
		// apply-debs.sh runs from the root-owned copy: the script and the packages are there.
		for _, f := range []string{"apply-debs.sh", "debs/unbound.deb", "debs/dns-root-data.deb", "manifest.json"} {
			if _, err := os.Stat(filepath.Join(st, filepath.FromSlash(f))); err != nil {
				t.Errorf("the copy lacks %s: %v", f, err)
			}
		}
		return nil
	}
	if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err != nil {
		t.Fatal(err)
	}
	want := "verify root|verify list|verify check|apply unbound|restart ctrlz-unbound.service|show ctrlz-unbound.service|restart ctrlz-unbound-free.service|show ctrlz-unbound-free.service"
	if got := h.runner.seen(); got != want {
		t.Fatalf("events\n got %s\nwant %s", got, want)
	}
	if want := filepath.Join(h.env.KeepDir, "unbound", "7"); stage != want {
		t.Fatalf("the set was installed from %s, want the kept copy %s", stage, want)
	}
	if got := h.number(t, "unbound"); got != "7" {
		t.Fatalf("installed number %q", got)
	}
	if got := h.kept(t); len(got) != 1 || got[0] != "7" {
		t.Fatalf("kept sets %v", got)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(h.env.KeepDir, "unbound", "7")); fi.Mode().Perm() != 0o700 {
			t.Errorf("the kept set is %v, want 0700", fi.Mode().Perm())
		}
	}
}

// The verifier is told the kind, the installed number, the version asked for and that it must be
// above: the same checks the node bundle has, for the kind of this bundle.
func TestUpgradeUnboundHoldsTheManifestToItsKindAndNumber(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	write(t, filepath.Join(h.env.VersionsDir, "unbound"), "4\n")
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	var args []string
	r := h.runner
	h.env.Runner = runnerFunc(func(ctx context.Context, so, se io.Writer, name string, a ...string) error {
		if name == "ctrlz-verify-under-test" && a[0] == "list" {
			args = a
		}
		return r.Run(ctx, so, se, name, a...)
	})
	// The kept set of 4 is the one a rollback would use.
	write(t, filepath.Join(h.env.KeepDir, "unbound", "4", "debs", "unbound.deb"), "PREV")
	if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err != nil {
		t.Fatal(err)
	}
	l := strings.Join(args, " ")
	for _, s := range []string{"--kind unbound", "--installed 4", "--above", "--version 7", "--root " + h.env.RootJSON} {
		if !strings.Contains(l, s) {
			t.Errorf("verify list lacks %q: %s", s, l)
		}
	}
	if got := h.kept(t); strings.Join(got, ",") != "4,7" {
		t.Fatalf("kept sets %v, want the one that ran before and the new one", got)
	}
}

type runnerFunc func(ctx context.Context, so, se io.Writer, name string, a ...string) error

func (f runnerFunc) Run(ctx context.Context, so, se io.Writer, name string, a ...string) error {
	return f(ctx, so, se, name, a...)
}

// Only the set that ran before and the new one stay: the third upgrade removes the first.
func TestUpgradeUnboundKeepsTwoSets(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	for _, v := range []uint64{5, 6, 7} {
		h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", v, goodFiles(fmt.Sprint(v)))
		if err := h.env.DoDebs(context.Background(), KindUnbound, v, false); err != nil {
			t.Fatalf("upgrade %d: %v", v, err)
		}
	}
	if got := strings.Join(h.kept(t), ","); got != "6,7" {
		t.Fatalf("kept sets %s, want 6,7", got)
	}
}

// A node that has no set to go back to is told before the resolver is touched.
func TestUpgradeUnboundWithNothingToGoBackToChangesNothing(t *testing.T) {
	h := newDebsHost(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if err == nil || !strings.Contains(err.Error(), "no kept set") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(h.runner.seen(), "apply") || strings.Contains(h.runner.seen(), "restart") {
		t.Fatalf("something ran: %s", h.runner.seen())
	}
	if got := h.number(t, "unbound"); got != "<none>" {
		t.Fatalf("installed number %q", got)
	}
	if got := h.kept(t); len(got) != 0 {
		t.Fatalf("a failed upgrade left %v", got)
	}
}

// A resolver that does not answer in time, or that runs a replaced binary, puts the previous set
// back, restarts both the same way, exits with an error and leaves the installed number alone.
func TestUpgradeUnboundRollsBackAResolverThatIsNotHealthy(t *testing.T) {
	for name, break_ := range map[string]func(h *dhost){
		"the free resolver does not answer":  func(h *dhost) { h.setHealthy(unbound2, false) },
		"the identified one does not answer": func(h *dhost) { h.setHealthy(unbound1, false) },
		"a process runs the replaced binary": func(h *dhost) { h.setStale(true) },
	} {
		t.Run(name, func(t *testing.T) {
			h := newDebsHost(t)
			h.withPreviousNodeCopy(t)
			h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
			break_(h)
			var rolledFrom string
			h.runner.onSh = func(mode, st string, _ io.Writer) error {
				if mode == "rollback" {
					rolledFrom = st
					// the previous set runs well
					h.setHealthy(unbound1, true)
					h.setHealthy(unbound2, true)
					h.setStale(false)
				}
				return nil
			}
			err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
			if err == nil || !strings.Contains(err.Error(), "previous set is back") {
				t.Fatalf("err = %v", err)
			}
			if want := filepath.Join(h.env.KeepDir, "node", "3"); rolledFrom != want {
				t.Fatalf("rolled back from %q, want %q", rolledFrom, want)
			}
			ev := h.runner.seen()
			if !strings.Contains(ev, "apply unbound") || strings.Count(ev, "restart ctrlz-unbound.service") != 2 {
				t.Fatalf("events %s", ev)
			}
			if i, j := strings.Index(ev, "apply unbound"), strings.Index(ev, "apply rollback"); i < 0 || j < i {
				t.Fatalf("the rollback did not follow the install: %s", ev)
			}
			if got := h.number(t, "unbound"); got != "<none>" {
				t.Fatalf("the installed number rose to %q", got)
			}
			if got := h.kept(t); len(got) != 0 {
				t.Fatalf("the set that failed was kept: %v", got)
			}
		})
	}
}

// A rollback that fails, or one after which the resolver is still not healthy, is a failure that
// says so, not a success.
func TestUpgradeUnboundWhenTheRollbackFailsToo(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	h.setHealthy(unbound2, false)
	h.runner.onSh = func(mode, _ string, _ io.Writer) error {
		if mode == "rollback" {
			return errors.New("apt failed")
		}
		return nil
	}
	err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if err == nil || !strings.Contains(err.Error(), "rollback failed") {
		t.Fatalf("err = %v", err)
	}
	if got := h.number(t, "unbound"); got != "<none>" {
		t.Fatalf("installed number %q", got)
	}

	// The rollback ran and the resolver still does not answer.
	h = newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	h.setHealthy(unbound2, false)
	err = h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if err == nil || !strings.Contains(err.Error(), "still not healthy") {
		t.Fatalf("err = %v", err)
	}
}

// A failed install of the packages is followed by the rollback (apt can fail in dpkg after the dry
// run, with some packages replaced), and both resolvers are restarted onto the put-back set. The
// installed number does not rise and the failed set is not kept.
func TestUpgradeUnboundWhenTheInstallFails(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	h.runner.onSh = func(mode, _ string, _ io.Writer) error {
		if mode == "unbound" {
			return errors.New("exit 1")
		}
		return nil
	}
	err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if err == nil || !strings.Contains(err.Error(), "install of the packages failed") || !strings.Contains(err.Error(), "previous set was put back") {
		t.Fatalf("err = %v", err)
	}
	ev := h.runner.seen()
	if i, j := strings.Index(ev, "apply unbound"), strings.Index(ev, "apply rollback"); i < 0 || j < i {
		t.Fatalf("no rollback after the failed install: %s", ev)
	}
	if strings.Count(ev, "restart ctrlz-unbound.service") != 1 || !strings.Contains(ev, "restart ctrlz-unbound-free.service") {
		t.Fatalf("the resolvers were not restarted onto the put-back set: %s", ev)
	}
	if got := h.number(t, "unbound"); got != "<none>" {
		t.Fatalf("installed number %q", got)
	}
	if got := h.kept(t); len(got) != 0 {
		t.Fatalf("kept %v", got)
	}
}

// The script is given the record's path on the install and on the rollback, the same path, so the
// rollback can tell what the failed run changed (O7-r2-1, O7-r2-3).
func TestUpgradeUnboundPassesTheRecordToInstallAndRollback(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	h.runner.onSh = func(mode, _ string, _ io.Writer) error {
		if mode == "unbound" {
			return errors.New("exit 1")
		}
		return nil
	}
	_ = h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	var paths []string
	for _, a := range h.runner.shArgs {
		if len(a) != 5 || a[3] != "--before" || !filepath.IsAbs(a[4]) {
			t.Fatalf("a script call without the record: %v", a)
		}
		paths = append(paths, a[4])
	}
	if len(paths) != 2 || paths[0] != paths[1] {
		t.Fatalf("install and rollback do not share one record: %v", paths)
	}
	if _, err := os.Lstat(paths[0]); err == nil {
		t.Fatal("the record outlived the run")
	}
}

// A script that stopped before it looked at the host (it left no record) changed nothing: no
// rollback runs, so a host newer than the kept set is never taken down to it, and nothing restarts.
func TestUpgradeUnboundWithNoRecordPutsNothingBack(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	h.runner.noRecord = true
	h.runner.onSh = func(mode, _ string, _ io.Writer) error { return errors.New("exit 1") }
	err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if err == nil || strings.Contains(err.Error(), "put back") {
		t.Fatalf("err = %v", err)
	}
	if ev := h.runner.seen(); strings.Contains(ev, "apply rollback") || strings.Contains(ev, "restart") {
		t.Fatalf("something was put back or restarted: %s", ev)
	}
}

// A record left by an earlier run is not this run's: it is removed before the script starts.
func TestUpgradeUnboundIgnoresAStaleRecord(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	write(t, filepath.Join(h.env.KeepDir, "unbound-before"), "unbound 9\n")
	h.runner.noRecord = true
	h.runner.onSh = func(mode, _ string, _ io.Writer) error { return errors.New("exit 1") }
	_ = h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if strings.Contains(h.runner.seen(), "apply rollback") {
		t.Fatalf("a stale record was taken for the run's: %s", h.runner.seen())
	}
}

// A failure before the host changed (the script's dry run) finds the rollback a no-op, and then
// nothing is restarted.
func TestUpgradeUnboundWhenTheInstallFailsBeforeAnyChange(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	h.runner.onSh = func(mode, _ string, stdout io.Writer) error {
		if mode == "rollback" {
			fmt.Fprintln(stdout, "ctrlz-install: nothing to install")
			return nil
		}
		return errors.New("exit 1")
	}
	if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err == nil {
		t.Fatal("a failed install passed")
	}
	if strings.Contains(h.runner.seen(), "restart") {
		t.Fatalf("a resolver was restarted: %s", h.runner.seen())
	}
	if got := h.number(t, "unbound"); got != "<none>" {
		t.Fatalf("installed number %q", got)
	}
}

// An interrupt during the health wait (SIGHUP of a dropped SSH session) must not cancel the way
// back: the rollback and the second restart still run, on a context that the interrupt did not end.
func TestUpgradeUnboundInterruptDuringHealthWaitStillRollsBack(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	probe := h.env.Probe
	rolled := false
	h.env.Probe = func(c context.Context, addr string) error {
		if !rolled {
			cancel() // the signal arrives while the new package is being judged
			return errors.New("no answer")
		}
		return probe(c, addr)
	}
	h.runner.onSh = func(mode, _ string, _ io.Writer) error {
		if mode == "rollback" {
			rolled = true
		}
		return nil
	}
	err := h.env.DoDebs(ctx, KindUnbound, 7, false)
	if err == nil || !strings.Contains(err.Error(), "previous set is back") {
		t.Fatalf("err = %v", err)
	}
	ev := h.runner.seen()
	if !strings.Contains(ev, "apply rollback") || strings.Count(ev, "restart ctrlz-unbound.service") != 2 {
		t.Fatalf("the rollback or the second restart did not run: %s", ev)
	}
}

// The health budget is the wall clock: a resolver that is up but slow to refuse costs its probe time
// on every round, and the rollback must start after Health, not after Health/Poll rounds.
func TestHealthBudgetIsWallClockTime(t *testing.T) {
	h := newDebsHost(t)
	h.env.Health, h.env.Poll = 120*time.Second, time.Second
	probes := 0
	h.env.Probe = func(context.Context, string) error {
		probes++
		h.advance(2 * time.Second) // each probe waits its whole deadline
		return errors.New("no answer")
	}
	if err := h.env.waitHealthy(context.Background(), 0, before{}); err == nil {
		t.Fatal("an unresponsive resolver was judged healthy")
	}
	// 3 s per round (2 s probe, 1 s sleep): 41 rounds, never the 121 that counting polls alone allows.
	if probes < 39 || probes > 42 {
		t.Fatalf("probed %d times in a 120 s budget", probes)
	}
}

func TestUpgradeRefusesWhatTheVerifierOrTheLayoutRefuses(t *testing.T) {
	cases := map[string]func(h *dhost){
		"one signature": func(h *dhost) {
			h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"), 0)
		},
		"a manifest of the other kind": func(h *dhost) {
			h.publish(t, signv1.Kind_KIND_OS_DEBS, "unbound", 7, goodFiles("v7"))
		},
		"a node bundle under the unbound name": func(h *dhost) {
			h.publish(t, signv1.Kind_KIND_NODE, "unbound", 7, goodFiles("v7"))
		},
		"a file of another shape": func(h *dhost) {
			f := goodFiles("v7")
			f["packaging/evil.service"] = "[Unit]"
			h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, f)
		},
		"no script": func(h *dhost) {
			f := goodFiles("v7")
			delete(f, "apply-debs.sh")
			h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, f)
		},
		"no packages": func(h *dhost) {
			h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, map[string]string{"apply-debs.sh": "x"})
		},
		"a file changed after it was signed": func(h *dhost) {
			h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
			write(t, filepath.Join(h.d, "var/lib/ctrlz/bundles/unbound/7/debs/unbound.deb"), "TAMPERED")
		},
		"no bundle at all": func(h *dhost) {},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			h := newDebsHost(t)
			h.withPreviousNodeCopy(t)
			setup(h)
			if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err == nil {
				t.Fatal("passed")
			}
			if strings.Contains(h.runner.seen(), "apply") || strings.Contains(h.runner.seen(), "restart") {
				t.Fatalf("something was installed: %s", h.runner.seen())
			}
			if got := h.number(t, "unbound"); got != "<none>" {
				t.Fatalf("installed number %q", got)
			}
			if got := h.kept(t); len(got) != 0 {
				t.Fatalf("a refused bundle left a kept set: %v", got)
			}
		})
	}
}

func TestUpgradeVersionMustBeAboveTheInstalledNumber(t *testing.T) {
	for _, v := range []uint64{5, 4, 1} {
		h := newDebsHost(t)
		h.withPreviousNodeCopy(t)
		write(t, filepath.Join(h.env.VersionsDir, "unbound"), "5\n")
		h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", v, goodFiles("x"))
		if err := h.env.DoDebs(context.Background(), KindUnbound, v, false); err == nil || !strings.Contains(err.Error(), "not above") {
			t.Errorf("version %d: %v", v, err)
		}
		if h.runner.seen() != "" {
			t.Errorf("version %d: ran %s", v, h.runner.seen())
		}
	}
}

func TestUpgradeIsRootOnly(t *testing.T) {
	h := newDebsHost(t)
	h.env.Geteuid = func() int { return 1000 }
	if err := h.env.DoDebs(context.Background(), KindOS, 1, false); !errors.Is(err, ErrNotRoot) {
		t.Fatalf("err = %v", err)
	}
}

// A node that is the advertised node of a pair is not upgraded unless --serving says so; one that
// is not, or one whose agent has said nothing, is.
func TestUpgradeRefusesOnAServingNode(t *testing.T) {
	for _, c := range []struct {
		name, file string
		serving    bool
		refused    bool
	}{
		{"serving", "1\n", false, true},
		{"serving with the flag", "1\n", true, false},
		{"not serving", "0\n", false, false},
		{"the agent has said nothing", "", false, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			for _, k := range []DebsKind{KindUnbound, KindOS} {
				h := newDebsHost(t)
				h.withPreviousNodeCopy(t)
				if c.file != "" {
					write(t, h.env.ServingFile, c.file)
				}
				kind := signv1.Kind_KIND_UNBOUND
				if k == KindOS {
					kind = signv1.Kind_KIND_OS_DEBS
				}
				h.publish(t, kind, k.Dir, 7, goodFiles("v7"))
				err := h.env.DoDebs(context.Background(), k, 7, c.serving)
				if c.refused != errors.Is(err, ErrServing) {
					t.Fatalf("%s: err = %v, want refused=%v", k.Name, err, c.refused)
				}
				if c.refused && h.runner.seen() != "" {
					t.Fatalf("%s: ran %s", k.Name, h.runner.seen())
				}
				if !c.refused && err != nil {
					t.Fatalf("%s: %v", k.Name, err)
				}
			}
		})
	}
}

func TestUpgradeOSInstallsWithoutRestartingAnything(t *testing.T) {
	h := newDebsHost(t)
	h.publish(t, signv1.Kind_KIND_OS_DEBS, "os_debs", 9, map[string]string{
		"apply-debs.sh": "x", "packages.txt": "curl 1\n", "debs/curl.deb": "CURL"})
	var stage string
	h.runner.onSh = func(mode, st string, stdout io.Writer) error {
		stage = st
		fmt.Fprintln(stdout, "ctrlz-install: reboot_required")
		return nil
	}
	if err := h.env.DoDebs(context.Background(), KindOS, 9, false); err != nil {
		t.Fatal(err)
	}
	if got, want := h.runner.seen(), "verify root|verify list|verify check|apply os"; got != want {
		t.Fatalf("events\n got %s\nwant %s", got, want)
	}
	if got := h.number(t, "os_debs"); got != "9" {
		t.Fatalf("installed number %q", got)
	}
	if !strings.Contains(h.out.String(), "reboot_required") {
		t.Fatalf("the reboot was not reported: %q", h.out.String())
	}
	if _, err := os.Stat(stage); err == nil {
		t.Error("the staging directory was left behind")
	}
	if got := h.keptOS(); len(got) != 0 {
		t.Errorf("an os upgrade that ended well kept %v", got)
	}
}

func TestUpgradeOSFailureLeavesTheNumber(t *testing.T) {
	h := newDebsHost(t)
	h.publish(t, signv1.Kind_KIND_OS_DEBS, "os_debs", 9, map[string]string{"apply-debs.sh": "x", "debs/curl.deb": "CURL"})
	h.runner.onSh = func(string, string, io.Writer) error { return errors.New("exit 1") }
	if err := h.env.DoDebs(context.Background(), KindOS, 9, false); err == nil {
		t.Fatal("a failed install passed")
	}
	if got := h.number(t, "os_debs"); got != "<none>" {
		t.Fatalf("installed number %q", got)
	}
}

// The root-owned root.json moves forward before the manifest is checked, for every kind; a chain
// the agent collected that was refused from some envelope on is no reason to stop, any other
// failure of the step is.
func TestUpgradeMovesTheRootFirst(t *testing.T) {
	h := newDebsHost(t)
	h.publish(t, signv1.Kind_KIND_OS_DEBS, "os_debs", 9, map[string]string{"apply-debs.sh": "x", "debs/curl.deb": "CURL"})
	h.runner.rootCode = verify.ExitChain
	if err := h.env.DoDebs(context.Background(), KindOS, 9, false); err != nil {
		t.Fatalf("a refused chain stopped the upgrade: %v", err)
	}
	if !strings.HasPrefix(h.runner.seen(), "verify root|verify list") {
		t.Fatalf("events %s", h.runner.seen())
	}

	h = newDebsHost(t)
	h.publish(t, signv1.Kind_KIND_OS_DEBS, "os_debs", 9, map[string]string{"apply-debs.sh": "x", "debs/curl.deb": "CURL"})
	h.runner.rootCode = verify.ExitRoot
	if err := h.env.DoDebs(context.Background(), KindOS, 9, false); err == nil {
		t.Fatal("a root that could not be moved forward let the upgrade go on")
	}
	if got := h.runner.seen(); got != "verify root" {
		t.Fatalf("events %s", got)
	}
}

// The step is in the node bundle's upgrade too (4.2 step 4 closes W5c (b)).
func TestNodeUpgradeMovesTheRootFirst(t *testing.T) {
	h := newHost(t, 2)
	h.env.ChainDir = filepath.Join(filepath.Dir(h.env.RootJSON), "chain")
	if err := h.env.Do(context.Background(), 4); err != nil {
		t.Fatal(err)
	}
	got := h.runner.names()
	if len(got) < 2 || got[0] != "ctrlz-verify-under-test" || h.runner.calls[0].args[0] != "root" {
		t.Fatalf("commands %v: the root did not move first", got)
	}
	l := strings.Join(h.runner.calls[0].args, " ")
	if !strings.Contains(l, "--chain "+h.env.ChainDir) || !strings.Contains(l, "--root "+h.env.RootJSON) {
		t.Fatalf("root arguments %s", l)
	}
}

func TestMainDebsArguments(t *testing.T) {
	h := newDebsHost(t)
	var errb bytes.Buffer
	h.env.Stderr = &errb
	for _, args := range [][]string{{}, {"x"}, {"0"}, {"07"}, {"1", "2"}, {"--serving"}, {"-1"}} {
		if code := h.env.MainDebs(context.Background(), KindUnbound, args); code != 2 {
			t.Errorf("%v: exit %d, want 2", args, code)
		}
	}
	if !strings.Contains(errb.String(), "usage: ctrlz-node upgrade unbound") {
		t.Errorf("usage text %q", errb.String())
	}
	// A number reaches DoDebs: no bundle, so exit 1.
	if code := h.env.MainDebs(context.Background(), KindOS, []string{"--serving", "5"}); code != 1 {
		t.Errorf("exit %d, want 1", code)
	}
}

// The addresses and units of the restart are the ones the supervisor runs the processes on.
func TestResolversAreTheSupervisors(t *testing.T) {
	for i, k := range []unbound.Kind{unbound.Identified, unbound.Free} {
		p := unbound.DefaultParams(k)
		if resolvers[i].addr != p.Listen.String() {
			t.Errorf("%v listens on %s, the upgrade asks %s", k, p.Listen, resolvers[i].addr)
		}
	}
	// The configurations it reads for the local root zone are the two the agent writes, beside
	// that zone.
	if resolvers[0].conf != unbound.ConfIdentified || resolvers[1].conf != unbound.ConfFree {
		t.Errorf("configurations %v", resolvers)
	}
	if got, want := DefaultDebs().ConfDir, path.Dir(unbound.RootZonePath); got != want {
		t.Errorf("configurations are read from %s, the agent writes them to %s", got, want)
	}
	if resolvers[0].unit != "ctrlz-unbound.service" || resolvers[1].unit != "ctrlz-unbound-free.service" {
		t.Errorf("units %v", resolvers)
	}
}

// The stale test of the process, on a proc tree: a deleted exe, a deleted system library, a good
// process, and a process that is gone.
func TestStaleProcess(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symbolic links need rights on Windows; the test runs on Linux")
	}
	proc := t.TempDir()
	mk := func(pid, exe, maps string) {
		d := filepath.Join(proc, pid)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(exe, filepath.Join(d, "exe")); err != nil {
			t.Fatal(err)
		}
		write(t, filepath.Join(d, "maps"), maps)
	}
	mk("1", "/usr/sbin/unbound", "7f00-7f01 r-xp 0 08:01 5 /usr/sbin/unbound\n7f10-7f11 r-xp 0 08:01 6 /usr/lib/x86_64-linux-gnu/libunbound.so.8 \n")
	mk("2", "/usr/sbin/unbound (deleted)", "")
	mk("3", "/usr/sbin/unbound", "7f10-7f11 r-xp 0 08:01 6 /usr/lib/x86_64-linux-gnu/libunbound.so.8.1.19 (deleted)\n")
	mk("4", "/usr/sbin/unbound", "7f10-7f11 rw-s 0 00:01 6 /dev/zero (deleted)\n7f20-7f21 rw-p 0 00:00 0 /tmp/x (deleted)\n")
	e := DebsEnv{Proc: proc}
	for pid, want := range map[int]bool{1: false, 2: true, 3: true, 4: false, 99: true} {
		if got := e.staleProcess(pid); got != want {
			t.Errorf("pid %d: stale = %v, want %v", pid, got, want)
		}
	}
}

// fakeResolver is one resolver on a loopback port whose replies can be changed: until spoil changes
// them it answers `localhost. A` as the built-in zone does, `. SOA` with the root's and every other
// name with NXDOMAIN.
type fakeResolver struct {
	mu    sync.Mutex
	spoil func(*dns.Msg)
	addr  string
}

func newFakeResolver(t *testing.T) *fakeResolver {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("no loopback: %v", err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	f := &fakeResolver{addr: pc.LocalAddr().String()}
	go func() {
		buf := make([]byte, 512)
		for {
			n, a, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := new(dns.Msg)
			if q.Unpack(buf[:n]) != nil || len(q.Question) != 1 {
				continue
			}
			m := new(dns.Msg)
			m.SetReply(q)
			switch name := dns.CanonicalName(q.Question[0].Name); {
			case name == "localhost.":
				m.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: q.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(127, 0, 0, 1)}}
			case name == "." && q.Question[0].Qtype == dns.TypeSOA:
				m.Answer = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeSOA, Class: dns.ClassINET}, Ns: "a.root-servers.net.", Mbox: "nstld.verisign-grs.com."}}
			default:
				m.Rcode = dns.RcodeNameError
			}
			f.mu.Lock()
			if f.spoil != nil {
				f.spoil(m)
			}
			f.mu.Unlock()
			if b, err := m.Pack(); err == nil {
				_, _ = pc.WriteTo(b, a)
			}
		}
	}()
	return f
}

func (f *fakeResolver) set(spoil func(*dns.Msg)) { f.mu.Lock(); f.spoil = spoil; f.mu.Unlock() }

// useProductionProbe makes the host judge its two resolvers with the questions the command asks,
// each address of the node standing for one fake resolver, and makes the walk outside the
// command's own too, against one fake root server.
func (h *dhost) useProductionProbe(t *testing.T) map[string]*fakeResolver {
	t.Helper()
	fakes := map[string]*fakeResolver{unbound1: newFakeResolver(t), unbound2: newFakeResolver(t)}
	def := DefaultDebs()
	to := func(ask func(context.Context, string) error) func(context.Context, string) error {
		return func(ctx context.Context, addr string) error { return ask(ctx, fakes[addr].addr) }
	}
	h.env.Probe, h.env.Root, h.env.Name = to(def.Probe), to(def.Root), to(def.Name)
	// The fake root refers a name it was not asked before to itself, and says NXDOMAIN with
	// authority when asked again, as the walk of a real hierarchy goes.
	root := newFakeResolver(t)
	referred := map[string]bool{}
	root.set(func(m *dns.Msg) {
		if name := m.Question[0].Name; !referred[name] {
			referred[name] = true
			m.Rcode = dns.RcodeSuccess
			m.Ns = []dns.RR{&dns.NS{Hdr: dns.RR_Header{Name: "com.", Rrtype: dns.TypeNS, Class: dns.ClassINET}, Ns: "a.gtld-servers.net."}}
			m.Extra = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: "a.gtld-servers.net.", Rrtype: dns.TypeA, Class: dns.ClassINET}, A: net.IPv4(127, 0, 0, 1)}}
			return
		}
		m.Authoritative = true
	})
	at := netip.MustParseAddrPort(root.addr)
	h.env.Outside = func(ctx context.Context, _ []netip.AddrPort) error { return def.Outside(ctx, []netip.AddrPort{at}) }
	return fakes
}

// A new Unbound that starts, runs and answers, but does not resolve, is taken back: the previous
// set is installed again, both processes restart on it and the installed number does not rise.
// The probe is the production one, so this fails when it takes any reply for health, whatever
// else the fake host does.
func TestUpgradeUnboundRollsBackAResolverThatAnswersBadly(t *testing.T) {
	rcode := func(rc int) func(*dns.Msg) {
		return func(m *dns.Msg) { m.Rcode, m.Answer = rc, nil }
	}
	bad := map[string]func(*dns.Msg){
		"SERVFAIL":         rcode(dns.RcodeServerFailure),
		"REFUSED":          rcode(dns.RcodeRefused),
		"NXDOMAIN":         rcode(dns.RcodeNameError),
		"an empty NOERROR": rcode(dns.RcodeSuccess),
		"truncated":        func(m *dns.Msg) { m.Truncated = true },
	}
	for reply, spoil := range bad {
		for which, addr := range map[string]string{"identified": unbound1, "free": unbound2} {
			t.Run(reply+" from the "+which+" one", func(t *testing.T) {
				h := newDebsHost(t)
				h.withPreviousNodeCopy(t)
				write(t, filepath.Join(h.env.VersionsDir, "unbound"), "3\n")
				h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
				fakes := h.useProductionProbe(t)
				h.runner.onSh = func(mode, _ string, _ io.Writer) error {
					switch mode {
					case "unbound":
						fakes[addr].set(spoil)
					case "rollback":
						fakes[addr].set(nil)
					}
					return nil
				}
				err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
				if err == nil || !strings.Contains(err.Error(), "previous set is back") {
					t.Fatalf("err = %v", err)
				}
				if got := h.number(t, "unbound"); got != "3" {
					t.Fatalf("the installed number went from 3 to %q", got)
				}
				ev := h.runner.seen()
				if i, j := strings.Index(ev, "apply unbound"), strings.Index(ev, "apply rollback"); i < 0 || j < i {
					t.Fatalf("the rollback did not follow the install: %s", ev)
				}
				if strings.Count(ev, "restart ctrlz-unbound.service") != 2 {
					t.Fatalf("the resolver was not restarted onto the put-back set: %s", ev)
				}
				if got := h.kept(t); len(got) != 0 {
					t.Fatalf("the set that failed was kept: %v", got)
				}
			})
		}
	}
}

// The same host with resolvers that answer as they should keeps the new set, so the refusals
// above are the reply's doing.
func TestUpgradeUnboundKeepsAResolverThatAnswersLocalhost(t *testing.T) {
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	write(t, filepath.Join(h.env.VersionsDir, "unbound"), "3\n")
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	h.useProductionProbe(t)
	if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err != nil {
		t.Fatal(err)
	}
	if got := h.number(t, "unbound"); got != "7" {
		t.Fatalf("installed number %q", got)
	}
	if strings.Contains(h.runner.seen(), "apply rollback") {
		t.Fatalf("a good upgrade was taken back: %s", h.runner.seen())
	}
}

// except spoils every reply but the one to localhost: an Unbound that starts and does not resolve.
func except(spoil func(*dns.Msg)) func(*dns.Msg) {
	return func(m *dns.Msg) {
		if dns.CanonicalName(m.Question[0].Name) != "localhost." {
			spoil(m)
		}
	}
}

func servfail(m *dns.Msg) { m.Rcode, m.Answer = dns.RcodeServerFailure, nil }

// onlyRoot and onlyNames spoil one of the two questions that go through the validator.
func onlyRoot(spoil func(*dns.Msg)) func(*dns.Msg) {
	return func(m *dns.Msg) {
		if m.Question[0].Name == "." {
			spoil(m)
		}
	}
}

func onlyNames(spoil func(*dns.Msg)) func(*dns.Msg) {
	return except(func(m *dns.Msg) {
		if m.Question[0].Name != "." {
			spoil(m)
		}
	})
}

// upgradeHost is a node with the fakes above and a bundle of version 7 to install over 3.
func upgradeHost(t *testing.T) (*dhost, map[string]*fakeResolver) {
	t.Helper()
	h := newDebsHost(t)
	h.withPreviousNodeCopy(t)
	write(t, filepath.Join(h.env.VersionsDir, "unbound"), "3\n")
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
	return h, h.useProductionProbe(t)
}

// newSetBreaks makes the named resolvers answer as spoil says once the new set is installed, and
// well again after the rollback. Both at once is what the agent's own restart onto the new files
// gives: no process is left on the old ones to compare with.
func (h *dhost) newSetBreaks(fakes map[string]*fakeResolver, spoil func(*dns.Msg), addrs ...string) {
	h.runner.onSh = func(mode, _ string, _ io.Writer) error {
		for _, a := range addrs {
			switch mode {
			case "unbound":
				fakes[a].set(spoil)
			case "rollback":
				fakes[a].set(nil)
			}
		}
		return nil
	}
}

func (h *dhost) wantRolledBack(t *testing.T, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "previous set is back") {
		t.Fatalf("err = %v", err)
	}
	if got := h.number(t, "unbound"); got != "3" {
		t.Fatalf("the installed number went from 3 to %q", got)
	}
	ev := h.runner.seen()
	if i, j := strings.Index(ev, "apply unbound"), strings.Index(ev, "apply rollback"); i < 0 || j < i {
		t.Fatalf("the rollback did not follow the install: %s", ev)
	}
}

func (h *dhost) wantKept(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	if got := h.number(t, "unbound"); got != "7" {
		t.Fatalf("installed number %q", got)
	}
	if strings.Contains(h.runner.seen(), "apply rollback") {
		t.Fatalf("a good upgrade was taken back: %s", h.runner.seen())
	}
}

// An Unbound that answers localhost and SERVFAIL to every client's name is the realistic broken
// upgrade (a validator, a trust anchor, a library): it is taken back. Mutation: the verdict rests
// on localhost alone, or only one of the two other questions is asked.
func TestUpgradeUnboundRollsBackAResolverThatCannotResolve(t *testing.T) {
	bad := map[string]func(*dns.Msg){
		"SERVFAIL to all but localhost": except(servfail),
		"REFUSED to all but localhost":  except(func(m *dns.Msg) { m.Rcode, m.Answer = dns.RcodeRefused, nil }),
		"SERVFAIL to the root only":     onlyRoot(servfail),
		"SERVFAIL to new names only":    onlyNames(servfail),
	}
	for name, spoil := range bad {
		for which, addrs := range map[string][]string{"identified": {unbound1}, "free": {unbound2}, "both": {unbound1, unbound2}} {
			t.Run(name+" from "+which, func(t *testing.T) {
				h, fakes := upgradeHost(t)
				h.newSetBreaks(fakes, spoil, addrs...)
				h.wantRolledBack(t, h.env.DoDebs(context.Background(), KindUnbound, 7, false))
			})
		}
	}
}

// renderConfs writes both configurations in one root shape, as the agent does.
func (h *dhost) renderConfs(t *testing.T, root unbound.RootMode) {
	t.Helper()
	for _, k := range []unbound.Kind{unbound.Identified, unbound.Free} {
		p := unbound.DefaultParams(k)
		p.Root = root
		conf, err := unbound.Render(p)
		if err != nil {
			t.Fatal(err)
		}
		name := unbound.ConfIdentified
		if k == unbound.Free {
			name = unbound.ConfFree
		}
		write(t, filepath.Join(h.env.ConfDir, name), conf)
	}
}

// A line that is cut while the upgrade runs takes no good package back, and with the local root
// zone a broken validator is still found, because that question needs no line.
func TestUpgradeUnboundWithTheLineCutDuringTheUpgrade(t *testing.T) {
	cases := []struct {
		name  string
		root  unbound.RootMode
		spoil func(*dns.Msg)
		back  bool
	}{
		// Mutation: a failure is held against the package without the walk outside.
		{"no local root, nothing resolves", unbound.RootOff, except(servfail), false},
		{"local root, new names fail", unbound.RootIsolated, onlyNames(servfail), false},
		// Mutation: the walk outside also excuses the question the local zone answers.
		{"isolated local root, the root fails", unbound.RootIsolated, except(servfail), true},
		{"fresh local root, the root fails", unbound.RootFresh, onlyRoot(servfail), true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h, fakes := upgradeHost(t)
			h.renderConfs(t, c.root)
			h.env.Outside = func(context.Context, []netip.AddrPort) error { return errors.New("cut") }
			h.newSetBreaks(fakes, c.spoil, unbound1, unbound2)
			err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
			if c.back {
				h.wantRolledBack(t, err)
				return
			}
			h.wantKept(t, err)
		})
	}
}

// What did not work before the install is not held against the new set: going back would not
// bring it. Mutation: the new set is held to every question whatever the old one did.
func TestUpgradeUnboundIsHeldOnlyToWhatTheOldSetDid(t *testing.T) {
	for name, spoil := range map[string]func(*dns.Msg){
		"nothing but localhost": except(servfail),
		"no root":               onlyRoot(servfail),
		"no new name":           onlyNames(servfail),
	} {
		t.Run(name, func(t *testing.T) {
			h, fakes := upgradeHost(t)
			var said bytes.Buffer
			h.env.Stderr = &said
			fakes[unbound1].set(spoil)
			fakes[unbound2].set(spoil)
			h.wantKept(t, h.env.DoDebs(context.Background(), KindUnbound, 7, false))
			if !strings.Contains(said.String(), "not judged after the upgrade") {
				t.Errorf("the operator is not told what was left out: %q", said.String())
			}
		})
	}
}

// One lost answer before the install must not drop a question from what the new set is held to.
func TestUpgradeUnboundAsksAgainBeforeGivingAQuestionUp(t *testing.T) {
	h, fakes := upgradeHost(t)
	name, asked := h.env.Name, 0
	h.env.Name = func(ctx context.Context, addr string) error {
		if asked++; asked == 1 {
			return errors.New("lost")
		}
		return name(ctx, addr)
	}
	h.newSetBreaks(fakes, onlyNames(servfail), unbound1)
	h.wantRolledBack(t, h.env.DoDebs(context.Background(), KindUnbound, 7, false))
}

// The walk outside starts from the hints that were installed before: broken hints of the new
// dns-root-data would otherwise read as a cut line and excuse the package that brought them.
func TestUpgradeUnboundReadsTheHintsBeforeTheInstall(t *testing.T) {
	h, fakes := upgradeHost(t)
	hints := func(ip string) string {
		return ". 3600000 IN NS A.ROOT-SERVERS.NET.\nA.ROOT-SERVERS.NET. 3600000 IN A " + ip + "\n"
	}
	write(t, h.env.RootHints, hints("192.0.2.1"))
	h.newSetBreaks(fakes, except(servfail), unbound1)
	spoil := h.runner.onSh
	h.runner.onSh = func(mode, stage string, out io.Writer) error {
		if mode == "unbound" {
			write(t, h.env.RootHints, hints("192.0.2.2"))
		}
		return spoil(mode, stage, out)
	}
	var walked []netip.AddrPort
	h.env.Outside = func(_ context.Context, roots []netip.AddrPort) error {
		walked = roots
		return nil
	}
	h.wantRolledBack(t, h.env.DoDebs(context.Background(), KindUnbound, 7, false))
	if want := netip.MustParseAddrPort("192.0.2.1:53"); len(walked) != 1 || walked[0] != want {
		t.Fatalf("walked from %v, want %v", walked, want)
	}
}

// baseline is the record of what the resolvers did before an unfinished upgrade.
func (h *dhost) baseline() string { return filepath.Join(h.env.KeepDir, baselineName) }

func (h *dhost) wantBaseline(t *testing.T, there bool) {
	t.Helper()
	if _, err := os.Lstat(h.baseline()); (err == nil) != there {
		t.Fatalf("the record of an unfinished upgrade: %v, want it there: %v", err, there)
	}
}

// secondRun clears what the first run left in the event log. The script of the second run finds the
// packages already at the version and installs nothing, as apply-debs.sh does.
func (h *dhost) secondRun(rollback func() error) {
	h.runner.events = nil
	h.runner.noRecord = true
	h.runner.onSh = func(mode, _ string, stdout io.Writer) error {
		if mode == "rollback" {
			return rollback()
		}
		fmt.Fprintln(stdout, "ctrlz-install: nothing to install")
		return nil
	}
}

// A run whose rollback failed leaves the broken set running and the number where it was, so the
// operator can run it again. The second run must hold the set to what the old one did, not to what
// the broken one does. Mutations: the baseline is taken only from the running processes; it is
// written after the install, so a killed run leaves none; the record outlives the set that met it;
// the walk of the second run starts from the hints of the package that failed.
func TestUpgradeUnboundHoldsASecondRunToWhatTheOldSetDid(t *testing.T) {
	h, fakes := upgradeHost(t)
	hints := func(ip string) string {
		return ". 3600000 IN NS A.ROOT-SERVERS.NET.\nA.ROOT-SERVERS.NET. 3600000 IN A " + ip + "\n"
	}
	write(t, h.env.RootHints, hints("192.0.2.1"))
	h.runner.onSh = func(mode, _ string, _ io.Writer) error {
		if mode == "rollback" {
			return errors.New("apt failed")
		}
		h.wantBaseline(t, true) // on disk before apt can change anything
		write(t, h.env.RootHints, hints("192.0.2.2"))
		fakes[unbound1].set(except(servfail))
		fakes[unbound2].set(except(servfail))
		return nil
	}
	if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err == nil || !strings.Contains(err.Error(), "rollback failed") {
		t.Fatalf("err = %v", err)
	}
	h.wantBaseline(t, true)

	var walked []netip.AddrPort
	outside := h.env.Outside
	h.env.Outside = func(ctx context.Context, roots []netip.AddrPort) error {
		walked = roots
		return outside(ctx, roots)
	}
	h.secondRun(func() error {
		fakes[unbound1].set(nil)
		fakes[unbound2].set(nil)
		return nil
	})
	h.wantRolledBack(t, h.env.DoDebs(context.Background(), KindUnbound, 7, false))
	if want := netip.MustParseAddrPort("192.0.2.1:53"); len(walked) != 1 || walked[0] != want {
		t.Fatalf("walked from %v, want the hints of the first run %v", walked, want)
	}
	h.wantBaseline(t, false)
}

// The record stays while nothing is known to be well: a second failed rollback, or a second run
// whose install fails before it changes anything. Mutation: any run that ends removes it.
func TestUpgradeUnboundKeepsTheRecordWhileTheResolversAreNotWell(t *testing.T) {
	for name, second := range map[string]func(h *dhost){
		"the rollback fails again": func(h *dhost) { h.secondRun(func() error { return errors.New("apt failed") }) },
		"the install fails before any change": func(h *dhost) {
			h.runner.noRecord = true
			h.runner.onSh = func(string, string, io.Writer) error { return errors.New("exit 1") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, fakes := upgradeHost(t)
			h.runner.onSh = func(mode, _ string, _ io.Writer) error {
				if mode == "rollback" {
					return errors.New("apt failed")
				}
				fakes[unbound1].set(except(servfail))
				return nil
			}
			if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err == nil {
				t.Fatal("a broken set passed")
			}
			second(h)
			if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err == nil {
				t.Fatal("the second run passed")
			}
			h.wantBaseline(t, true)
			if got := h.number(t, "unbound"); got != "3" {
				t.Fatalf("installed number %q", got)
			}
		})
	}
}

// A run that ends with the resolvers known to be well, or that changed nothing, leaves no record:
// a stale one would hold a later set to what the line or the configuration may no longer give.
func TestUpgradeUnboundLeavesNoRecordBehindAGoodEnd(t *testing.T) {
	for name, onSh := range map[string]func(mode string, out io.Writer) error{
		"a set is kept": func(string, io.Writer) error { return nil },
		"the install fails and is put back": func(mode string, _ io.Writer) error {
			if mode == "unbound" {
				return errors.New("exit 1")
			}
			return nil
		},
		"the install fails and nothing had changed": func(mode string, out io.Writer) error {
			if mode == "unbound" {
				return errors.New("exit 1")
			}
			fmt.Fprintln(out, "ctrlz-install: nothing to install")
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			h, _ := upgradeHost(t)
			h.runner.onSh = func(mode, _ string, out io.Writer) error { return onSh(mode, out) }
			_ = h.env.DoDebs(context.Background(), KindUnbound, 7, false)
			h.wantBaseline(t, false)
		})
	}
	t.Run("the script stops before it looks at the host", func(t *testing.T) {
		h, _ := upgradeHost(t)
		h.runner.noRecord = true
		h.runner.onSh = func(string, string, io.Writer) error { return errors.New("exit 1") }
		_ = h.env.DoDebs(context.Background(), KindUnbound, 7, false)
		h.wantBaseline(t, false)
	})
}

// A run that installs nothing (the host already holds the set, or newer) and finds the resolver not
// healthy has nothing of its own to take back. A rollback without a record would take the host's own
// security update down to the kept set. Mutation: the put-back runs without a record.
func TestUpgradeUnboundThatInstalledNothingPutsNothingBack(t *testing.T) {
	h, fakes := upgradeHost(t)
	h.runner.noRecord = true
	h.runner.onSh = func(mode, _ string, stdout io.Writer) error {
		fmt.Fprintln(stdout, "ctrlz-install: nothing to install")
		fakes[unbound1].set(except(servfail))
		return nil
	}
	err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if err == nil || !strings.Contains(err.Error(), "nothing was put back") {
		t.Fatalf("err = %v", err)
	}
	if ev := h.runner.seen(); strings.Contains(ev, "apply rollback") {
		t.Fatalf("a run that changed nothing was taken back: %s", ev)
	}
	if got := h.number(t, "unbound"); got != "3" {
		t.Fatalf("installed number %q", got)
	}
	h.wantBaseline(t, false)
}

// installs makes the fake script's `unbound` run record what it hands to apt, and collects what each
// rollback reads.
func (h *dhost) installs(t *testing.T, record string, rollback error) (read *[]string) {
	read = new([]string)
	path := filepath.Join(h.env.KeepDir, handedName)
	h.runner.onSh = func(mode, _ string, _ io.Writer) error {
		if mode == "unbound" {
			write(t, path, record)
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			t.Errorf("the rollback has no record: %v", err)
		}
		*read = append(*read, string(b))
		return rollback
	}
	return read
}

// A second run that installs only some of the three packages still takes back what the first one
// handed to apt. Mutations: the second run's record alone decides; the versions are not kept when
// the first run ends; a "-" of the second run hides the first run's version.
func TestUpgradeUnboundTakesBackWhatAnUnfinishedRunHandedToApt(t *testing.T) {
	h, fakes := upgradeHost(t)
	h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 8, goodFiles("v8"))
	fakes[unbound1].set(nil)
	read := h.installs(t, "unbound 1.1\nlibunbound8 1.1\ndns-root-data 2\n", errors.New("apt failed"))
	broken := h.runner.onSh
	h.runner.onSh = func(mode, stage string, out io.Writer) error {
		if mode == "unbound" {
			fakes[unbound1].set(except(servfail))
		}
		return broken(mode, stage, out)
	}
	if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err == nil {
		t.Fatal("a broken set passed")
	}
	read = h.installs(t, "unbound 1.2\nlibunbound8 1.2\ndns-root-data -\n", errors.New("apt failed"))
	if err := h.env.DoDebs(context.Background(), KindUnbound, 8, false); err == nil {
		t.Fatal("the second run passed")
	}
	want := "dns-root-data 2\nlibunbound8 1.2\nlibunbound8 1.1\nunbound 1.2\nunbound 1.1\n"
	if len(*read) != 1 || (*read)[0] != want {
		t.Fatalf("the rollback read %q, want %q", *read, want)
	}
}

// A put-back that succeeded has taken back everything the runs handed to apt, so a retry that
// installs nothing has nothing of its own, also when the resolver is still not healthy: the host may
// hold the same revision by its own security update now. Mutations: the retry runs the rollback
// without a record; the versions outlive the put-back.
func TestUpgradeUnboundRetryAfterAPutBackTakesNothingDown(t *testing.T) {
	h, fakes := upgradeHost(t)
	h.runner.onSh = func(mode, _ string, _ io.Writer) error {
		if mode == "unbound" {
			fakes[unbound1].set(except(servfail))
		}
		return nil
	}
	if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err == nil || !strings.Contains(err.Error(), "still not healthy") {
		t.Fatalf("err = %v", err)
	}
	h.wantNothingPutBack(t)
}

// A run killed before apt was asked (waiting for the dpkg lock, say) leaves the record of what the
// resolvers did and nothing that was handed over. Mutation: the retry runs the rollback.
func TestUpgradeUnboundRetryOfARunThatHandedNothingTakesNothingDown(t *testing.T) {
	h, fakes := upgradeHost(t)
	write(t, h.baseline(), `{"Could":[{"Root":true,"Name":true},{"Root":true,"Name":true}]}`)
	fakes[unbound1].set(except(servfail))
	h.wantNothingPutBack(t)
}

// wantNothingPutBack is a retry that installs nothing and finds the resolver not healthy, with
// nothing handed to apt that is still to be taken back.
func (h *dhost) wantNothingPutBack(t *testing.T) {
	t.Helper()
	h.secondRun(func() error { return nil })
	err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if err == nil || !strings.Contains(err.Error(), "nothing was put back") {
		t.Fatalf("err = %v", err)
	}
	if ev := h.runner.seen(); strings.Contains(ev, "apply rollback") {
		t.Fatalf("the host was taken down: %s", ev)
	}
	if got := h.number(t, "unbound"); got != "3" {
		t.Fatalf("installed number %q", got)
	}
	h.wantBaseline(t, true)
}

// A retry that installs nothing after a put-back that failed still takes back what the earlier run
// handed to apt, and tells the script which versions those are. Mutation: the rollback is given a
// record that was never written, and takes every package that differs.
func TestUpgradeUnboundRetryGivesTheRollbackWhatWasHanded(t *testing.T) {
	h, fakes := upgradeHost(t)
	h.installs(t, "unbound 1.1\nlibunbound8 -\ndns-root-data 2\n", errors.New("apt failed"))
	install := h.runner.onSh
	h.runner.onSh = func(mode, stage string, out io.Writer) error {
		if mode == "unbound" {
			fakes[unbound1].set(except(servfail))
		}
		return install(mode, stage, out)
	}
	if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err == nil {
		t.Fatal("a broken set passed")
	}
	var read []string
	h.secondRun(func() error {
		b, err := os.ReadFile(filepath.Join(h.env.KeepDir, handedName))
		if err != nil {
			t.Errorf("the rollback has no record: %v", err)
		}
		read = append(read, string(b))
		fakes[unbound1].set(nil)
		return nil
	})
	h.wantRolledBack(t, h.env.DoDebs(context.Background(), KindUnbound, 7, false))
	want := "dns-root-data 2\nlibunbound8 -\nunbound 1.1\n"
	if len(read) != 1 || read[0] != want {
		t.Fatalf("the rollback read %q, want %q", read, want)
	}
}

// After a put-back that succeeded, a later run that leaves unbound alone must not have it taken back
// at the earlier run's version: that one is the host's own now. The versions are gone from both files
// before the restarts, which a run can be killed in. Mutations: the versions outlive the put-back,
// after a failed install, after an unhealthy resolver, or when the rollback had nothing to install;
// the script's record stays for the next run to fold in.
func TestUpgradeUnboundForgetsWhatAPutBackTookBack(t *testing.T) {
	const first = "unbound 1.1\nlibunbound8 1.1\ndns-root-data 2\n"
	for name, tc := range map[string]struct{ installFails, nothingToDo bool }{
		"the resolver is not healthy":           {},
		"the install fails":                     {installFails: true},
		"the put-back finds nothing to install": {installFails: true, nothingToDo: true},
	} {
		t.Run(name, func(t *testing.T) {
			h, fakes := upgradeHost(t)
			record := filepath.Join(h.env.KeepDir, handedName)
			// An earlier run whose put-back failed: its versions are kept, as they must be.
			if tc.nothingToDo {
				h.installs(t, first, errors.New("apt failed"))
				install := h.runner.onSh
				h.runner.onSh = func(mode, stage string, out io.Writer) error {
					if mode == "unbound" {
						fakes[unbound1].set(except(servfail))
					}
					return install(mode, stage, out)
				}
				_ = h.env.DoDebs(context.Background(), KindUnbound, 7, false)
			}
			putBack := false
			h.runner.onSh = func(mode, _ string, out io.Writer) error {
				fakes[unbound1].set(except(servfail))
				if mode == "unbound" {
					write(t, record, first)
					if tc.installFails {
						return errors.New("exit 1")
					}
					return nil
				}
				putBack = true
				if tc.nothingToDo {
					fmt.Fprintln(out, "ctrlz-install: nothing to install")
				}
				return nil
			}
			h.runner.restart = func(string) error {
				if !putBack {
					return nil
				}
				if _, err := os.Lstat(record); err == nil {
					t.Error("the script's record is still there at the restart after the put-back")
				}
				if b, err := os.ReadFile(h.baseline()); err != nil || strings.Contains(string(b), "Handed") {
					t.Errorf("the baseline at the restart after the put-back: %s %v", b, err)
				}
				return nil
			}
			if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err == nil || !putBack {
				t.Fatalf("err = %v, put back %v", err, putBack)
			}
			h.runner.restart = nil
			read := h.installs(t, "unbound -\nlibunbound8 -\ndns-root-data 3\n", nil)
			_ = h.env.DoDebs(context.Background(), KindUnbound, 7, false)
			want := "dns-root-data 3\nlibunbound8 -\nunbound -\n"
			if len(*read) != 1 || (*read)[0] != want {
				t.Fatalf("the rollback read %q, want %q", *read, want)
			}
		})
	}
}

// A run killed while the script ran leaves only the script's record. Its versions are folded into the
// baseline before the next run removes the file. Mutation: the leftover is removed unread.
func TestUpgradeUnboundReadsTheRecordOfAKilledRun(t *testing.T) {
	h, fakes := upgradeHost(t)
	write(t, h.baseline(), "{}")
	write(t, filepath.Join(h.env.KeepDir, handedName), "unbound 1.1\nlibunbound8 -\ndns-root-data 2\n")
	read := h.installs(t, "unbound 1.2\nlibunbound8 -\ndns-root-data -\n", nil)
	spoil := h.runner.onSh
	h.runner.onSh = func(mode, stage string, out io.Writer) error {
		switch mode {
		case "unbound":
			fakes[unbound1].set(except(servfail))
		case "rollback":
			fakes[unbound1].set(nil)
		}
		return spoil(mode, stage, out)
	}
	// The record left by the killed run holds no ability, so what answers before the install counts.
	h.wantRolledBack(t, h.env.DoDebs(context.Background(), KindUnbound, 7, false))
	want := "dns-root-data 2\nlibunbound8 -\nunbound 1.2\nunbound 1.1\n"
	if len(*read) != 1 || (*read)[0] != want {
		t.Fatalf("the rollback read %q, want %q", *read, want)
	}
}

// A record that keeps failing every run has a way out, and the operator is told it: at the next run
// and when the put-back set is not healthy either. Mutation: either message leaves it out.
func TestUpgradeUnboundSaysHowToDropTheRecord(t *testing.T) {
	h, fakes := upgradeHost(t)
	var said bytes.Buffer
	h.env.Stderr = &said
	h.runner.onSh = func(mode, _ string, _ io.Writer) error {
		if mode == "unbound" {
			fakes[unbound1].set(except(servfail))
		}
		return nil
	}
	hint := "remove " + h.baseline() + " to judge the next run by what runs then"
	err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if err == nil || !strings.Contains(err.Error(), "still not healthy") || strings.Count(said.String(), hint) != 1 {
		t.Fatalf("err = %v, said %q", err, said.String())
	}
	said.Reset()
	h.runner.onSh = func(string, string, io.Writer) error { return errors.New("exit 1") }
	h.runner.noRecord = true
	if err := h.env.DoDebs(context.Background(), KindUnbound, 7, false); err == nil || !strings.Contains(said.String(), hint) {
		t.Fatalf("err = %v, said %q", err, said.String())
	}
}

// A record that does not read is not passed over. Mutation: the run goes on without it.
func TestUpgradeUnboundRefusesARecordThatDoesNotRead(t *testing.T) {
	h, _ := upgradeHost(t)
	write(t, h.baseline(), "{")
	err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if err == nil || !strings.Contains(err.Error(), "does not read") {
		t.Fatalf("err = %v", err)
	}
	if ev := h.runner.seen(); strings.Contains(ev, "apply") || strings.Contains(ev, "restart") {
		t.Fatalf("something ran: %s", ev)
	}
}

// A resolver that refuses for a few seconds before the install is still held to the question.
// Mutations: the tries run without a pause (the clock of the fake host then stands still); only a
// few tries are made.
func TestUpgradeUnboundAsksOverAWhileBeforeGivingAQuestionUp(t *testing.T) {
	h, fakes := upgradeHost(t)
	name, start := h.env.Name, h.now()
	h.env.Name = func(ctx context.Context, addr string) error {
		if h.now().Sub(start) < 5*time.Second {
			return errors.New("SERVFAIL")
		}
		return name(ctx, addr)
	}
	h.newSetBreaks(fakes, onlyNames(servfail), unbound1)
	h.wantRolledBack(t, h.env.DoDebs(context.Background(), KindUnbound, 7, false))
}

// On the way back both resolvers are restarted, whatever the first one does: the agent may have
// moved the free one onto the broken files. Mutation: the put-back stops at the first that is not
// healthy, as the way forward does.
func TestUpgradeUnboundRestartsBothOnTheWayBack(t *testing.T) {
	h, fakes := upgradeHost(t)
	h.runner.onSh = func(mode, _ string, _ io.Writer) error {
		if mode == "unbound" {
			fakes[unbound1].set(onlyNames(servfail))
		}
		return nil
	}
	err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
	if err == nil || !strings.Contains(err.Error(), "still not healthy") {
		t.Fatalf("err = %v", err)
	}
	_, back, _ := strings.Cut(h.runner.seen(), "apply rollback")
	if !strings.Contains(back, "restart ctrlz-unbound-free.service") {
		t.Fatalf("the free resolver was not restarted onto the put-back set: %s", h.runner.seen())
	}
	// The way forward did not touch the free one: a set bad for the identified process stops there.
	forward, _, _ := strings.Cut(h.runner.seen(), "apply rollback")
	if strings.Contains(forward, "restart ctrlz-unbound-free.service") {
		t.Fatalf("the free resolver was moved to a bad set: %s", h.runner.seen())
	}
}

// A line that was cut while the resolver was judged and is back when the outside is walked takes no
// good package back: the unit is restarted and asked again. Mutations: the verdict follows the walk
// with no further question; the question is asked without the restart.
func TestUpgradeUnboundAsksAgainWhenTheLineComesBack(t *testing.T) {
	h, fakes := upgradeHost(t)
	h.newSetBreaks(fakes, onlyNames(servfail), unbound1)
	walked := false
	outside := h.env.Outside
	h.env.Outside = func(ctx context.Context, roots []netip.AddrPort) error {
		walked = true
		return outside(ctx, roots)
	}
	h.runner.restart = func(string) error {
		if walked {
			fakes[unbound1].set(nil)
		}
		return nil
	}
	h.wantKept(t, h.env.DoDebs(context.Background(), KindUnbound, 7, false))
	if n := strings.Count(h.runner.seen(), "restart ctrlz-unbound.service"); n != 2 {
		t.Fatalf("%d restarts of the identified resolver, want the install's and one more: %s", n, h.runner.seen())
	}
}

// A line that is cut again during the second look explains its failure too. Mutation: the second
// look is judged without a walk of its own.
func TestUpgradeUnboundExcusesALineCutDuringTheSecondLook(t *testing.T) {
	h, fakes := upgradeHost(t)
	h.newSetBreaks(fakes, onlyNames(servfail), unbound1)
	walks := 0
	h.env.Outside = func(context.Context, []netip.AddrPort) error {
		if walks++; walks == 1 {
			return nil
		}
		return errors.New("cut")
	}
	h.wantKept(t, h.env.DoDebs(context.Background(), KindUnbound, 7, false))
	if walks != 2 {
		t.Fatalf("%d walks, want one for each look", walks)
	}
}

// A rollback installs a kept set because its name is there, so every file and directory of a new set
// is on disk before the set takes its name, and the name before the host changes. A flush that fails
// ends the run with nothing changed.
func TestUpgradeUnboundPutsTheKeptSetOnDiskBeforeAnythingChanges(t *testing.T) {
	for name, fail := range map[string]string{
		"every flush works":              "",
		"a package does not flush":       "unbound.deb",
		"the directory of names fails":   "unbound",
		"the directory above that fails": "ctrlz-upgrade",
	} {
		t.Run(name, func(t *testing.T) {
			h := newDebsHost(t)
			h.withPreviousNodeCopy(t)
			h.publish(t, signv1.Kind_KIND_UNBOUND, "unbound", 7, goodFiles("v7"))
			final := filepath.Join(h.env.KeepDir, "unbound", "7")
			// before holds what was flushed while the set had not its name yet, after what was flushed
			// once it had; both only until apply-debs.sh runs.
			before, after := map[string]bool{}, map[string]bool{}
			applied := false
			h.runner.onSh = func(string, string, io.Writer) error { applied = true; return nil }
			h.env.Flush = func(p string) error {
				if !applied {
					if _, err := os.Lstat(final); err != nil {
						before[filepath.Base(p)] = true
					} else {
						after[p] = true
					}
				}
				if fail != "" && filepath.Base(p) == fail {
					return errors.New("input/output error")
				}
				return nil
			}
			err := h.env.DoDebs(context.Background(), KindUnbound, 7, false)
			if fail != "" {
				if err == nil || !strings.Contains(err.Error(), "nothing was changed") {
					t.Fatalf("caught: a failed flush that is not an error; err = %v", err)
				}
				if applied || strings.Contains(h.runner.seen(), "restart") {
					t.Fatalf("caught: the host changed after a failed flush: %s", h.runner.seen())
				}
				if got := h.kept(t); len(got) != 0 {
					t.Fatalf("caught: a set left after a failed flush: %v", got)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range []string{"apply-debs.sh", "manifest.json", "debs", "unbound.deb", "libunbound8.deb", "dns-root-data.deb"} {
				if !before[f] {
					t.Errorf("caught: %s was not flushed before the set took its name (flushed: %v)", f, before)
				}
			}
			for _, d := range []string{filepath.Dir(final), h.env.KeepDir, filepath.Dir(h.env.KeepDir)} {
				if !after[d] {
					t.Errorf("caught: %s was not flushed between the rename and the install", d)
				}
			}
		})
	}
}
