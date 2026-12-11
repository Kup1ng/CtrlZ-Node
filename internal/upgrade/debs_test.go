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
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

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
	if err := h.env.waitHealthy(context.Background(), "ctrlz-unbound.service", "127.0.0.10:5300"); err == nil {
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
	if _, err := os.Stat(h.env.KeepDir); err == nil {
		t.Error("the os upgrade kept a set")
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

// probeDNS takes the answer of a resolver to its query, and nothing else.
func TestProbeDNS(t *testing.T) {
	serve := func(t *testing.T, reply func(q []byte) []byte) string {
		t.Helper()
		pc, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Skipf("no loopback: %v", err)
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			buf := make([]byte, 512)
			for {
				n, a, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				if r := reply(buf[:n]); r != nil {
					_, _ = pc.WriteTo(r, a)
				}
			}
		}()
		return pc.LocalAddr().String()
	}
	answer := func(q []byte) []byte { r := append([]byte(nil), q...); r[2] |= 0x80; return r }
	wrongID := func(q []byte) []byte { r := answer(q); r[0] ^= 0xff; return r }
	notReply := func(q []byte) []byte { return append([]byte(nil), q...) }

	if err := probeDNS(context.Background(), serve(t, answer)); err != nil {
		t.Errorf("an answer was refused: %v", err)
	}
	for name, f := range map[string]func([]byte) []byte{"another id": wrongID, "a query echoed": notReply} {
		if err := probeDNS(context.Background(), serve(t, f)); err == nil {
			t.Errorf("%s was taken for an answer", name)
		}
	}
}
