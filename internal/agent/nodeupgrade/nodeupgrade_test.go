package nodeupgrade

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

type rig struct {
	t     *testing.T
	p     *Part
	dir   string
	now   time.Time
	ready map[uint64]bool
}

func newRig(t *testing.T) *rig {
	t.Helper()
	d := t.TempDir()
	r := &rig{t: t, dir: d, now: time.Unix(1_800_000_000, 0), ready: map[uint64]bool{}}
	for _, s := range []string{"upgrade", "keep", "versions"} {
		if err := os.Mkdir(filepath.Join(d, s), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	r.p = New(Config{
		RequestDir: filepath.Join(d, "upgrade"),
		ResultFile: filepath.Join(d, "keep", "result.json"),
		Versions:   filepath.Join(d, "versions"),
		Ready:      func(v uint64) bool { return r.ready[v] },
		Now:        func() time.Time { return r.now },
	})
	return r
}

func (r *rig) version(name string, v string) {
	r.t.Helper()
	if err := os.WriteFile(filepath.Join(r.dir, "versions", name), []byte(v+"\n"), 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) result(res result) {
	r.t.Helper()
	b, _ := json.Marshal(res)
	if err := os.WriteFile(filepath.Join(r.dir, "keep", "result.json"), b, 0o644); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) target(v uint64) {
	r.p.Config(&hubv1.NodeConfig{NodeTargetVersion: v})
}

func (r *rig) Request() (string, bool) {
	b, err := os.ReadFile(filepath.Join(r.dir, "upgrade", "request"))
	if err != nil {
		return "", false
	}
	return string(b), true
}

func (r *rig) consume() { _ = os.Remove(filepath.Join(r.dir, "upgrade", "request")) }

func (r *rig) report() *hubv1.NodeUpgrade {
	hb := &hubv1.Heartbeat{}
	r.p.Heartbeat(hb)
	return hb.NodeUpgrade
}

// The words of the unit's errors that matter here. internal/upgrade pins them to its own constants.
const (
	wErrUnitFailed   = "unit_failed"
	wErrSOA          = "soa"
	wErrVerify       = "verify"
	wErrFailedBefore = "failed_before"
	wErrRateLimit    = "rate_limit"
	wErrNoBundle     = "no_bundle"
)

func TestRequestWrittenOnlyWhenEverythingHolds(t *testing.T) {
	r := newRig(t)
	r.version("node", "22")
	r.ready[23] = true

	r.p.Step() // before the first NodeConfig the target is unknown
	if _, ok := r.Request(); ok {
		t.Fatal("a request before the target was known")
	}
	r.target(0)
	r.p.Step()
	if _, ok := r.Request(); ok {
		t.Fatal("a request for no target")
	}
	r.target(23)
	r.ready[23] = false
	r.p.Step()
	if _, ok := r.Request(); ok {
		t.Fatal("a request for a bundle that is not ready")
	}
	r.ready[23] = true
	r.target(22)
	r.ready[22] = true
	r.p.Step()
	if _, ok := r.Request(); ok {
		t.Fatal("a request for the version that runs")
	}
	r.target(21)
	r.ready[21] = true
	r.p.Step()
	if _, ok := r.Request(); ok {
		t.Fatal("a request below the running version")
	}

	r.target(23)
	r.p.Step()
	got, ok := r.Request()
	if !ok || got != "node 23\n" {
		t.Fatalf("request %q %v", got, ok)
	}
	fi, _ := os.Stat(filepath.Join(r.dir, "upgrade", "request"))
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("request mode %v", fi.Mode().Perm())
	}
	if ents, _ := os.ReadDir(filepath.Join(r.dir, "upgrade")); len(ents) != 1 {
		t.Errorf("the request directory holds %d entries, want the request alone", len(ents))
	}
}

// The running version, not the floor, decides: after a rollback the floor is above what runs, and
// the target between them is a real upgrade.
func TestRunningVersionDecidesNotTheFloor(t *testing.T) {
	r := newRig(t)
	r.version("node", "24")
	r.version("node.running", "22")
	r.ready[23] = true
	r.target(23)
	r.p.Step()
	if got, _ := r.Request(); got != "node 23\n" {
		t.Fatalf("request %q", got)
	}
	r2 := newRig(t)
	r2.version("node", "22") // a host from before node.running: the floor is what runs
	r2.ready[22] = true
	r2.target(22)
	r2.p.Step()
	if _, ok := r2.Request(); ok {
		t.Fatal("asked for the version that runs")
	}
}

func TestNoSecondRequestWhileOneIsPending(t *testing.T) {
	r := newRig(t)
	r.version("node", "22")
	r.ready[23] = true
	r.target(23)
	r.p.Step()
	if err := os.WriteFile(filepath.Join(r.dir, "upgrade", "request"), []byte("node 23\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mt, _ := os.Stat(filepath.Join(r.dir, "upgrade", "request"))
	r.now = r.now.Add(time.Hour)
	r.p.Step()
	mt2, _ := os.Stat(filepath.Join(r.dir, "upgrade", "request"))
	if !mt.ModTime().Equal(mt2.ModTime()) {
		t.Fatal("the pending request was rewritten")
	}
}

func TestAnsweredBadlyIsNotAskedAgainUntilTheTargetIsCleared(t *testing.T) {
	for _, st := range []struct{ state, word string }{
		{StateRolledBack, wErrUnitFailed},
		{StateFailed, wErrSOA},
		{StateRefused, wErrVerify},
		{StateRefused, wErrFailedBefore},
	} {
		t.Run(st.state+"/"+st.word, func(t *testing.T) {
			r := newRig(t)
			r.version("node", "22")
			r.ready[23] = true
			r.target(23)
			r.p.Step()
			r.consume()
			r.result(result{Target: 23, State: st.state, Error: st.word, At: r.now.Unix()})
			r.now = r.now.Add(48 * time.Hour)
			r.p.Step()
			if _, ok := r.Request(); ok {
				t.Fatal("asked again for a version that ended badly")
			}
			// a restart of the agent does not forget it either: a fresh part reads the same file
			r2 := newRig(t)
			r2.dir = r.dir
			r2.p = New(Config{RequestDir: r.p.cfg.RequestDir, ResultFile: r.p.cfg.ResultFile, Versions: r.p.cfg.Versions, Ready: r.p.cfg.Ready, Now: r.p.cfg.Now})
			r2.target(23)
			r2.p.Step()
			if _, ok := r.Request(); ok {
				t.Fatal("a restarted agent asked again")
			}
			// the admin clears the target and sets it again
			r.target(0)
			r.p.Step()
			r.target(23)
			r.p.Step()
			if got, _ := r.Request(); got != "node 23\n" {
				t.Fatalf("after a clear the version is asked for once more, got %q", got)
			}
		})
	}
}

// A refusal that says nothing about the version (too many starts, a bundle not found) is retried after a
// pause, so a host that was busy upgrades without an admin's help.
func TestTransientRefusalIsRetriedAfterAPause(t *testing.T) {
	for _, w := range []string{wErrRateLimit, wErrNoBundle} {
		r := newRig(t)
		r.version("node", "22")
		r.ready[23] = true
		r.target(23)
		r.result(result{Target: 23, State: StateRefused, Error: w, At: r.now.Unix()})
		r.p.Step()
		if _, ok := r.Request(); ok {
			t.Fatalf("%s: asked again at once", w)
		}
		r.now = r.now.Add(askAgainAfter + time.Second)
		r.p.Step()
		if got, _ := r.Request(); got != "node 23\n" {
			t.Fatalf("%s: not retried after the pause, got %q", w, got)
		}
	}
}

func TestResultOfAnotherTargetDoesNotBlock(t *testing.T) {
	r := newRig(t)
	r.version("node", "22")
	r.ready[24] = true
	r.target(24)
	r.result(result{Target: 23, State: StateRolledBack, Error: wErrUnitFailed, At: r.now.Unix()})
	r.p.Step()
	if got, _ := r.Request(); got != "node 24\n" {
		t.Fatalf("request %q", got)
	}
}

func TestRunningUnitIsLeftAloneThenCalledLost(t *testing.T) {
	r := newRig(t)
	r.version("node", "22")
	r.ready[23] = true
	r.target(23)
	r.result(result{Target: 23, State: StateRunning, At: r.now.Unix()})
	r.p.Step()
	if _, ok := r.Request(); ok {
		t.Fatal("asked while the unit was working")
	}
	if got := r.report(); got.State != hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED || got.Target != 23 {
		t.Fatalf("report %v", got)
	}
	r.now = r.now.Add(unitLostAfter + time.Minute)
	got := r.report()
	if got.State != hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED || got.Error != WordUnitLost {
		t.Fatalf("a run that never ended is reported %v", got)
	}
	// and the version may be asked for again, since nothing is working on it
	r.p.Step()
	if got, _ := r.Request(); got != "node 23\n" {
		t.Fatalf("request after a lost run %q", got)
	}
}

func TestReports(t *testing.T) {
	type c struct {
		name   string
		setup  func(r *rig)
		target uint64
		state  hubv1.NodeUpgradeState
		err    string
	}
	S := hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE
	_ = S
	cases := []c{
		{"no target", func(r *rig) {}, 0, hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE, ""},
		{"target, nothing yet", func(r *rig) {}, 23, hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE, ""},
		{"request pending", func(r *rig) {
			_ = os.WriteFile(filepath.Join(r.dir, "upgrade", "request"), []byte("node 23\n"), 0o600)
		}, 23, hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED, ""},
		{"ok", func(r *rig) {
			r.result(result{Target: 23, State: StateOK, At: r.now.Unix()})
		}, 23, hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_OK, ""},
		{"running version reached the target", func(r *rig) { r.version("node.running", "23") }, 23, hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_OK, ""},
		{"rolled back", func(r *rig) {
			r.result(result{Target: 23, State: StateRolledBack, Error: wErrUnitFailed, At: r.now.Unix()})
		}, 23, hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_ROLLED_BACK, wErrUnitFailed},
		{"failed", func(r *rig) {
			r.result(result{Target: 23, State: StateFailed, Error: wErrSOA, At: r.now.Unix()})
		}, 23, hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, wErrSOA},
		{"refused", func(r *rig) {
			r.result(result{Target: 23, State: StateRefused, Error: wErrVerify, At: r.now.Unix()})
		}, 23, hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REFUSED, wErrVerify},
		{"result of another target", func(r *rig) {
			r.result(result{Target: 22, State: StateFailed, Error: wErrSOA, At: r.now.Unix()})
		}, 23, hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE, ""},
		{"an error with control bytes and length", func(r *rig) {
			r.result(result{Target: 23, State: StateFailed, Error: "a\x01b\n" + strings.Repeat("x", 200), At: r.now.Unix()})
		}, 23, hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_FAILED, "ab" + strings.Repeat("x", MaxError-2),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			r.version("node", "22")
			c.setup(r)
			r.target(c.target)
			got := r.report()
			if got.State != c.state || got.Error != c.err {
				t.Fatalf("report %v, want state %v error %q", got, c.state, c.err)
			}
			if c.state != hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE && got.Target != c.target {
				t.Fatalf("target %d", got.Target)
			}
		})
	}
}

// A result.json that is not a plain small file the unit wrote is no result: a link, a big file, an unknown
// state, garbage. The agent reports nothing and asks as if there were none.
func TestBadResultFilesAreIgnored(t *testing.T) {
	for name, mk := range map[string]func(r *rig){
		"garbage": func(r *rig) { _ = os.WriteFile(r.p.cfg.ResultFile, []byte("not json"), 0o644) },
		"unknown state": func(r *rig) {
			_ = os.WriteFile(r.p.cfg.ResultFile, []byte(`{"target":23,"state":"great","at":1}`), 0o644)
		},
		"huge": func(r *rig) {
			_ = os.WriteFile(r.p.cfg.ResultFile, []byte(`{"target":23,"state":"failed","error":"`+strings.Repeat("a", 10000)+`"}`), 0o644)
		},
		"a directory": func(r *rig) { _ = os.Mkdir(r.p.cfg.ResultFile, 0o755) },
		"a link": func(r *rig) {
			other := filepath.Join(r.dir, "other.json")
			_ = os.WriteFile(other, []byte(`{"target":23,"state":"failed","error":"soa","at":1}`), 0o644)
			if err := os.Symlink(other, r.p.cfg.ResultFile); err != nil {
				t.Skip("no symlinks here")
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			r.version("node", "22")
			r.ready[23] = true
			mk(r)
			r.target(23)
			if got := r.report(); got.State != hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_IDLE {
				t.Fatalf("report %v", got)
			}
			r.p.Step()
			if got, _ := r.Request(); got != "node 23\n" {
				t.Fatalf("request %q", got)
			}
		})
	}
}

// The request directory is the agent's own, and the unit removes it when it finds a link in its place (the
// path unit would follow the link for ever): the part makes it again, 0700, and writes the request there.
func TestMissingRequestDirectoryIsMadeAgain(t *testing.T) {
	r := newRig(t)
	r.version("node", "22")
	r.ready[23] = true
	dir := filepath.Join(r.dir, "again")
	r.p.cfg.RequestDir = dir
	r.target(23)
	r.p.Step()
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() || (runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700) {
		t.Fatalf("the request directory: %v %v", fi, err)
	}
	if b, err := os.ReadFile(filepath.Join(dir, "request")); err != nil || string(b) != "node 23\n" {
		t.Fatalf("request %q %v", b, err)
	}
}

// A failure to write is a quiet retry, and leaves no temporary file.
func TestWriteFailureIsQuietAndLeavesNoTemp(t *testing.T) {
	r := newRig(t)
	r.version("node", "22")
	r.ready[23] = true
	// The directory cannot be made: a file stands where it should be.
	blocker := filepath.Join(r.dir, "blocked")
	if err := os.WriteFile(blocker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	r.p.cfg.RequestDir = filepath.Join(blocker, "upgrade")
	r.target(23)
	r.p.Step()
	if got := r.report(); got.State == hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED {
		t.Fatalf("reported a request that was never written: %v", got)
	}
}
