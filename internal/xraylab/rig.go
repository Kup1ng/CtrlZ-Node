//go:build ctrlz_xraylab

package xraylab

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/xrayschema"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xray"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayctl"
	"github.com/Kup1ng/CtrlZ-Node/internal/xrayrun"
)

// ProbeURL is the probe of the lab: the name ends in ".lab", so the exit answers it itself.
const ProbeURL = "http://probe.lab/generate_204"

// LabTiming is the manager's timing for real processes: short enough for a test, long enough that a slow
// runner does not read a process that is still starting as a hang (the greeting waits up to 5 s).
func LabTiming() xray.Timing {
	return xray.Timing{
		Tick: 50 * time.Millisecond, TrialWait: 400 * time.Millisecond, Drain: 2 * time.Second,
		ProbeEvery: 400 * time.Millisecond, HangEvery: time.Second, QuietHour: time.Hour,
		SwitchWait: 6 * time.Second, StartWait: 4 * time.Second, CandidateEvery: 100 * time.Millisecond,
		SocketEvery: 100 * time.Millisecond, ResolveEvery: time.Hour, NoSearch: time.Hour, LocationDown: time.Hour,
	}
}

// Lab is one node's Xray side: the real manager, the real ctrlz-xrayctl logic, a supervisor for the slots and
// the real binary, over a private directory. Methods that wait fail the test through T, so they belong to the
// test's goroutine.
type Lab struct {
	T        testing.TB
	Root     string
	Layout   xrayrun.Layout
	StateDir string
	Bin      string
	Sup      *Supervisor
	Ctl      *xray.SockCtl
	Pub      *Pub
	Alerts   *alert.Memory
	Opts     xray.Options
	Mgr      *xray.Manager
	// Probes are the probe URLs of the NodeConfig that Config sends; with none, ProbeURL.
	Probes []string

	cancel context.CancelFunc
	done   chan struct{}
	ver    uint64
}

// New builds a lab with the pinned release installed and allowed. It skips the test when CTRLZ_XRAY_BIN is
// unset. mod may change the timing.
func New(t testing.TB, mod func(*xray.Timing)) *Lab {
	t.Helper()
	bin := Binary(t)
	root := tempRoot(t)
	layout := xrayrun.Layout{Etc: filepath.Join(root, "etc"), Lib: filepath.Join(root, "lib"), Run: filepath.Join(root, "run")}
	sup := NewSupervisor(t, layout, filepath.Join(root, "work"))
	l := build(t, bin, root, layout, sup, mod)
	l.Sup = sup
	return l
}

// NewHost builds a lab over the host's own paths (xrayrun.DefaultLayout) and units that the caller gives,
// for the test against the real systemd. It writes under /etc/ctrlz and /usr/local/lib/ctrlz, so only a
// throwaway host may run it: scripts/xray-systemd-lab.sh prepares one and refuses a host that looks like a
// node. Lab.Sup is nil, and timing starts from the production values, not the lab's short ones.
func NewHost(t testing.TB, units xray.Units, mod func(*xray.Timing)) *Lab {
	t.Helper()
	return build(t, Binary(t), tempRoot(t), xrayrun.DefaultLayout(), units, func(tm *xray.Timing) {
		*tm = xray.DefaultTiming()
		if mod != nil {
			mod(tm)
		}
	})
}

// tempRoot is the lab's own directory. Not t.TempDir: the unix sockets under it must fit the 108 bytes of
// sun_path, and the name of a test is part of that path there.
func tempRoot(t testing.TB) string {
	t.Helper()
	root, err := os.MkdirTemp("", "xl")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(root) })
	return root
}

func build(t testing.TB, bin, root string, layout xrayrun.Layout, units xray.Units, mod func(*xray.Timing)) *Lab {
	t.Helper()
	l := &Lab{T: t, Root: root, Layout: layout, Bin: bin, Pub: &Pub{}, Alerts: &alert.Memory{}}
	l.StateDir = filepath.Join(root, "state")
	// What tmpfiles makes on a node: the slots' run directories, which the manager never creates.
	for _, d := range []string{filepath.Join(l.Layout.Etc, "versions"), l.Layout.APIDir("a"), l.Layout.APIDir("b"),
		filepath.Join(root, "ctlwork"), filepath.Join(root, "work")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	l.InstallCopy(Release)
	l.Allow(Release)

	ln, err := net.Listen("unix", filepath.Join(root, "ctl.sock"))
	if err != nil {
		t.Fatalf("a unix socket cannot be made here: %v", err)
	}
	srv := &xrayctl.Server{Layout: l.Layout, Runner: xrayctl.ExecRunner{Dir: filepath.Join(root, "ctlwork")}}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	l.Ctl = &xray.SockCtl{Path: filepath.Join(root, "ctl.sock")}

	tm := LabTiming()
	if mod != nil {
		mod(&tm)
	}
	l.Opts = xray.Options{
		Layout: l.Layout, StateDir: l.StateDir, Ctl: l.Ctl, Units: units, Prober: xray.SocksProber{Timeout: 4 * time.Second},
		Guard: newGuard(), Faults: agent.NewFaults(), Publish: l.Pub.Publish, Alert: l.Alerts,
		Sockets: zeroSockets{}, AllowNoSockets: true,
		BootID: func() string { return "lab-boot" },
		// A lab "release" is a copy or a wrapper of the pinned binary, so it takes the allow list of the pinned one.
		Tables: func(string) (xrayschema.Table, error) { return xrayschema.For(Release) },
		Timing: tm,
	}
	l.Mgr = xray.New(l.Opts)
	return l
}

// Start runs the manager. It is stopped with the test, and the slots are left to the supervisor's cleanup.
func (l *Lab) Start() {
	ctx, cancel := context.WithCancel(context.Background())
	l.cancel = cancel
	l.done = make(chan struct{})
	go func() { defer close(l.done); l.Mgr.Run(ctx) }()
	l.T.Cleanup(l.Stop)
}

// Stop ends the manager and leaves the slots running, as the stop of the agent does.
func (l *Lab) Stop() {
	if l.cancel != nil {
		l.cancel()
		<-l.done
		l.cancel = nil
	}
}

// Configure changes the manager's options before Start: the node addresses that `direct` refuses and the
// resolver that Xray asks, which most tests leave alone.
func (l *Lab) Configure(f func(*xray.Options)) {
	l.T.Helper()
	if l.cancel != nil {
		l.T.Fatal("xraylab: Configure after Start")
	}
	f(&l.Opts)
	l.Mgr = xray.New(l.Opts)
}

// Restart plays a restart of the agent: a new manager over the same files while the slots keep running.
func (l *Lab) Restart() {
	l.Stop()
	l.Mgr = xray.New(l.Opts)
	l.Start()
}

// InstallCopy installs a copy of the pinned binary as a release.
func (l *Lab) InstallCopy(version string) {
	l.T.Helper()
	if err := copyFile(l.Layout.Binary(version), l.Bin, 0o755); err != nil {
		l.T.Fatal(err)
	}
}

// InstallScript installs a shell script as the binary of a release, for a release that refuses or dies.
func (l *Lab) InstallScript(version, body string) {
	l.T.Helper()
	p := l.Layout.Binary(version)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		l.T.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		l.T.Fatal(err)
	}
}

// Allow writes xray.allow.
func (l *Lab) Allow(versions ...string) {
	l.T.Helper()
	if err := os.WriteFile(l.Layout.Allow(), []byte(strings.Join(versions, "\n")+"\n"), 0o644); err != nil {
		l.T.Fatal(err)
	}
}

// Candidate writes xray.candidate the way the upgrade command does: "<version> <run id>".
func (l *Lab) Candidate(version, run string) {
	l.T.Helper()
	if err := os.WriteFile(l.Layout.Candidate(), []byte(version+" "+run+"\n"), 0o644); err != nil {
		l.T.Fatal(err)
	}
}

// ID is the 16-byte config id of n.
func ID(n byte) []byte { return bytes.Repeat([]byte{n}, 16) }

// XC is an enabled config of location loc and priority prio.
func XC(n byte, loc, prio uint32, frag string) *hubv1.XrayConfig {
	return &hubv1.XrayConfig{Id: ID(n), Location: loc, Tag: fmt.Sprintf("c%d", n), Priority: prio, Enabled: true,
		FragmentJson: []byte(frag)}
}

// Config sends a NodeConfig that holds exactly these configs.
func (l *Lab) Config(cs ...*hubv1.XrayConfig) {
	l.ver++
	probes := l.Probes
	if len(probes) == 0 {
		probes = []string{ProbeURL}
	}
	l.Mgr.Config(&hubv1.NodeConfig{Version: l.ver, XrayConfigs: cs, ProbeUrls: probes})
}

// Eventually polls f until it holds, for up to 60 s.
func (l *Lab) Eventually(what string, f func() bool) {
	l.T.Helper()
	deadline := time.Now().Add(60 * time.Second)
	for time.Now().Before(deadline) {
		if f() {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	l.T.Fatalf("timed out waiting for: %s\n%s", what, l.Diag())
}

// Diag is what a failed wait prints: the heartbeat's view of the configs and the output of both slots.
func (l *Lab) Diag() string {
	var b strings.Builder
	hb := l.Heartbeat()
	fmt.Fprintf(&b, "xray version %q\n", hb.GetXrayVersion())
	for _, c := range hb.GetXrayConfigs() {
		fmt.Fprintf(&b, "config %x state %v healthy %v error %q\n", c.GetId()[:2], c.GetState(), c.GetHealthy(), c.GetError())
	}
	if u := hb.GetXrayUpgrade(); u != nil {
		fmt.Fprintf(&b, "upgrade version %q ok %v blocked %v fetched %q\n", u.GetVersion(), u.GetOk(), u.GetBlocked(), u.GetFetched())
	}
	if l.Sup == nil {
		return b.String() // the units are the host's: the test prints what systemd says of them
	}
	for _, s := range []string{"a", "b"} {
		fmt.Fprintf(&b, "slot %s: active %v pid %d starts %d restarts %d output %q\n", s, l.Sup.Active(s), l.Sup.PID(s),
			l.Sup.Starts(s), l.Sup.Restarts(s), l.Sup.Output(s))
	}
	return b.String()
}

// Heartbeat is the Xray part of the next Heartbeat.
func (l *Lab) Heartbeat() *hubv1.Heartbeat {
	hb := &hubv1.Heartbeat{}
	l.Mgr.Heartbeat(hb)
	return hb
}

// CfgState is how the heartbeat shows one config.
type CfgState struct {
	Kind    hubv1.XrayConfigStateKind
	Err     string
	Sha     string
	Healthy bool
}

// SHA is the hex SHA-256 of a fragment, which is what the heartbeat names a config's fragment by.
func SHA(frag string) string {
	s := sha256.Sum256([]byte(frag))
	return hex.EncodeToString(s[:])
}

// State reads config n from the heartbeat.
func (l *Lab) State(n byte) (CfgState, bool) {
	for _, c := range l.Heartbeat().GetXrayConfigs() {
		if bytes.Equal(c.GetId(), ID(n)) {
			return CfgState{Kind: c.GetState(), Err: c.GetError(), Sha: hex.EncodeToString(c.GetFragmentSha256()), Healthy: c.GetHealthy()}, true
		}
	}
	return CfgState{}, false
}

// WaitState waits until config n shows this state, with the fragment frag when frag is not empty.
func (l *Lab) WaitState(n byte, kind hubv1.XrayConfigStateKind, frag string) {
	l.T.Helper()
	l.Eventually(fmt.Sprintf("config %d in state %v", n, kind), func() bool {
		s, ok := l.State(n)
		return ok && s.Kind == kind && (frag == "" || s.Sha == SHA(frag))
	})
}

// WaitApplied waits until config n is applied with the fragment frag.
func (l *Lab) WaitApplied(n byte, frag string) {
	l.T.Helper()
	l.WaitState(n, hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_APPLIED, frag)
}

// WaitHealthy waits until the list that dns reads holds config n as healthy.
func (l *Lab) WaitHealthy(n byte) {
	l.T.Helper()
	l.Eventually(fmt.Sprintf("config %d healthy in the locations list", n), func() bool {
		_, healthy, ok := l.Pub.Socks(n)
		return ok && healthy
	})
}

// Socks is the SOCKS address the list names for config n.
func (l *Lab) Socks(n byte) string {
	l.T.Helper()
	a, _, ok := l.Pub.Socks(n)
	if !ok {
		l.T.Fatalf("config %d is not in the locations list", n)
	}
	return a
}

// Reach makes the probe of the manager through a config's SOCKS inbound for the name marker.lab, which the
// exit answers itself and records. It reports whether the exit answered 204 through the whole path.
func Reach(socks, marker string) bool {
	_, ok := xray.SocksProber{Timeout: 4 * time.Second}.Probe(context.Background(), socks, []string{"http://" + marker + ".lab/"})
	return ok
}

// Dialable tells whether something listens at addr.
func Dialable(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// GoodFile is the path of config n's last good fragment in the manager's state directory.
func (l *Lab) GoodFile(n byte) string {
	return filepath.Join(l.StateDir, "good", hex.EncodeToString(ID(n))+".json")
}

// SlotJSON is the text of a slot's file.
func (l *Lab) SlotJSON(slot string) string {
	b, _ := os.ReadFile(l.Layout.SlotJSON(slot))
	return string(b)
}

// Pub keeps what the manager publishes to dns.
type Pub struct {
	mu   sync.Mutex
	last *sock.Locations
	hook func(*sock.Msg)
}

// OnPublish sets a function that sees every message, in the manager's goroutine. Set it before Start.
func (p *Pub) OnPublish(f func(*sock.Msg)) {
	p.mu.Lock()
	p.hook = f
	p.mu.Unlock()
}

// Publish is Options.Publish.
func (p *Pub) Publish(m *sock.Msg) error {
	if err := sock.Check(m); err != nil {
		return err
	}
	p.mu.Lock()
	p.last = m.Locations
	hook := p.hook
	p.mu.Unlock()
	if hook != nil {
		hook(m)
	}
	return nil
}

// Last is the newest list, or nil before the first.
func (p *Pub) Last() *sock.Locations {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.last
}

// Socks finds config n in the newest list.
func (p *Pub) Socks(n byte) (addr string, healthy, ok bool) {
	l := p.Last()
	if l == nil {
		return "", false, false
	}
	for _, c := range l.Configs {
		if bytes.Equal(c.ID, ID(n)) {
			return c.Socks, c.Healthy, true
		}
	}
	return "", false, false
}

// guard is an nftables guard that is always in place: the table is outside this lab (no root, no nft).
type guard struct{ ch chan bool }

func newGuard() *guard { return &guard{ch: make(chan bool, 1)} }

func (g *guard) Check() bool          { return true }
func (g *guard) Changed() <-chan bool { return g.ch }

// zeroSockets is the socket count with nothing to count: the kernel dump of 5.5 rule 2 needs the uid of the
// slots and has its own tests (sockdiag_linux_test.go). Options.AllowNoSockets lets the manager run on it.
type zeroSockets struct{}

func (zeroSockets) Count(context.Context) (xray.SockCounts, error) {
	return xray.SockCounts{Silent: map[string]int{}, Open: map[string]int{}}, nil
}
