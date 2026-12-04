package agent_test

// The Heartbeat's node_config_version is the version dns runs on, so the hub can tell when
// a new bind address is live and judge it (N-r2-1, N-r2-2).

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
)

// A clear that arrives while the dns restart is owed is dropped, the Heartbeat keeps saying
// the old version until the restart is made, and the verdict the hub says after seeing the
// new version lifts the hold without any other help.
func TestTheHeartbeatReportsTheVersionDNSRunsOn(t *testing.T) {
	var failing atomic.Bool
	failing.Store(true)
	l := systemLab(t)
	l.cfg.HostEvery = 100 * time.Millisecond
	base := l.runner.Reply
	l.runner.Reply = func(c fake.Call) ([]byte, error) {
		if c.Name == "systemctl" && len(c.Args) >= 2 && c.Args[0] == "restart" && strings.HasPrefix(c.Args[1], "ctrlz-dns") && failing.Load() {
			return nil, errors.New("polkit rule not loaded")
		}
		if base != nil {
			return base(c)
		}
		return nil, nil
	}
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())

	c1 := freeNodeConfig(1, 7)
	_ = s.Send(configMsg(c1))
	l.waitConfigVersion(1)
	l.waitHeld("held with a third address and nothing stored", true)

	// The restart keeps failing: the config is applied but dns does not run on it, and the
	// Heartbeat must not claim it does.
	time.Sleep(400 * time.Millisecond)
	if v := lastHB(s).NodeConfigVersion; v != 0 {
		t.Fatalf("the Heartbeat reported version %d while dns had not been restarted onto it", v)
	}
	// The hub's clear arrives now, with the restart owed: it is dropped.
	_ = s.Send(roleMsg(false, c1))
	time.Sleep(300 * time.Millisecond)
	if h, _ := l.heldAtDNS(); !h {
		t.Fatal("a clear lifted the hold while the dns restart was owed")
	}

	// The restart succeeds: the Heartbeat now reports the version, which is the hub's cue.
	failing.Store(false)
	eventually(t, "the Heartbeat reports the version dns runs on", func() bool { return lastHB(s).NodeConfigVersion == 1 })

	// The hub says its verdict again, and nothing else is needed to lift the hold.
	l.sendClear(s, c1, "the clear after the restart")
}

// A node that starts with an owed restart on disk reports 0 until the restart is made:
// dns may still run on any older bind address, and the stored version says nothing about
// it (7.9a, N4-r1-3). Reporting the stored version would let the hub's rounds end on a
// bind address dns does not serve.
func TestAnAgentThatStartsWithAnOwedRestartReportsVersionZero(t *testing.T) {
	var failing atomic.Bool
	failing.Store(true)
	l := systemLab(t)
	l.cfg.HostEvery = 50 * time.Millisecond
	base := l.runner.Reply
	l.runner.Reply = func(c fake.Call) ([]byte, error) {
		if c.Name == "systemctl" && len(c.Args) >= 2 && c.Args[0] == "restart" && strings.HasPrefix(c.Args[1], "ctrlz-dns") && failing.Load() {
			return nil, errors.New("polkit rule not loaded")
		}
		if base != nil {
			return base(c)
		}
		return nil, nil
	}
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(configMsg(freeNodeConfig(3, 7)))
	l.waitConfigVersion(3)
	eventually(t, "the failed restart", func() bool { return l.alerts.Count(alert.DNSRestartFailed) >= 1 })

	l.restart() // the restart is still owed on disk
	s2 := l.session()
	eventually(t, "a Heartbeat of the new run", func() bool { return countHB(s2) >= 2 })
	if v := lastHB(s2).NodeConfigVersion; v != 0 {
		t.Fatalf("a node that started with a restart owed reported version %d, want 0", v)
	}
	failing.Store(false)
	eventually(t, "the version once the restart is made", func() bool { return lastHB(s2).NodeConfigVersion == 3 })
}

// N4-r1-7: a restart of dns that ends while a newer NodeConfig is being applied must not
// delete the owed marker that config wrote. The config's marker is on disk and its owed flag
// is not yet set (its store is slow); if the restart's end removed the marker, a crash
// before the next restart would let the next run take the stored config for the one dns
// runs on, and report its version.
func TestARestartThatEndsDuringAnApplyKeepsTheMarkerOfThatApply(t *testing.T) {
	l := systemLab(t)
	l.cfg.HostEvery = 30 * time.Millisecond
	inRestart := make(chan struct{}, 4)
	endRestart := make(chan struct{})
	var first atomic.Bool
	base := l.runner.Reply
	l.runner.Reply = func(c fake.Call) ([]byte, error) {
		if c.Name == "systemctl" && len(c.Args) >= 2 && c.Args[0] == "restart" && strings.HasPrefix(c.Args[1], "ctrlz-dns") && first.CompareAndSwap(false, true) {
			inRestart <- struct{}{}
			<-endRestart
		}
		if base != nil {
			return base(c)
		}
		return nil, nil
	}
	var armed atomic.Bool
	saving := make(chan struct{}, 4)
	proceed := make(chan struct{})
	l.cfg.FSHook = func(path string, s fsx.Step) error {
		if armed.Load() && s == fsx.StepCreate && filepath.Base(path) == "current" && filepath.Base(filepath.Dir(path)) == "config" {
			saving <- struct{}{}
			<-proceed
		}
		return nil
	}
	t.Cleanup(func() {
		select {
		case <-endRestart:
		default:
			close(endRestart)
		}
		select {
		case <-proceed:
		default:
			close(proceed)
		}
	})
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	armed.Store(false)
	_ = s.Send(configMsg(freeNodeConfig(1, 7)))
	select {
	case <-inRestart:
	case <-time.After(10 * time.Second):
		t.Fatal("dns was not restarted for the first config")
	}
	// A second config with a new bind is being stored while the restart is still running.
	c2 := freeNodeConfig(2, 7)
	c2.DnsBindIp = []byte{10, 0, 0, 6}
	armed.Store(true)
	_ = s.Send(configMsg(c2))
	select {
	case <-saving:
	case <-time.After(10 * time.Second):
		t.Fatal("the second config was not being stored")
	}
	marker := filepath.Join(l.cfg.Root, "config", "dns-restart.owed")
	close(endRestart) // the restart for the first config ends now
	time.Sleep(300 * time.Millisecond)
	if _, err := os.Stat(marker); err != nil {
		t.Fatalf("the restart that ended during the apply removed the marker of the config being applied: %v", err)
	}
	close(proceed)
	l.waitConfigVersion(2)
}
