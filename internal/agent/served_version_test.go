package agent_test

// The Heartbeat's node_config_version is the version dns runs on, so the hub can tell when
// a new bind address is live and judge it (N-r2-1, N-r2-2).

import (
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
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
