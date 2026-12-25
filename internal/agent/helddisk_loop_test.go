package agent_test

import (
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/spooler"
)

// The host tick of the running agent asks for the room and restarts dns. The tests of
// helddisk_internal_test.go call the check themselves, so only this one fails when the system
// loop no longer does (NUNITS-C3-2). Mutation caught: the call of freeHeldSpace removed.
func TestTheHostTickRestartsDNSForAShortRunDirectory(t *testing.T) {
	l := systemLab(t)
	l.cfg.HostEvery = 30 * time.Millisecond
	l.cfg.RunRoom = func() (spooler.Room, error) {
		return spooler.Room{Free: 0, Total: 1 << 30, FreeFiles: 1000, Files: 1000}, nil
	}
	l.start()
	eventually(t, "the alert and the restart for a full /run", func() bool {
		return l.alerts.Count(alert.RunShort) > 0 && strings.Contains(lines(l), "systemctl restart ctrlz-dns.service")
	})
}
