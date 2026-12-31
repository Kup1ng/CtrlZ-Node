package agent_test

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// The join of two lanes that each add to the Heartbeat: the spool numbers (P5 B1) are
// filled before the parts, and the fault set (D83b) is written last. One Heartbeat must
// carry both and pass the hub's door, or the hub would refuse it whole and judge the node
// silent, which is the failure the fault was added to avoid.
func TestHeartbeatCarriesTheFreeBindFaultAndTheSpoolNumbers(t *testing.T) {
	free := netip.MustParseAddr("10.0.0.6")
	l := newLab(t, func(l *lab) { l.cfg.Conf.FreeBindIP, l.cfg.Conf.FreeAdvertisedIP = free, free })
	logDir := filepath.Join(l.cfg.Root, "spool", "log")
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		id := uint64(800 + i)
		b := &telemetryv1.LogBatch{BatchId: id, Count: uint32(10 + i), EphemeralPub: bytes.Repeat([]byte{7}, 32), Sealed: bytes.Repeat([]byte{9}, 200)}
		data, _ := proto.Marshal(b)
		name := fmt.Sprintf("%013d-%016x-%d.lb", time.Now().Add(-time.Duration(3-i)*time.Minute).UnixMilli(), id, 10+i)
		if err := os.WriteFile(filepath.Join(logDir, name), data, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	l.cfg.Conf.SpoolMaxBytes = 600
	l.start()
	l.attachDNS()
	s := l.session()
	l.dnsCl.Send(&sock.Msg{Type: sock.TypeStats, Stats: &sock.Stats{QPS: 1, FreeBindFailed: true, ActivityDropped: 3}})
	eventually(t, "one Heartbeat with the fault and the spool numbers", func() bool {
		hb := lastHB(s)
		return hb != nil && hasFreeFault(hb) && hb.SpoolDroppedRows == 10
	})
	if err := wire.ValidateHeartbeat(lastHB(s)); err != nil {
		t.Fatal(err)
	}
}
