package agent_test

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// The agent opens the analytics spool under its root, sends what dns wrote, deletes a file on
// a durable Ack, and tells the hub the size of the spool and how many rows it deleted over
// its cap in the Heartbeat (p5-analytics 4.5, 3.2 item 7).
func TestSpoolFilesAreUploadedAndReportedInTheHeartbeat(t *testing.T) {
	l := newLab(t)
	logDir := filepath.Join(l.cfg.Root, "spool", "log")
	if err := os.MkdirAll(logDir, 0o750); err != nil {
		t.Fatal(err)
	}
	// Three files of about 260 bytes against a cap of 600: the oldest goes, with its rows.
	var ids []uint64
	for i := range 3 {
		id := uint64(900 + i)
		ids = append(ids, id)
		b := &telemetryv1.LogBatch{BatchId: id, Count: uint32(10 + i), EphemeralPub: bytes.Repeat([]byte{7}, 32), Sealed: bytes.Repeat([]byte{9}, 200)}
		data, _ := proto.Marshal(b)
		name := fmt.Sprintf("%013d-%016x-%d.lb", time.Now().Add(-time.Duration(3-i)*time.Minute).UnixMilli(), id, 10+i)
		if err := os.WriteFile(filepath.Join(logDir, name), data, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	l.cfg.Conf.SpoolMaxBytes = 600
	l.start()
	s := l.session()
	eventually(t, "the oldest file dropped over the cap and counted in the Heartbeat", func() bool {
		hb := lastHB(s)
		return hb != nil && hb.SpoolDroppedRows == 10
	})
	eventually(t, "the others sent and deleted", func() bool {
		e, _ := os.ReadDir(logDir)
		return len(l.hub.Logs()) >= 2 && len(e) == 0
	})
	for _, b := range l.hub.Logs() {
		if b.BatchId == ids[0] {
			t.Fatal("the file the cap deleted was sent")
		}
		if err := wire.ValidateLogBatch(b); err != nil {
			t.Fatal(err)
		}
	}
	if err := wire.ValidateHeartbeat(lastHB(s)); err != nil {
		t.Fatal(err)
	}
}
