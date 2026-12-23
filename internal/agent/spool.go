package agent

import (
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/spooler"
)

// openSpool opens the analytics spool under the state directory (p5-analytics 4.5). A node
// whose spool cannot be opened still serves DNS and keeps its other uploads: it says so in
// its journal and runs without analytics until its next start.
func (a *Agent) openSpool() *spooler.Spool {
	s, err := spooler.New(spooler.Config{
		Dir:         filepath.Join(a.cfg.Root, "spool"),
		Now:         func() time.Time { return time.Unix(a.hubNow(), 0) },
		MaxLogBytes: a.cfg.Conf.SpoolMaxBytes,
		Alert:       a.al,
	})
	if err != nil {
		a.al.Alert(alert.Alert{Code: alert.SpoolOff, Detail: "the analytics spool could not be opened; analytics files are not sent"})
		return nil
	}
	return s
}

// spoolReport fills the Heartbeat numbers of the spool (p5-analytics 3.2 item 7).
func (a *Agent) spoolReport(bytes, dropped *uint64) {
	if a.spool == nil {
		return
	}
	st := a.spool.Stats()
	*bytes, *dropped = st.Bytes, st.DroppedRows
}
