package telemetry

import (
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/spool"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/spooler"
)

// What dns writes is what the agent accepts: every file name, envelope and marker of the
// recorder passes the agent's checks (name against envelope, the wire validators), and the
// hub's key opens what the agent hands on. The two halves are built apart, so this is the
// one place they meet.
func TestTheAgentAcceptsWhatTheRecorderWrites(t *testing.T) {
	w := newWorld(t, nil)
	stop := w.run()
	for range 7 {
		w.rec.Record(w.event(lvlFull, 3, pDoT, aBlock))
	}
	stop()
	// And a lost marker of a window with no key.
	w.pub.Store(new([]byte))
	w.rec2LostMarker()

	sp, err := spooler.New(spooler.Config{Dir: w.dir, Now: w.clk.now})
	if err != nil {
		t.Fatal(err)
	}
	defer sp.Close()
	sp.Scan()
	logs := sp.TakeLogs(8)
	if len(logs) != 1 || logs[0].Rows != 7 {
		t.Fatalf("%+v", logs)
	}
	o, err := spool.NewOpener(w.priv)
	if err != nil {
		t.Fatal(err)
	}
	defer o.Close()
	l, err := o.OpenLogs(logs[0].Log)
	if err != nil || l.Count() != 7 {
		t.Fatalf("%v", err)
	}
	var sealed, lost int
	for {
		it := sp.TakeCounter()
		if it == nil {
			break
		}
		if it.Cnt.Lost {
			lost++
			continue
		}
		sealed++
		c, err := o.OpenCounters(it.Cnt)
		if err != nil || c.Items() != 2 { // one counter, one category
			t.Fatalf("%v", err)
		}
	}
	if sealed != 1 || lost != 1 {
		t.Fatalf("sealed %d lost %d", sealed, lost)
	}
}

// rec2LostMarker makes the recorder write the marker of the next window.
func (w *world) rec2LostMarker() {
	w.rec.markLost(t0.Unix()+300, 300, w.clk.now())
}
