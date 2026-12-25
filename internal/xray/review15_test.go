package xray

import (
	"bytes"
	"context"
	"io"
	"net"
	"runtime"
	"testing"
	"time"
)

// XF-S10-1: what answers a probe is the exit, or anyone on the path behind it. A status line with
// no end is a failed probe as soon as it is longer than the reader's buffer, not after all of it
// that arrives in the probe's time has been kept.
func TestProbeReadsABoundedStatusLine(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 512)
		if _, err := io.ReadFull(c, buf[:3]); err != nil {
			return
		}
		c.Write([]byte{5, 0})
		if _, err := c.Read(buf); err != nil {
			return
		}
		c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		if _, err := c.Read(buf); err != nil {
			return
		}
		endless := bytes.Repeat([]byte("a "), 32<<10)
		for {
			if _, err := c.Write(endless); err != nil {
				return
			}
		}
	}()

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	_, pass := SocksProber{Timeout: 5 * time.Second}.Probe(context.Background(), ln.Addr().String(), []string{"http://probe.test/g"})
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	if pass {
		t.Error("a line with no end passed")
	}
	if took > 3*time.Second {
		t.Errorf("the line was read for %v, to the end of the probe's time", took)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 2<<20 {
		t.Errorf("%d bytes were allocated for one status line", n)
	}
}

// XF-C10-1: a hung Xray that does not leave at SIGTERM is still being stopped when the runner
// gives up on `systemctl stop`. Its end is counted once it is gone, and the slot starts again.
func TestAHangWhoseStopTimesOutIsAnEnd(t *testing.T) {
	w := newWorld(false, false)
	pid := w.units["a"].pid
	w.hangDeaf()
	w.coarse(4, 10*time.Second) // three greetings missed, and the stop
	if w.units["a"].killAt.IsZero() || w.m.ends != 0 {
		t.Fatalf("while the process is being stopped: killAt %v, ends %d", w.units["a"].killAt, w.m.ends)
	}
	w.coarse(14, 10*time.Second) // TimeoutStopSec, the kill and the start
	if w.m.ends != 1 {
		t.Errorf("%d ends are counted for the hang", w.m.ends)
	}
	if w.units["a"].pid == pid || w.running(1) == "" {
		t.Error("the slot was not started again")
	}
	w.finish()
	if w.fail != "" {
		t.Error(w.fail)
	}
}

// A process that hangs and is still being stopped has not run through a quiet hour: the hour that
// ends then calls nothing good, and the end is counted when the process is gone.
func TestNoQuietHourWhileAHungProcessIsStopped(t *testing.T) {
	w := newWorld(false, false)
	w.edit(1, 10)
	was := w.goodHost(1)
	w.coarse(int((w.m.t.QuietHour-40*time.Second)/(10*time.Second)), 10*time.Second)
	w.hangDeaf()
	w.coarse(8, 10*time.Second) // past the hour, while TimeoutStopSec runs
	if w.units["a"].killAt.IsZero() || w.now.Sub(wt0) <= w.m.t.QuietHour {
		t.Fatalf("the hour did not end while the process was being stopped: %v", w.now.Sub(wt0))
	}
	if g := w.goodHost(1); g != was {
		t.Errorf("%s is called good while its process hangs, the good one was %s", g, was)
	}
}
