//go:build linux && ctrlz_xraylab

package proxylab

import (
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// What the lab says of a query of the normal tenant that got no answer. Run 4 lost one query of 9,182
// and one of 2,816, and its log could not say which, when, how, or where it went. The line of 15.7
// stays as it is: every query is answered.

// lossesKept is the most lost queries of one window that are said one by one.
const lossesKept = 10

// dnsLoss is one query that got no answer.
type dnsLoss struct {
	UnixMs int64   `json:"unix_ms"`
	AtS    float64 `json:"at_s"` // from the mark of the window
	Name   string  `json:"name"`
	Miss   bool    `json:"miss"` // never asked before, so it goes to the upstream
	Seq    int     `json:"seq"`
	Conn   int     `json:"conn"` // which of the two DoT connections
	TookMs int64   `json:"took_ms"`
	Err    string  `json:"err"`
	// Control says what became of the query of the same moment that went past the node.
	Control string `json:"control"`
	// Kernel are the drop counters that rose between the second the query was sent in and the one
	// its wait ended in.
	Kernel string `json:"kernel"`
}

// lostText is every lost query of a window, what the node counted meanwhile, and how often the lab's
// resolver received the lost names.
func (p tenantReport) lostText() string {
	var b strings.Builder
	for _, l := range p.Lost {
		kind := "Redirect"
		if l.Miss {
			kind = "miss"
		}
		fmt.Fprintf(&b, "\n  lost %s %s at %s (%.1fs into the window) on DoT connection %d after %dms: %s; control %s; kernel %s",
			kind, l.Name, time.UnixMilli(l.UnixMs).UTC().Format("15:04:05.000"), l.AtS, l.Conn, l.TookMs, l.Err, l.Control, l.Kernel)
	}
	if p.Upstream != "" {
		// 0: the question never reached the resolver; 1 or more: its answer was lost or refused.
		fmt.Fprintf(&b, "\n  the lab's resolver received: %s", p.Upstream)
	}
	if p.NodeCounted != "" {
		fmt.Fprintf(&b, "\n  grants-stats rose by: %s", p.NodeCounted)
	}
	return b.String()
}

// kernelWatch reads once a second the counters under which the kernel throws a packet away, on the
// host and in the router's and the far side's namespaces.
type kernelWatch struct {
	mu      sync.Mutex
	samples []kernelSample
}

type kernelSample struct {
	at   time.Time
	busy uint64
	c    map[string]uint64
}

func readKernel() kernelSample {
	s := kernelSample{at: time.Now(), busy: busyTicks(), c: map[string]uint64{"softnet_drops": softnetDrops()}}
	read := func(prefix, dir string) {
		if b, err := os.ReadFile(dir + "/snmp"); err == nil {
			udp := parseCounters(string(b), "Udp:")
			for _, k := range []string{"InErrors", "RcvbufErrors", "SndbufErrors", "NoPorts"} {
				s.c[prefix+"udp_"+k] = udp[k]
			}
		}
		if b, err := os.ReadFile(dir + "/stat/nf_conntrack"); err == nil {
			ct := parseConntrackStat(string(b))
			for _, k := range []string{"insert_failed", "drop", "early_drop"} {
				s.c[prefix+"conntrack_"+k] = ct[k]
			}
		}
	}
	read("host_", "/proc/net")
	for prefix, ns := range map[string]string{"router_": nsRouter, "far_": nsFar} {
		// A namespace that cannot be entered leaves its counters out.
		_ = inNS(ns, func() error {
			read(prefix, "/proc/thread-self/net")
			return nil
		})
	}
	return s
}

func (w *kernelWatch) run() {
	for tick := time.NewTicker(time.Second); ; <-tick.C {
		s := readKernel()
		w.mu.Lock()
		// Half an hour of seconds, more than a case has.
		if w.samples = append(w.samples, s); len(w.samples) > 1800 {
			w.samples = slices.Delete(w.samples, 0, len(w.samples)-1800)
		}
		w.mu.Unlock()
	}
}

// around says what rose from the last sample before from to the first one after to.
func (w *kernelWatch) around(from, to time.Time) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.samples) == 0 {
		return "not sampled"
	}
	first, last := w.samples[0], w.samples[len(w.samples)-1]
	for _, s := range w.samples {
		if !s.at.After(from) {
			first = s
		}
		if !s.at.Before(to) {
			last = s
			break
		}
	}
	secs := last.at.Sub(first.at).Seconds()
	cores := 0.0
	if secs > 0 && last.busy >= first.busy {
		cores = float64(last.busy-first.busy) / 100 / secs
	}
	return fmt.Sprintf("over %.0fs: %s, %.1f processors busy", secs, countersRose(first.c, last.c), cores)
}
