package xray

import (
	"net/netip"
	"strings"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// A node that moves proxy_bind_ip and then dns_bind_ip changes the base twice (7.5 step 5, 9.1). The
// first change leaves the old slot draining with every connection opened before it. The second must
// wait for that drain: it ended it and cut them all.
//
// Mutations caught: rbBase counted among the reasons that end a drain; a change that waited and is
// then never applied; the journal silent about the wait, or saying it at every tick.
func TestASecondChangeOfTheNodesAddressesWaitsForTheDrain(t *testing.T) {
	// Long enough that a slow runner cannot reach its end between the second change and the look.
	r := newRig(t, func(tm *Timing) { tm.Drain = 2500 * time.Millisecond })
	var j journal
	r.opts.Logf = j.logf
	r.m = r.newManager()
	r.start()
	cfg := xc(1, 7, 1, vless("198.51.100.7"))
	bind := func(a string) func(*hubv1.NodeConfig) {
		return func(nc *hubv1.NodeConfig) { nc.DnsBindIp = netip.MustParseAddr(a).AsSlice() }
	}
	r.config(cfg)
	r.waitState(1, kApplied)
	r.eventually("healthy", func() bool { return r.healthyConfigs() == 1 })

	r.configWith(bind("9.9.9.50"), cfg)
	r.eventually("the first change switched to slot b", func() bool { return r.activeSlot() == "b" })
	// The drain ends with a stop of slot a and with nothing else, so the count tells whether it was
	// ended, also when the next rebuild has started slot a again by the time of the look.
	stops := r.units.get("a").stops
	r.configWith(bind("9.9.9.60"), cfg)
	time.Sleep(300 * time.Millisecond) // fifteen ticks: a change that ends the drain has done so by now
	if a := r.units.get("a"); a.stops != stops || !a.active || r.activeSlot() != "b" {
		t.Fatalf("the second change ended the drain: slot a stopped %d times, active %v, slot %s in charge", a.stops-stops, a.active, r.activeSlot())
	}
	r.eventually("the second change is applied once the drain is over", func() bool {
		return r.activeSlot() == "a" && strings.Contains(r.slotJSON("a"), `"9.9.9.60/32"`)
	})
	if n := strings.Count(j.text(), "xray: the rebuild for a changed base waits for the drain of slot a\n"); n != 1 {
		t.Errorf("the wait is in the journal %d times:\n%s", n, j.text())
	}
}

// Which requests end a drain, alone and merged in either order. A request holds every reason that
// was queued on it, and one that cannot wait is enough.
//
// Mutations caught: a change of the base, an add or an upgrade ends a drain; a reason that cannot wait
// is forgotten because it came second (the order of TestOnlyAPureBaseRebuild... keeps the first).
func TestOnlyAnErrorARemovalOrTheMemoryBoundEndsADrain(t *testing.T) {
	m := newRig(t, nil).m
	for _, c := range []struct {
		reasons []rbReason
		ends    bool
	}{
		{[]rbReason{rbBase}, false},
		{[]rbReason{rbAdd, rbBase}, false},
		{[]rbReason{rbBase, rbAdd}, false},
		{[]rbReason{rbUpgrade, rbBase}, false},
		{[]rbReason{rbStuck, rbBase}, false},
		{[]rbReason{rbAPI}, true},
		{[]rbReason{rbRemove}, true},
		{[]rbReason{rbAllSilent}, true},
		{[]rbReason{rbBase, rbAPI}, true},
		{[]rbReason{rbBase, rbRemove}, true},
		{[]rbReason{rbRemove, rbBase}, true},
		{[]rbReason{rbAdd, rbRemove}, true},
		{[]rbReason{rbBase, rbAllSilent}, true},
	} {
		m.rb = nil
		for _, reason := range c.reasons {
			m.queueRebuild(reason, "")
		}
		if m.rb.cut != c.ends {
			t.Errorf("%v: ends a drain %v, want %v", c.reasons, m.rb.cut, c.ends)
		}
	}
}
