package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/zonekeys"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
)

const datesZone, otherDatesZone = "dns.example.net", "dns.example.org"

// dated is an agent that has only what the zone certificates need, with a node clock
// the test sets.
type dated struct {
	a      *Agent
	alerts *alert.Memory
	node   *ecdsa.PrivateKey
	base   time.Time // the true time
	clock  time.Time // what the node clock says
}

func newDated(t *testing.T) *dated {
	t.Helper()
	root, err := store.Open(t.TempDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	node, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := &dated{alerts: &alert.Memory{}, node: node, base: time.Now()}
	d.clock = d.base
	now := func() time.Time { return d.clock }
	zk := &zonekeys.Store{Root: root, Key: node, Now: now, Zones: func() []string { return []string{datesZone, otherDatesZone} }}
	d.a = &Agent{al: d.alerts, zk: zk, now: now}
	return d
}

// leaf is a bundle of zone whose leaf starts since before the true time.
func (d *dated) leaf(t *testing.T, zone string, since time.Duration) *hubv1.CertBundle {
	t.Helper()
	return datedBundle(t, d.node, zone, d.base.Add(-since), d.base.Add(3*time.Hour))
}

func (d *dated) arrive(cb *hubv1.CertBundle) { d.a.onCertBundle(context.Background(), cb) }

// holds says that the one certificate held for zone is that of cb.
func (d *dated) holds(zone string, cb *hubv1.CertBundle) bool {
	n, ok := 0, false
	for _, c := range d.a.zoneKeys {
		if slices.Contains(c.SANs, zone) {
			n, ok = n+1, bytes.Equal(c.ChainPEM, cb.ChainPem)
		}
	}
	return n == 1 && ok
}

// NCLOCK-C1-1, -S1-1. The node clock is set back under an open stream and the renewal
// arrives. Catches: the bundle dropped as settled; the held one not offered again; a
// line at every offer; and the renewal put in place of a certificate that is valid by
// the node clock while it is not.
func TestARenewalOutsideItsDatesWaitsForThem(t *testing.T) {
	d := newDated(t)
	old, next := d.leaf(t, datesZone, time.Hour), d.leaf(t, datesZone, time.Minute)
	d.arrive(old)
	d.clock = d.base.Add(-10 * time.Minute)
	d.arrive(next)
	d.a.retryHeldBundles()
	d.a.retryHeldBundles()
	d.a.alertStaleBundles()
	if !d.holds(datesZone, old) || len(d.a.pending) != 1 {
		t.Fatalf("clock back: the old one held %v, %d waiting", d.holds(datesZone, old), len(d.a.pending))
	}
	if n, r := d.alerts.Count(alert.CertBundleDates), d.alerts.Count(alert.CertBundleRefused); n != 1 || r != 0 {
		t.Fatalf("clock back: %d dates lines, %d refusals", n, r)
	}
	d.clock = d.base
	d.a.retryHeldBundles()
	if !d.holds(datesZone, next) || len(d.a.pending) != 0 {
		t.Fatalf("clock right: the renewal held %v, %d waiting", d.holds(datesZone, next), len(d.a.pending))
	}
	certs, bad := d.a.zk.LoadAll()
	if bad != 0 || len(certs) != 1 || !bytes.Equal(certs[0].ChainPEM, next.ChainPem) {
		t.Fatalf("on disk: %d certs, %d bad", len(certs), bad)
	}
}

// NCLOCK-S1-1, scenario A: a zone with no certificate takes the one it is sent,
// whatever the node clock says, and one that another zone holds does not count.
// Catches: such a bundle held or dropped, so that the zone has no certificate while
// the clock is off.
func TestAZoneWithNoCertificateTakesOneOutsideItsDates(t *testing.T) {
	d := newDated(t)
	first := d.leaf(t, datesZone, time.Hour)
	d.arrive(first)
	d.clock = d.base.Add(-10 * time.Minute)
	other := d.leaf(t, otherDatesZone, time.Minute)
	d.arrive(other)
	if !d.holds(otherDatesZone, other) || !d.holds(datesZone, first) || len(d.a.pending) != 0 {
		t.Fatalf("%d certs, %d waiting", len(d.a.zoneKeys), len(d.a.pending))
	}
	if n := d.alerts.Count(alert.CertBundleDates); n != 1 {
		t.Fatalf("%d dates lines", n)
	}
	if certs, _ := d.a.zk.LoadAll(); len(certs) != 2 {
		t.Fatalf("%d on disk", len(certs))
	}
}

// Of two renewals that wait, the newer one stays, and a certificate taken since ends
// the wait. Catches: every renewal kept until the bound drops some other zone's
// bundle, and an older one offered later in place of a newer.
func TestAWaitingRenewalGivesWayToANewerBundle(t *testing.T) {
	d := newDated(t)
	old := d.leaf(t, datesZone, time.Hour)
	d.arrive(old)
	d.clock = d.base.Add(-10 * time.Minute)
	first, second := d.leaf(t, datesZone, 2*time.Minute), d.leaf(t, datesZone, time.Minute)
	d.arrive(first)
	d.arrive(second)
	if len(d.a.pending) != 1 || d.a.pending[0].cb != second {
		t.Fatalf("%d waiting", len(d.a.pending))
	}
	valid := d.leaf(t, datesZone, 30*time.Minute)
	d.arrive(valid)
	if len(d.a.pending) != 0 {
		t.Fatalf("%d still waiting after a later bundle was taken", len(d.a.pending))
	}
	d.clock = d.base
	d.a.retryHeldBundles()
	if !d.holds(datesZone, valid) {
		t.Fatal("an older renewal took its place")
	}
}

// NCLOCK-C2-1: a certificate that is held but is itself outside its dates is no
// reason to wait. Here the stored one has run out and the node clock is still short
// of the renewal's start. Catches: "valid" computed without ValidAt, which keeps the
// expired certificate in service while the renewal waits.
func TestARenewalReplacesAHeldCertificateThatIsOutsideItsDates(t *testing.T) {
	d := newDated(t)
	old := datedBundle(t, d.node, datesZone, d.base.Add(-time.Hour), d.base.Add(time.Minute))
	d.arrive(old)
	next := datedBundle(t, d.node, datesZone, d.base.Add(30*time.Minute), d.base.Add(3*time.Hour))
	d.clock = d.base.Add(10 * time.Minute)
	d.arrive(next)
	if !d.holds(datesZone, next) || len(d.a.pending) != 0 {
		t.Fatalf("the renewal held %v, %d waiting", d.holds(datesZone, next), len(d.a.pending))
	}
	if n := d.alerts.Count(alert.CertBundleDates); n != 1 {
		t.Fatalf("%d dates lines", n)
	}
	certs, bad := d.a.zk.LoadAll()
	if bad != 0 || len(certs) != 1 || !bytes.Equal(certs[0].ChainPEM, next.ChainPem) {
		t.Fatalf("on disk: %d certs, %d bad", len(certs), bad)
	}
}

// NCLOCK-S2-1: a disk that refuses the write does not lose the bundle, which the hub
// sends once a stream. The first zone's renewal is inside its dates; the second
// zone, with no certificate, takes one outside them, which is the other path to the
// write. Catches: the store error settled as a refusal, in either path; a line at
// every offer; and the held bundle not published once the disk takes it.
func TestABundleThatCannotBeWrittenIsHeldAndTakenLater(t *testing.T) {
	d := newDated(t)
	old, next := d.leaf(t, datesZone, time.Hour), d.leaf(t, datesZone, time.Minute)
	d.arrive(old)
	full := &os.PathError{Op: "write", Path: "keys", Err: syscall.ENOSPC}
	d.a.zk.Root.W.Hook = func(string, fsx.Step) error { return full }
	d.arrive(next)
	other := datedBundle(t, d.node, otherDatesZone, d.base.Add(time.Minute), d.base.Add(3*time.Hour))
	d.arrive(other)
	d.a.retryHeldBundles()
	d.a.retryHeldBundles()
	d.a.alertStaleBundles()
	if !d.holds(datesZone, old) || len(d.a.pending) != 2 {
		t.Fatalf("disk full: the old one held %v, %d waiting", d.holds(datesZone, old), len(d.a.pending))
	}
	if n, r := d.alerts.Count(alert.CertBundleUnstored), d.alerts.Count(alert.CertBundleRefused); n != 2 || r != 0 {
		t.Fatalf("disk full: %d write lines, %d refusals", n, r)
	}
	d.a.zk.Root.W.Hook = nil
	d.a.retryHeldBundles()
	if !d.holds(datesZone, next) || !d.holds(otherDatesZone, other) || len(d.a.pending) != 0 {
		t.Fatalf("disk back: %d certs, %d waiting", len(d.a.zoneKeys), len(d.a.pending))
	}
	if certs, bad := d.a.zk.LoadAll(); bad != 0 || len(certs) != 2 {
		t.Fatalf("on disk: %d certs, %d bad", len(certs), bad)
	}
}

type lineSink chan string

func (s lineSink) Write(p []byte) (int, error) {
	s <- string(p)
	return len(p), nil
}

// NCLOCK-S1-2, with the journal that holds a code to one line a minute. Catches: the
// line about a stored file that did not load sharing a code with the refusal of a
// bundle that arrives just after it, which is then never written.
func TestTheStartLineDoesNotHideARefusedArrival(t *testing.T) {
	d := newDated(t)
	lines := make(lineSink, 8)
	d.a.al = &alert.Log{W: lines}
	// Sealed to another node: the stored copy does not load, and it does not arrive either.
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	foreign := datedBundle(t, stranger, datesZone, d.base.Add(-time.Minute), d.base.Add(time.Hour))
	b, err := proto.Marshal(foreign)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.a.zk.Root.WriteKey("zone-0000000000000000.cb", b); err != nil {
		t.Fatal(err)
	}
	d.a.loadZoneKeys()
	d.arrive(foreign)
	for _, want := range []string{"code=" + alert.CertBundleUnreadable, "code=" + alert.CertBundleRefused} {
		select {
		case got := <-lines:
			if !strings.Contains(got, want) {
				t.Fatalf("line %q, want %s", got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no line with %s", want)
		}
	}
}

// A zone bundle refused for good inside the minute of another line of its code, a
// block intermediate's, is still said. Catches: the refusal written with no look at
// whether the journal took it, and the sweep not asking again.
func TestARefusedBundleIsSaidAfterTheMinuteOfAnotherLine(t *testing.T) {
	d := newDated(t)
	var clock atomic.Int64
	lines := make(lineSink, 8)
	d.a.al = &alert.Log{W: lines, Now: func() time.Time { return time.Unix(clock.Load(), 0) }}
	d.a.al.Alert(alert.Alert{Code: alert.CertBundleRefused, Detail: "a block intermediate was refused"})
	d.arrive(&hubv1.CertBundle{})
	d.a.retryHeldBundles()
	clock.Store(61)
	d.a.retryHeldBundles()
	d.a.retryHeldBundles()
	if d.a.refusalUnsaid {
		t.Fatal("still not said")
	}
	for _, want := range []string{"block intermediate", "zone CertBundle"} {
		select {
		case got := <-lines:
			if !strings.Contains(got, want) {
				t.Fatalf("line %q, want %q", got, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no line with %q", want)
		}
	}
}
