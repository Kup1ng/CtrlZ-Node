package agent_test

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// elapsedApart times the agent's ages on a clock of their own, so that l.skew is a
// step of the node clock and nothing else: no time passes with it.
func elapsedApart(l *lab) {
	began := time.Now()
	l.cfg.Elapsed = func() time.Duration { return time.Since(began) }
}

// NODE-STATE-2, over the whole agent. Catches: the time since the last ServerTime
// read from the node clock, so that a clock set forward by 40 s makes the node
// PanelStale with the panel right there.
func TestAStepOfTheNodeClockIsNotTimeWithoutTheHub(t *testing.T) {
	l := newLab(t, elapsedApart)
	b1 := storetest.Blob(t, "a.example.com")
	l.addEntry([][]byte{b1}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, b1)}, PairTable: storetest.Table(3, 0)})
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(headNotice(1))
	eventually(t, "entry 1", func() bool { return lastHB(s).AppliedSeq == 1 })
	pt := storetest.Table(3, 50)
	pt.ExpiresAt = time.Now().Unix() + 1800
	_ = s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_PairTable{PairTable: l.keys.Sign(t, pt)}})
	l.waitDNS("not stale", func() bool {
		m := l.lastDNS(sock.TypeTable)
		return m.Table.Version == 50 && !m.Table.PanelStale && m.Table.InUse
	})
	for _, step := range []int64{40, -40} {
		l.skew.Store(step)
		// Several rounds of TableEvery (50 ms): a changed table would have been sent.
		time.Sleep(500 * time.Millisecond)
		if m := l.lastDNS(sock.TypeTable); m.Table.PanelStale || !m.Table.InUse {
			t.Fatalf("node clock %+d s: stale %v, in use %v", step, m.Table.PanelStale, m.Table.InUse)
		}
	}
}

// NODE-STATE-3. Catches: New discarding the count of stored bundles that did not
// load, so that a node with no hub serves no certificate and says nothing; and no
// running loop trying them again, or a certificate found then not reaching dns.
func TestAStoredCertBundleThatDoesNotLoadIsAlertedAtStart(t *testing.T) {
	l := newLab(t)
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(nodeConfigZones(1, "dns.example.net"))
	_ = s.Send(l.certBundleMsg("dns.example.net"))
	eventually(t, "the stored bundle", func() bool { return l.keyFiles() == 1 })
	l.stop()

	dir := filepath.Join(l.cfg.Root, "keys")
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var file string
	for _, e := range ents {
		if strings.HasPrefix(e.Name(), "zone-") {
			file = filepath.Join(dir, e.Name())
		}
	}
	good, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("damaged"), 0o600); err != nil {
		t.Fatal(err)
	}
	if n := l.alerts.Count(alert.CertBundleUnreadable); n != 0 {
		t.Fatalf("setup: %d alerts before the restart", n)
	}
	l.start()
	eventually(t, "the alert", func() bool { return l.alerts.Count(alert.CertBundleUnreadable) > 0 })
	l.attachDNS()
	// The file reads again. The test sends nothing on the new stream, so the bundle
	// can reach dns only through the agent's own retry.
	if err := os.WriteFile(file, good, 0o600); err != nil {
		t.Fatal(err)
	}
	l.waitDNS("the stored certificate", func() bool { return len(l.zoneKeyMsgs()) == 1 })
}

// NCLOCK-C1-1 and -S1-1, over the whole agent. Catches: a zone certificate refused
// on its dates dropped, or held and never offered again by the running sweep, since
// the hub sends it once a stream. The test sends nothing after the clock is right.
func TestACertBundleOutsideItsDatesReachesDNSOnceTheClockIsRight(t *testing.T) {
	const zone = "dns.example.net"
	l := newLab(t)
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(nodeConfigZones(1, zone))
	_ = s.Send(l.certBundleSince(zone, time.Now().Add(-time.Hour)))
	l.waitDNS("the first certificate", func() bool { return len(l.zoneKeyMsgs()) == 1 })
	// The node clock is set back by ten minutes: the renewal, a minute old, is not
	// valid by it, and the certificate held still is.
	l.skew.Store(-600)
	next := l.certBundleMsg(zone)
	_ = s.Send(next)
	eventually(t, "the renewal held", func() bool { return l.alerts.Count(alert.CertBundleDates) > 0 })
	if n := len(l.zoneKeyMsgs()); n != 1 {
		t.Fatalf("%d zone keys sent with the clock back", n)
	}
	l.skew.Store(0)
	l.waitDNS("the renewal", func() bool {
		ms := l.zoneKeyMsgs()
		return len(ms) == 2 && bytes.Equal(ms[1].ZoneKey.ChainPEM, next.GetCertBundle().GetChainPem())
	})
}
