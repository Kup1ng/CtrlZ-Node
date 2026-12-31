package agent_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog/catalogtest"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// countDNS is how many messages of a type dns received.
func (l *lab) countDNS(typ string) int {
	l.dnsMu.Lock()
	defer l.dnsMu.Unlock()
	n := 0
	for _, m := range l.dnsMsgs {
		if m.Type == typ {
			n++
		}
	}
	return n
}

// index of the first message of a type that dns received, or -1.
func (l *lab) firstDNS(typ string) int {
	l.dnsMu.Lock()
	defer l.dnsMu.Unlock()
	for i, m := range l.dnsMsgs {
		if m.Type == typ {
			return i
		}
	}
	return -1
}

// A catalogue reference in the log is fetched by hash from the hub, judged, and handed to dns before
// the first image (the image waits for it), dns's ack is the Heartbeat's catalog_version, and a
// restart serves the stored set again before the image without fetching (p6-catalog 11.3).
func TestCatalogIsFetchedServedBeforeTheImageAndAcked(t *testing.T) {
	l := newLab(t)
	w := catalogtest.New(t, 3, 1)
	for h, b := range w.Files {
		l.hub.SetBlob(h, b)
	}
	b1 := storetest.Blob(t, "a.example.com")
	l.addEntry([][]byte{b1}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, b1)}, Catalog: w.Ref})
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(headNotice(1))

	l.waitDNS("the set at dns", func() bool { return l.lastDNS(sock.TypeCatalog) != nil })
	// The first image goes when dns acknowledges the set, and not when the set is sent (N1C-r2-5).
	time.Sleep(time.Second)
	if l.lastDNS(sock.TypeImage) != nil {
		t.Fatal("the first image went before dns acknowledged the set")
	}
	m := l.lastDNS(sock.TypeCatalog).Catalog
	ref := &policyv1.CatalogRef{}
	if err := proto.Unmarshal(m.Ref, ref); err != nil || !proto.Equal(ref, w.Ref) {
		t.Fatalf("the reference at dns is not the log's: %v", err)
	}
	dir := filepath.Join(l.cfg.Root, "catalog")
	if want := catalog.Paths(dir, w.Ref); len(m.Paths) != len(want) {
		t.Fatalf("paths %v", m.Paths)
	} else {
		for i := range want {
			if m.Paths[i] != want[i] {
				t.Fatalf("path %d is %s", i, m.Paths[i])
			}
			if _, err := os.Stat(want[i]); err != nil {
				t.Fatalf("a served table is not on disk: %v", err)
			}
		}
	}

	// Until dns acknowledges, the Heartbeat says no version; after, the one dns serves.
	if v := lastHB(s).CatalogVersion; v != 0 {
		t.Fatalf("catalog_version %d before any ack", v)
	}
	l.dnsCl.Send(&sock.Msg{Type: sock.TypeCatalogAck, CatalogAck: &sock.CatalogAck{Version: 3}})
	eventually(t, "catalog_version in the Heartbeat", func() bool { return lastHB(s).CatalogVersion == 3 })
	l.waitDNS("the image at dns", func() bool { return l.lastDNS(sock.TypeImage) != nil })
	if c, i := l.firstDNS(sock.TypeCatalog), l.firstDNS(sock.TypeImage); c < 0 || i < c {
		t.Fatalf("the image (%d) reached dns before the set (%d)", i, c)
	}

	// A restart: the stored set is checked and served before the image, and nothing is fetched.
	l.hub.Script(func(h *fakehub.Hub) { h.Blobs = map[[32]byte][]byte{} })
	l.restart()
	l.attachDNS()
	l.waitDNS("the set after the restart", func() bool { return l.lastDNS(sock.TypeCatalog) != nil })
	// The marker of the first acknowledged image was never written (dns sent no ImageAck), so the first
	// image is still behind the set's ack.
	l.dnsCl.Send(&sock.Msg{Type: sock.TypeCatalogAck, CatalogAck: &sock.CatalogAck{Version: 3}})
	l.waitDNS("the image after the restart", func() bool { return l.lastDNS(sock.TypeImage) != nil })
	if c, i := l.firstDNS(sock.TypeCatalog), l.firstDNS(sock.TypeImage); c < 0 || i < c {
		t.Fatalf("after a restart the image (%d) came before the set (%d)", i, c)
	}
}

// A reference whose file the hub cannot give leaves the node with no set: the first image is held,
// and the node says so with the gate's timeout (here shortened) and not before.
func TestFirstImageWaitsForASetThatDoesNotComeThenGoes(t *testing.T) {
	l := newLab(t, func(l *lab) { l.cfg.FirstSetWait = 600 * time.Millisecond })
	w := catalogtest.New(t, 4, 2) // the hub has none of its files
	b1 := storetest.Blob(t, "a.example.com")
	l.addEntry([][]byte{b1}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, b1)}, Catalog: w.Ref})
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(headNotice(1))
	eventually(t, "applied_seq", func() bool { return lastHB(s).AppliedSeq == 1 })
	if l.lastDNS(sock.TypeImage) != nil {
		t.Fatal("the first image went to dns before the wait was over")
	}
	if l.lastDNS(sock.TypeCatalog) != nil {
		t.Fatal("a set that is not whole was served")
	}
	// The gate is looked at on the sweep's 5 s tick.
	eventuallyWithin(t, 30*time.Second, "the image after the wait", func() bool { return l.lastDNS(sock.TypeImage) != nil })
}

// An agent that restarts while the first image is held (its first set is still being fetched) must
// hold it again. The image is already on disk, but dns never got it; serving it now would leave every
// filter matching nothing until the fetch ends. When the set then arrives, it goes before the image.
func TestARestartWhileTheFirstImageIsHeldHoldsItAgain(t *testing.T) {
	l := newLab(t, func(l *lab) { l.cfg.FirstSetWait = time.Hour })
	w := catalogtest.New(t, 5, 3) // the hub has none of its files yet
	b1 := storetest.Blob(t, "a.example.com")
	l.addEntry([][]byte{b1}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, b1)}, Catalog: w.Ref})
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(headNotice(1))
	eventually(t, "applied_seq", func() bool { return lastHB(s).AppliedSeq == 1 })

	l.restart()
	l.attachDNS()
	time.Sleep(2 * time.Second) // the image, if it were going to be sent, is sent at the start
	if l.lastDNS(sock.TypeImage) != nil {
		t.Fatal("the held first image was served after a restart, with no set")
	}

	for h, b := range w.Files {
		l.hub.SetBlob(h, b)
	}
	eventuallyWithin(t, 60*time.Second, "the set", func() bool { return l.lastDNS(sock.TypeCatalog) != nil })
	l.dnsCl.Send(&sock.Msg{Type: sock.TypeCatalogAck, CatalogAck: &sock.CatalogAck{Version: 5}})
	eventuallyWithin(t, 60*time.Second, "the image", func() bool { return l.lastDNS(sock.TypeImage) != nil })
	if c, i := l.firstDNS(sock.TypeCatalog), l.firstDNS(sock.TypeImage); c < 0 || i < c {
		t.Fatalf("the image (%d) came before the set (%d)", i, c)
	}
}

// A node whose dns acknowledged an image is established for good: when the stored set can no longer be
// served after a restart (here the catalog directory is emptied) and the hub cannot give it back, the
// image still reaches dns at once and is not held for FirstSetWait (N1-r3-1).
func TestAnEstablishedNodeIsNeverHeldAfterARestartThatLostItsSet(t *testing.T) {
	l := newLab(t, func(l *lab) { l.cfg.FirstSetWait = time.Hour })
	w := catalogtest.New(t, 6, 1)
	for h, b := range w.Files {
		l.hub.SetBlob(h, b)
	}
	b1 := storetest.Blob(t, "a.example.com")
	l.addEntry([][]byte{b1}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, b1)}, Catalog: w.Ref})
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(headNotice(1))
	// The first image is released by dns's ack of the set (N1C-r2-5), which this fake dns sends only
	// when told; without it the image is held for FirstSetWait (an hour here) and the marker is never written.
	l.waitDNS("the set at dns", func() bool { return l.lastDNS(sock.TypeCatalog) != nil })
	l.dnsCl.Send(&sock.Msg{Type: sock.TypeCatalogAck, CatalogAck: &sock.CatalogAck{Version: 6}})
	l.waitDNS("the image at dns", func() bool { return l.lastDNS(sock.TypeImage) != nil })
	marker := filepath.Join(l.cfg.Root, "config", "image_served")
	eventually(t, "the marker of a served image", func() bool { _, err := os.Stat(marker); return err == nil })

	l.stop()
	if err := os.RemoveAll(filepath.Join(l.cfg.Root, "catalog")); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(l.cfg.Root, "catalog"), 0o750); err != nil {
		t.Fatal(err)
	}
	l.hub.Script(func(h *fakehub.Hub) { h.Blobs = map[[32]byte][]byte{} })
	l.start()
	l.attachDNS()
	l.waitDNS("the image after a restart with no stored set", func() bool { return l.lastDNS(sock.TypeImage) != nil })
}

// N1C-r2-5: a set dns refuses for a reason of its own host does not release the first image, and is
// sent again by the sweep; the image goes when dns takes it. A reason that is about the set itself
// (here "set") is not retried.
func TestASetDNSRefusesForItsHostIsSentAgainAndHoldsTheImage(t *testing.T) {
	l := newLab(t, func(l *lab) { l.cfg.FirstSetWait = time.Hour })
	w := catalogtest.New(t, 7, 1)
	for h, b := range w.Files {
		l.hub.SetBlob(h, b)
	}
	b1 := storetest.Blob(t, "a.example.com")
	l.addEntry([][]byte{b1}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, b1)}, Catalog: w.Ref})
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(headNotice(1))
	l.waitDNS("the set at dns", func() bool { return l.countDNS(sock.TypeCatalog) == 1 })

	l.dnsCl.Send(&sock.Msg{Type: sock.TypeCatalogAck, CatalogAck: &sock.CatalogAck{Version: 7, Err: "io"}})
	// The sweep ticks every 5 s and the first wait is 1 s.
	eventuallyWithin(t, 30*time.Second, "the set sent again", func() bool { return l.countDNS(sock.TypeCatalog) == 2 })
	if l.lastDNS(sock.TypeImage) != nil {
		t.Fatal("a set dns refused released the first image")
	}
	l.dnsCl.Send(&sock.Msg{Type: sock.TypeCatalogAck, CatalogAck: &sock.CatalogAck{Version: 7}})
	l.waitDNS("the image once dns took the set", func() bool { return l.lastDNS(sock.TypeImage) != nil })
}
