package agent_test

import (
	"net/netip"
	"testing"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog/catalogtest"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// The join of the catalogue (CAT N1) with the free-bind fault (D83b) and the dns Stats of B1:
// the version dns acknowledged, the fault and the version dns runs on all ride one Heartbeat,
// and a dns that goes away takes the fault and the acknowledged version back out of it. The
// Connected callback is the one place where both sides clear their state, and a merge could
// have kept only one of the two.
func TestHeartbeatCarriesTheCatalogVersionAndTheFreeBindFaultAndBothClearWhenDNSGoes(t *testing.T) {
	free := netip.MustParseAddr("10.0.0.6")
	l := newLab(t, func(l *lab) { l.cfg.Conf.FreeBindIP, l.cfg.Conf.FreeAdvertisedIP = free, free })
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

	l.dnsCl.Send(&sock.Msg{Type: sock.TypeCatalogAck, CatalogAck: &sock.CatalogAck{Version: 3}})
	l.dnsCl.Send(&sock.Msg{Type: sock.TypeStats, Stats: &sock.Stats{QPS: 1, FreeBindFailed: true}})
	eventually(t, "one Heartbeat with the catalogue version and the fault", func() bool {
		hb := lastHB(s)
		return hb != nil && hb.CatalogVersion == 3 && hasFreeFault(hb)
	})
	if err := wire.ValidateHeartbeat(lastHB(s)); err != nil {
		t.Fatal(err)
	}

	// dns goes away: nothing reports the free bind or the set any more.
	l.dnsStop()
	eventually(t, "the fault and the version leave the Heartbeat with dns", func() bool {
		hb := lastHB(s)
		return hb != nil && hb.CatalogVersion == 0 && !hasFreeFault(hb)
	})
}
