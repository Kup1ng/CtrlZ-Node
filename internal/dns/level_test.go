package dns

import (
	"testing"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// A broken record never turns logging on (p4-nodes 11.4). An analytics level outside None, Some and
// Full, on an Endpoint or on a client's override, records nothing: a node that read it as "at least
// Some" would log a tenant who never asked for it. A, E and G are of the standard world, and the
// control Endpoint B at Full shows that the recorder is connected.
//
// Mutation caught: validLevel (recorder.go) returns its argument, so 99 passes every "at least Some"
// test of the handler, the one of a refused query (E) included.
func TestAnUnknownAnalyticsLevelRecordsNothing(t *testing.T) {
	const bad = commonv1.AnalyticsLevel(99)
	const unset = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_UNSPECIFIED
	w := newWorldTuned(t, func(in *image.Input, _ func(string, []byte, [32]byte)) {
		level := func(id byte, l commonv1.AnalyticsLevel) *policyv1.EndpointRecord {
			r := in.Endpoints[epID(id)]
			r.AnalyticsLevel = l
			return r
		}
		level(epB, lvlFull)
		level(epA, bad)
		level(epF, unset)
		level(epE, bad) // 4b refuses E from loopback, which records by the level too
		// G at Full, with its client "kid" overridden to unset and "default" to the unknown value: an
		// override wins over the Endpoint's level, so neither of the two clients is recorded.
		g := level(epG, lvlFull)
		g.Clients[0].AnalyticsOverride, g.Clients[0].HasAnalyticsOverride = unset, true
		g.Clients[1].AnalyticsOverride, g.Clients[1].HasAnalyticsOverride = bad, true
	})
	l := &evlog{}
	w.h.cfg.Recorder = l

	w.dot(epB, "www.example.com", dns.TypeA)
	if e := one(t, l, "the control at Full"); e.Level != lvlFull || e.Endpoint != epID(epB) {
		t.Fatalf("%+v", e)
	}
	w.call(qopt{t: listen.DoT, sni: rid(epG) + "-other." + testZone}, "allow.example.com", dns.TypeA)
	if e := one(t, l, "a client of G with no override"); e.Level != lvlFull || e.Client != identity.ClientHash("other") {
		t.Fatalf("%+v", e)
	}

	w.dot(epA, "allow.example.com", dns.TypeA)
	noEvents(t, l, "an Endpoint level of 99")
	w.dot(epF, "allow.example.com", dns.TypeA)
	noEvents(t, l, "an Endpoint level of 0")
	w.dot(epE, "allow.example.com", dns.TypeA)
	noEvents(t, l, "a refused query at a level of 99")
	w.dot(epG, "allow.example.com", dns.TypeA)
	noEvents(t, l, "the override of the client default at 99")
	w.call(qopt{t: listen.DoT, sni: rid(epG) + "-kid." + testZone}, "allow.example.com", dns.TypeA)
	noEvents(t, l, "the override of the client kid at 0")
}
