package dns

import (
	"bytes"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/rules"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
)

// evlog is a Recorder that keeps a deep copy of each Event, as the contract says a
// recorder must (the handler reuses the Event after the call).
type evlog struct {
	mu  sync.Mutex
	evs []Event
}

func (l *evlog) Record(e *Event) {
	c := *e
	c.QName = append([]byte(nil), e.QName...)
	c.Chain = nil
	for _, n := range e.Chain {
		c.Chain = append(c.Chain, append([]byte(nil), n...))
	}
	l.mu.Lock()
	l.evs = append(l.evs, c)
	l.mu.Unlock()
}

func (l *evlog) take() []Event {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := l.evs
	l.evs = nil
	return e
}

func epID(b byte) [16]byte { return [16]byte(bytes.Repeat([]byte{b}, 16)) }

const (
	lvlNone = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_NONE
	lvlSome = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME
	lvlFull = commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL
)

// recWorld is the standard world with a recorder and with the levels of each test Endpoint
// set to what the tests below expect.
func recWorld(t *testing.T) (*world, *evlog) {
	t.Helper()
	var dnl [32]byte
	w := newWorldTuned(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
		set := func(id byte, l commonv1.AnalyticsLevel) *policyv1.EndpointRecord {
			r := in.Endpoints[epID(id)]
			r.AnalyticsLevel = l
			return r
		}
		a := set(epA, lvlNone)
		// A client "default" at Full on an Endpoint at None, and a client with a level and no stack.
		dh := identity.ClientHash("default")
		a.Clients = []*policyv1.ClientRecord{{ClientHash: dh[:], AnalyticsOverride: lvlFull, HasAnalyticsOverride: true}}
		b := set(epB, lvlFull)
		b.Base.Profile1Id, b.Base.Profile2Id = bytes.Repeat([]byte{0xa1}, 16), nil
		set(epC, lvlSome)
		set(epD, lvlSome)
		set(epE, lvlFull)
		g := set(epG, lvlSome)
		g.Clients[0].AnalyticsOverride, g.Clients[0].HasAnalyticsOverride = lvlFull, true
		g.Clients[1].AnalyticsOverride, g.Clients[1].HasAnalyticsOverride = lvlNone, true
		set(epH, lvlFull)
		// F: Some, whose profile has a Do Not Log rule.
		pat, _ := rules.Parse("secret.example.com")
		d, err := blob.Build(&blob.Spec{Default: blob.ActBypass, Rules: []blob.RuleSpec{{ID: [16]byte{9}, Pattern: pat, Action: blob.ActBlock, DoNotLog: true}}})
		if err != nil {
			t.Fatal(err)
		}
		dnl = storetest.Hash(d)
		put("dnl", d, dnl)
		f := set(epF, lvlFull)
		f.Base = &policyv1.StackRecord{Profile1Hash: dnl[:], Profile1Id: bytes.Repeat([]byte{0xf1}, 16)}
		in.Profiles[dnl] = true
	})
	l := &evlog{}
	w.h.cfg.Recorder = l
	return w, l
}

func one(t *testing.T, l *evlog, what string) Event {
	t.Helper()
	evs := l.take()
	if len(evs) != 1 {
		t.Fatalf("%s: %d events, want 1", what, len(evs))
	}
	return evs[0]
}

func noEvents(t *testing.T, l *evlog, what string) {
	t.Helper()
	if evs := l.take(); len(evs) != 0 {
		t.Fatalf("%s: %d events, want none", what, len(evs))
	}
}

// 3.1 of p5-analytics: levels, the client override, and what each outcome writes.
func TestRecorderLevelsAndOutcomes(t *testing.T) {
	w, l := recWorld(t)
	defaultHash := identity.ClientHash("default")

	// None: nothing, for a client with no override of its own.
	w.call(qopt{t: listen.DoT, sni: rid(epA) + "-other." + testZone}, "allow.example.com", dns.TypeA)
	noEvents(t, l, "epA at None over dot")
	w.call(qopt{t: listen.DoH, sni: "x." + testZone, http: dohInfo("/"+tok(epA)+"/other", rid(epA)+"."+testZone)}, "allow.example.com", dns.TypeA)
	noEvents(t, l, "epA at None over doh")
	// The client "default" at Full beats the Endpoint's None, on Plain DNS and on an
	// encrypted query with no label.
	w.plain(epA, "allow.example.com", dns.TypeA)
	e := one(t, l, "plain default override")
	if e.Level != lvlFull || e.Client != defaultHash || e.Protocol != commonv1.Protocol_PROTOCOL_TCP || e.Endpoint != epID(epA) {
		t.Fatalf("%+v", e)
	}
	w.dot(epA, "allow.example.com", dns.TypeA)
	if e = one(t, l, "dot with no label"); e.Level != lvlFull || e.Client != defaultHash {
		t.Fatalf("%+v", e)
	}

	// A decided query at Full: the stage, the reference, the ids, no window.
	w.dot(epB, "ads.example.com", dns.TypeA)
	e = one(t, l, "block by rule")
	if e.Action != sharedpolicy.ActionBlock || e.Stage != sharedpolicy.StageRule || e.Ref.Kind != sharedpolicy.RefRule || e.Ref.ID != ([16]byte{1}) {
		t.Fatalf("%+v", e)
	}
	if e.ProfileIDs[0] != epID(0xa1) || e.ProfileIDs[1] != ([16]byte{}) || e.Window != ([16]byte{}) {
		t.Fatalf("ids %x window %x", e.ProfileIDs, e.Window)
	}
	if !bytes.Equal(e.QName, wireOf("ads.example.com")) || e.QType != dns.TypeA || e.ConfigSeq != 7 {
		t.Fatalf("%+v", e)
	}
	if e.Source != netip.MustParseAddr("127.0.0.1") || e.RCode != dns.RcodeSuccess || e.Latency < 0 {
		t.Fatalf("%+v", e)
	}
	if ref := wire.FormatDecisionRef(e.Ref); ref != "rule:01000000000000000000000000000000" {
		t.Fatal(ref)
	}

	// Full keeps the chain and the first address of the true answer, and Some does not.
	w.dot(epB, "alias.example.com", dns.TypeA)
	e = one(t, l, "alias")
	if len(e.Chain) != 2 || !bytes.Equal(e.Chain[0], wireOf("alias.example.com")) || !bytes.Equal(e.Chain[1], wireOf("www.example.com")) {
		t.Fatalf("chain %q", e.Chain)
	}
	if e.AnswerAddr != netip.MustParseAddr("192.0.2.20") {
		t.Fatalf("answer %v", e.AnswerAddr)
	}
	// G at Some with the client "kid" at Full: kid is Full, an unlabelled query is Some.
	w.call(qopt{t: listen.DoT, sni: rid(epG) + "-kid." + testZone}, "alias.example.com", dns.TypeA)
	e = one(t, l, "kid")
	if e.Level != lvlFull || e.Client != identity.ClientHash("kid") || len(e.Chain) == 0 {
		t.Fatalf("%+v", e)
	}
	// The 'default' client of G is at None although the Endpoint is at Some.
	w.dot(epG, "alias.example.com", dns.TypeA)
	noEvents(t, l, "G default override None")
	w.call(qopt{t: listen.DoT, sni: rid(epG) + "-other." + testZone}, "alias.example.com", dns.TypeA)
	e = one(t, l, "unknown label at Some")
	if e.Level != lvlSome || e.AnswerAddr.IsValid() || len(e.Chain) != 0 {
		t.Fatalf("Some must hold no chain or address: %+v", e)
	}

	// Do Not Log is carried to the recorder as a flag, which it must honour.
	w.dot(epF, "secret.example.com", dns.TypeA)
	e = one(t, l, "do not log")
	if e.Flags&sharedpolicy.FlagDoNotLog == 0 || e.ProfileIDs[0] != epID(0xf1) {
		t.Fatalf("%+v", e)
	}

	// Step 2, a system name, with an identity that 4b lets through.
	w.dot(epB, "panel.example.org", dns.TypeA)
	e = one(t, l, "system name")
	if e.Stage != sharedpolicy.StageSystem || e.Ref.Kind != sharedpolicy.RefSystem {
		t.Fatalf("%+v", e)
	}
	// soft_disabled and the degraded mode.
	w.dot(epD, "www.example.com", dns.TypeA)
	if e = one(t, l, "soft_disabled"); e.Stage != sharedpolicy.StageSoftDisabled || e.Ref.Kind != sharedpolicy.RefNone {
		t.Fatalf("%+v", e)
	}
	w.dot(epH, "www.example.com", dns.TypeA)
	e = one(t, l, "degraded")
	if e.Stage != sharedpolicy.StageDefault || e.Ref.Kind != sharedpolicy.RefDegraded || wire.FormatDecisionRef(e.Ref) != "degraded" {
		t.Fatalf("%+v", e)
	}
	// A cut query looked nothing up, even at Full.
	if e.RCode != dns.RcodeServerFailure || e.Action != sharedpolicy.ActionBypass || len(e.Chain) != 0 || e.AnswerAddr.IsValid() {
		t.Fatalf("%+v", e)
	}

	// Nothing: step 3 (own zone), step 4a (verify), myip, no identity, an unknown rid.
	w.dot(epB, "dns.test", dns.TypeA)
	noEvents(t, l, "own zone apex")
	w.dot(epB, "abcdefghijklmnopqrstuvwxyz.verify.dns.test", dns.TypeA)
	noEvents(t, l, "verify")
	w.call(qopt{t: listen.DoT, sni: rid(20) + "." + testZone}, "www.example.com", dns.TypeA)
	noEvents(t, l, "unknown rid")
	w.call(qopt{t: listen.UDP, src: "203.0.113.9"}, "www.example.com", dns.TypeA)
	noEvents(t, l, "no identity")
	// TC=1: an unvalidated UDP query of a claim no validated query refreshed.
	if r := w.call(qopt{t: listen.UDP, src: "127.0.0.10", validated: vptr(false)}, "allow.example.com", dns.TypeA); r.Msg == nil || !r.Msg.Truncated {
		t.Fatal("the arrangement did not give TC=1")
	}
	noEvents(t, l, "TC=1")
}

// 4b: a refusal is one counter-only event at Some and Full, with the reason, and none at None.
func TestRecorderRefusals(t *testing.T) {
	w, l := recWorld(t)
	// C is hard_disabled at Some: DoT is REFUSED and one refusal is recorded.
	w.dot(epC, "www.example.com", dns.TypeA)
	e := one(t, l, "hard_disabled")
	if e.Refusal != telemetryv1.RefusalReason_REFUSAL_REASON_HARD_DISABLED || e.Level != lvlSome || e.Endpoint != epID(epC) || e.QName != nil || e.Chain != nil || e.Stage != 0 {
		t.Fatalf("%+v", e)
	}
	// E requires authorized IPs and the source is not listed.
	w.call(qopt{t: listen.DoT, sni: rid(epE) + "." + testZone, src: "198.51.100.7"}, "www.example.com", dns.TypeA)
	if e = one(t, l, "not authorized"); e.Refusal != telemetryv1.RefusalReason_REFUSAL_REASON_NOT_AUTHORIZED || e.Level != lvlFull {
		t.Fatalf("%+v", e)
	}
	// A revocation of B's Endpoint, not yet applied.
	w.h.Revocations().Set([]Revocation{{Kind: policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT, IDs: [][16]byte{epID(epB)}, RevSeq: 99, ExpiresAt: w.now().Add(time.Minute)}})
	w.dot(epB, "www.example.com", dns.TypeA)
	if e = one(t, l, "revoked"); e.Refusal != telemetryv1.RefusalReason_REFUSAL_REASON_REVOKED {
		t.Fatalf("%+v", e)
	}
	w.h.Revocations().Set(nil)
}

// The event the recorder sees is a copy it may keep: the handler reuses its buffers.
func TestRecorderEventIsReused(t *testing.T) {
	w, l := recWorld(t)
	w.dot(epB, "ads.example.com", dns.TypeA)
	first := one(t, l, "first")
	w.dot(epB, "www.example.com", dns.TypeA)
	second := one(t, l, "second")
	if bytes.Equal(first.QName, second.QName) {
		t.Fatal("the second query overwrote the first copy")
	}
}

func TestRecorderNilIsFree(t *testing.T) {
	w, _ := recWorld(t)
	w.h.cfg.Recorder = nil
	if r := w.dot(epB, "ads.example.com", dns.TypeA); r.Msg == nil {
		t.Fatal("no answer")
	}
}

func wireOf(s string) []byte {
	n := names.MustString(s)
	return append([]byte(nil), n.Wire()...)
}

// A query loads the catalogue pointer once (K6), so its row names the set that decided it
// and not a newer one swapped in before the row is written (IN3-r1-1, IN3-r1-2). The
// Catalog func here returns a new version on every call: a second load would show as a
// version or a call count above the one the query used.
func TestRecorderRowNamesTheSetTheQueryLoaded(t *testing.T) {
	w, l := recWorld(t)
	var calls atomic.Uint64
	w.h.cfg.Catalog = func() *sharedpolicy.CatalogSet {
		return &sharedpolicy.CatalogSet{Version: calls.Add(1)}
	}
	w.plain(epB, "allow.example.com", dns.TypeA)
	e := one(t, l, "first query")
	if calls.Load() != 1 || e.CatalogVersion != 1 {
		t.Fatalf("the query loaded the catalogue %d times and its row names version %d, want 1 and 1", calls.Load(), e.CatalogVersion)
	}
	w.plain(epB, "allow.example.com", dns.TypeA)
	if e = one(t, l, "second query"); calls.Load() != 2 || e.CatalogVersion != 2 {
		t.Fatalf("the second query: %d loads, version %d, want 2 and 2", calls.Load(), e.CatalogVersion)
	}
}
