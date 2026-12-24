package dns

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

// domainTest runs one test as the hub would send it and checks the result with the hub's own
// validator, after a round trip through the wire form: what the page gets is what is judged.
func domainTest(t *testing.T, w *world, ep byte, name string, qt uint32, client string) *hubv1.DomainTestResult {
	t.Helper()
	m := &hubv1.DomainTest{TestId: bytes.Repeat([]byte{0x5a}, 16), EndpointId: bytes.Repeat([]byte{ep}, 16),
		ClientLabel: client, QnameWire: wn(name), Qtype: qt, SourceIp: []byte{127, 0, 0, 1}}
	if err := wire.ValidateDomainTest(m); err != nil {
		t.Fatalf("the test message is not valid: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	r := w.h.DomainTest(ctx, m)
	if r == nil {
		t.Fatal("no result")
	}
	b, err := proto.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	var back hubv1.DomainTestResult
	if err := proto.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if err := wire.ValidateDomainTestResult(&back); err != nil {
		t.Fatalf("the result does not pass the validator: %v", err)
	}
	if !bytes.Equal(back.TestId, m.TestId) {
		t.Fatal("the result is for another test")
	}
	return &back
}

// untouched says that the test left no trace the query path leaves: no learned address, no
// activity, no counter, no analytics event.
func untouched(t *testing.T, w *world, l *evlog, what string) {
	t.Helper()
	if learned, acts := w.rep.counts(); learned != 0 || acts != 0 {
		t.Errorf("%s: %d learned addresses and %d activity entries written", what, learned, acts)
	}
	if c := w.h.Counters(); c != (Counters{}) {
		t.Errorf("%s: counters moved: %+v", what, c)
	}
	noEvents(t, l, what)
}

func rrData(r *hubv1.DomainTestResult) []string {
	var out []string
	for _, a := range r.Answers {
		out = append(out, a.Type+" "+a.Data)
	}
	return out
}

// An unknown Endpoint and a hard_disabled one are the only errors the node judges, and each
// leaves every other field empty (the validator refuses the mix).
func TestDomainTestUnknownAndHardDisabledEndpoint(t *testing.T) {
	w, l := recWorld(t)
	if r := domainTest(t, w, 0x71, "allow.example.com", 1, ""); r.Error != "endpoint_unknown" {
		t.Errorf("an Endpoint the image does not hold: %+v", r)
	}
	r := domainTest(t, w, epC, "allow.example.com", 1, "")
	if r.Error != "hard_disabled" || r.ConfigSeq != 0 || len(r.Answers) != 0 {
		t.Errorf("a hard_disabled Endpoint: %+v", r)
	}
	if n := w.back.total.Load(); n != 0 {
		t.Errorf("the resolver was asked %d times for tests that were refused", n)
	}
	untouched(t, w, l, "refused tests")
	// No image yet: the Endpoint is not known either.
	empty, _ := New(Config{Resolver: w.res, NeverProxied: neverIR})
	if r := empty.DomainTest(context.Background(), &hubv1.DomainTest{TestId: bytes.Repeat([]byte{1}, 16), EndpointId: bytes.Repeat([]byte{epA}, 16), QnameWire: wn("a.example.com"), Qtype: 1}); r.Error != "endpoint_unknown" {
		t.Errorf("a handler with no image: %+v", r)
	}
}

// What a test says is what a query of the same Endpoint is answered, and the test is no
// query: nothing of what a query leaves behind is left (10.2 step 3).
func TestDomainTestMatchesTheQueryPathAndWritesNothing(t *testing.T) {
	w, l := recWorld(t)
	type tc struct {
		ep     byte
		name   string
		action commonv1.Action
		stage  commonv1.Stage
	}
	for _, c := range []tc{
		{epA, "allow.example.com", commonv1.Action_ACTION_BYPASS, commonv1.Stage_STAGE_RULE},
		{epA, "other.example.com", commonv1.Action_ACTION_BLOCK, commonv1.Stage_STAGE_DEFAULT},
		{epB, "ads.example.com", commonv1.Action_ACTION_BLOCK, commonv1.Stage_STAGE_RULE},
		{epB, "www.example.com", commonv1.Action_ACTION_BYPASS, commonv1.Stage_STAGE_DEFAULT},
	} {
		r := domainTest(t, w, c.ep, c.name, 1, "")
		if r.Error != "" || r.Action != c.action || r.Stage != c.stage {
			t.Errorf("%s on %d: action %v stage %v error %q, want %v %v", c.name, c.ep, r.Action, r.Stage, r.Error, c.action, c.stage)
		}
		if r.ConfigSeq != 7 {
			t.Errorf("config_seq %d", r.ConfigSeq)
		}
		if c.stage == commonv1.Stage_STAGE_RULE && !strings.HasPrefix(r.DecisionRef, "rule:") {
			t.Errorf("%s: decision_ref %q", c.name, r.DecisionRef)
		}
		if len(r.Trace) == 0 {
			t.Errorf("%s: no trace", c.name)
		}
		// The query of the same Endpoint is answered alike.
		real := w.dot(c.ep, c.name, dns.TypeA)
		if real.Msg == nil || uint32(real.Msg.Rcode) != r.Rcode || strings.Join(aAddrs(real.Msg), ",") != strings.Join(addrsOf(r), ",") {
			t.Errorf("%s on %d: the test says rcode %d %v, the query got %v", c.name, c.ep, r.Rcode, rrData(r), aAddrs(real.Msg))
		}
	}
	// The real queries above wrote activity and events, which is what makes the next check
	// mean something; clear them and run tests alone.
	w.rep.reset()
	l.take()
	before := w.h.Counters()
	for i := 0; i < 5; i++ {
		domainTest(t, w, epA, "allow.example.com", 1, "")
		domainTest(t, w, epB, "ads.example.com", 28, "")
		domainTest(t, w, epD, "www.example.com", 1, "")
	}
	if learned, acts := w.rep.counts(); learned != 0 || acts != 0 {
		t.Errorf("tests wrote %d learned addresses and %d activity entries", learned, acts)
	}
	noEvents(t, l, "tests")
	if got := w.h.Counters(); got != before {
		t.Errorf("counters moved: %+v", got)
	}
}

func addrsOf(r *hubv1.DomainTestResult) []string {
	var out []string
	for _, a := range r.Answers {
		if a.Type == "A" {
			out = append(out, a.Data)
		}
	}
	return out
}

// The client label picks the client stack, and an absent one is the identity "no client".
func TestDomainTestClientLabelSelectsTheClientStack(t *testing.T) {
	w, _ := recWorld(t)
	// G: base B lets www.example.com through; the client "kid" blocks it.
	if r := domainTest(t, w, epG, "www.example.com", 1, ""); r.Action != commonv1.Action_ACTION_BYPASS {
		t.Errorf("no client: %v", r.Action)
	}
	r := domainTest(t, w, epG, "www.example.com", 1, "kid")
	if r.Action != commonv1.Action_ACTION_BLOCK || r.Stage != commonv1.Stage_STAGE_RULE {
		t.Errorf("client kid: %v %v", r.Action, r.Stage)
	}
}

// soft_disabled has no profile and answers truly; a cut Endpoint gets the SERVFAIL a query
// gets, no action, and the true reason.
func TestDomainTestSoftDisabledDegradedAndSystemNames(t *testing.T) {
	w, _ := recWorld(t)
	r := domainTest(t, w, epD, "www.example.com", 1, "")
	if r.Stage != commonv1.Stage_STAGE_SOFT_DISABLED || r.Action != commonv1.Action_ACTION_BYPASS || len(addrsOf(r)) == 0 {
		t.Errorf("soft_disabled: %+v", r)
	}
	r = domainTest(t, w, epH, "www.example.com", 1, "")
	if r.Stage != commonv1.Stage_STAGE_DEFAULT || r.DecisionRef != "degraded" || r.Rcode != uint32(dns.RcodeServerFailure) ||
		r.Action != commonv1.Action_ACTION_UNSPECIFIED || len(r.Answers) != 0 || len(r.Trace) != 1 || r.Trace[0].Detail != "cut: no usable profile binding" {
		t.Errorf("degraded: %+v", r)
	}
	// Step 2: a panel hostname is answered by the system, whatever the profile says.
	r = domainTest(t, w, epA, "panel.example.org", 1, "")
	if r.Stage != commonv1.Stage_STAGE_SYSTEM || r.DecisionRef != "system" || r.Action != commonv1.Action_ACTION_BYPASS {
		t.Errorf("system name: %+v", r)
	}
	// Step 3: the zone's own name has no decision to name.
	r = domainTest(t, w, epA, testZone, 1, "")
	if r.Error != "" || r.Stage != commonv1.Stage_STAGE_UNSPECIFIED || r.Action != commonv1.Action_ACTION_UNSPECIFIED || r.DecisionRef != "" {
		t.Errorf("zone apex: %+v", r)
	}
}

// A Redirect that would write a Grant writes none for a test, and the same name asked as a
// query does write one.
func TestDomainTestWritesNoGrant(t *testing.T) {
	w, g, rec := newProxyWorld(t)
	r := domainTest(t, w, epP1, "pub.example.com", 1, "")
	if r.Action != commonv1.Action_ACTION_REDIRECT || r.Location != 5 {
		t.Fatalf("the test of a Redirect: %+v", r)
	}
	if n := g.Table().Holders(); n != 0 {
		t.Fatalf("the test wrote %d Grants", n)
	}
	if n := len(rec.of(sock.TypeGrantOut)); n != 0 {
		t.Fatalf("the test forwarded %d Grants to the pair node", n)
	}
	// A control: the query path does write one for the same Endpoint and name.
	w.dot(epP1, "pub.example.com", dns.TypeA)
	if g.Table().Holders() != 1 {
		t.Fatal("the query did not write a Grant: the check above proves nothing")
	}
}
