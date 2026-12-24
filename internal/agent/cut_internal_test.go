package agent

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/quarantine"
	"github.com/Kup1ng/CtrlZ-Shared/reason"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/apply"
)

func cutOf(ep byte, why string, blob byte, code string) sock.CutEndpoint {
	e := sock.CutEndpoint{Endpoint: bytes.Repeat([]byte{ep}, 16), Why: why, Code: code}
	if blob != 0 {
		e.Blob = bytes.Repeat([]byte{blob}, 32)
	}
	return e
}

func id16(b byte) [16]byte { return [16]byte(bytes.Repeat([]byte{b}, 16)) }

// boundTo is the record of an enabled Endpoint whose base binds the profile of byte blob.
func boundTo(blob byte) *policyv1.EndpointRecord {
	return &policyv1.EndpointRecord{AdminState: commonv1.AdminState_ADMIN_STATE_ENABLED,
		Base: &policyv1.StackRecord{Profile1Hash: bytes.Repeat([]byte{blob}, 32)}}
}

// recordsFor is a state that bears out every entry of the list.
func recordsFor(list ...sock.CutEndpoint) map[[16]byte]*policyv1.EndpointRecord {
	out := map[[16]byte]*policyv1.EndpointRecord{}
	for _, e := range list {
		rec := boundTo(0)
		if len(e.Blob) == 32 {
			rec = boundTo(e.Blob[0])
		}
		out[[16]byte(e.Endpoint)] = rec
	}
	return out
}

type sentReports struct{ all []*hubv1.QuarantineReport }

func (s *sentReports) report(m *hubv1.NodeMessage) {
	s.all = append(s.all, m.GetQuarantineReport())
}

// Each cut Endpoint is reported, once it has been cut for the grace, once an hour with a
// report the hub's validator takes; the state's and dns's lists count once each, and the alert
// says at once how many without naming any. Mutants: a report per Stats; a report with no
// grace; an alert that waits for it; no report for one of the lists; an id in the alert.
func TestCutEndpointsAreAlertedAndReported(t *testing.T) {
	var c cutTracker
	al := &alert.Memory{}
	var sent sentReports
	now := time.Unix(10_000, 0)
	list := []sock.CutEndpoint{cutOf(2, sock.CutDamaged, 7, ""), cutOf(3, sock.CutRefused, 8, string(reason.BadMagic)),
		cutOf(4, sock.CutRecord, 0, ""), cutOf(1, sock.CutMissing, 9, "")}
	c.setState([]apply.Cut{{Endpoint: id16(1), Reason: reason.HashMismatch}}, recordsFor(list...))
	if !c.setDNS(sock.Stats{Cut: list, CutTotal: 4}) || c.setDNS(sock.Stats{Cut: []sock.CutEndpoint{list[1], list[0], list[3], list[2]}, CutTotal: 4}) {
		t.Fatal("the change of the list is not told once")
	}
	if wait := c.publish(now, 41, al, sent.report); len(sent.all) != 0 || wait != cutReportAfter {
		t.Fatalf("%d reports inside the grace, next in %v", len(sent.all), wait)
	}
	if al.Count(alert.EndpointCut) != 1 || al.Last(alert.EndpointCut) != "DNS is cut for 4 endpoints whose policy cannot be read" {
		t.Fatalf("%d %q", al.Count(alert.EndpointCut), al.Last(alert.EndpointCut))
	}
	if strings.Contains(al.Last(alert.EndpointCut), "0101") {
		t.Fatal("the alert names an Endpoint")
	}
	c.publish(now.Add(cutReportAfter), 42, al, sent.report)
	c.publish(now.Add(cutReportAfter+time.Minute), 43, al, sent.report)
	if len(sent.all) != 4 {
		t.Fatalf("%d reports", len(sent.all))
	}
	want := map[byte]reason.Code{1: reason.HashMismatch, 2: reason.HashMismatch, 3: reason.BadMagic, 4: reason.BadSection}
	for _, r := range sent.all {
		if err := wire.ValidateQuarantineReport(r); err != nil {
			t.Fatalf("the hub would refuse it: %v", err)
		}
		if r.Scope != hubv1.Scope_SCOPE_RECORD || r.Section != "policy_cut" || r.Seq != 41 || len(r.Item) != 16 || r.Reason != string(want[r.Item[0]]) {
			t.Fatalf("%+v", r)
		}
	}
	// An hour later what is still cut is reported again, at the seq it was first seen.
	c.publish(now.Add(cutReportAfter+time.Hour), 50, al, sent.report)
	if len(sent.all) != 8 || sent.all[7].Seq != 41 {
		t.Fatalf("%d reports", len(sent.all))
	}
	// Nothing left: the alert is cleared once.
	c.setState(nil, nil)
	c.setDNS(sock.Stats{})
	c.publish(now.Add(2*time.Hour), 51, al, sent.report)
	c.publish(now.Add(2*time.Hour), 51, al, sent.report)
	if al.Cleared(alert.EndpointCut) != 1 || al.Count(alert.EndpointCut) != 1 {
		t.Fatalf("cleared %d", al.Cleared(alert.EndpointCut))
	}
}

// A cut that ends inside the grace, as a new Endpoint's does when the first Retry gets its
// blob, is never reported: its row would stay for ever and could stop a rollout. Mutant: the
// report goes out with the cut.
func TestACutHealedInsideTheGraceIsNotReported(t *testing.T) {
	var c cutTracker
	al := &alert.Memory{}
	var sent sentReports
	now := time.Unix(10_000, 0)
	c.setState([]apply.Cut{{Endpoint: id16(1), Reason: reason.HashMismatch, Waiting: true}}, map[[16]byte]*policyv1.EndpointRecord{id16(1): boundTo(7)})
	c.publish(now, 1, al, sent.report)
	c.setState(nil, nil)
	c.publish(now.Add(time.Second), 2, al, sent.report)
	c.publish(now.Add(time.Hour), 3, al, sent.report)
	if len(sent.all) != 0 || al.Count(alert.EndpointCut) != 1 || al.Cleared(alert.EndpointCut) != 1 {
		t.Fatalf("%d reports, %d alerts", len(sent.all), al.Count(alert.EndpointCut))
	}
}

// A node with more cut Endpoints than the budget stays well under the hub's 60 reports an
// hour, which the other kinds share, counts them all, and names every one of them in turn.
// Mutants: a budget at or over the hub's; the same first ones reported every hour.
func TestCutReportsAreBoundedAndEveryCutGetsATurn(t *testing.T) {
	var c cutTracker
	al := &alert.Memory{}
	var sent sentReports
	const n = 200
	var state []apply.Cut
	records := map[[16]byte]*policyv1.EndpointRecord{}
	for i := 0; i < n; i++ {
		state = append(state, apply.Cut{Endpoint: [16]byte{1, byte(i)}, Reason: reason.HashMismatch})
		records[[16]byte{1, byte(i)}] = boundTo(1)
	}
	for i := 0; i < 1000; i++ {
		records[[16]byte{3, byte(i >> 8), byte(i)}] = boundTo(1)
	}
	list := cutOf(2, sock.CutDamaged, 7, "")
	records[id16(2)] = boundTo(7)
	c.setState(state, records)
	c.setDNS(sock.Stats{Cut: []sock.CutEndpoint{list}, CutTotal: 1000})
	now := time.Unix(10_000, 0)
	c.publish(now, 1, al, sent.report)
	if al.Last(alert.EndpointCut) != "DNS is cut for 1200 endpoints whose policy cannot be read" {
		t.Fatal(al.Last(alert.EndpointCut))
	}
	if cutReportsPerHour > 40 {
		t.Fatalf("%d an hour leaves the other quarantine reports too little of the hub's 60", cutReportsPerHour)
	}
	told := map[string]bool{}
	at := now.Add(cutReportAfter)
	for hour := 0; hour <= n/cutReportsPerHour; hour++ {
		before := len(sent.all)
		c.publish(at, 1, al, sent.report)
		c.publish(at.Add(59*time.Minute), 1, al, sent.report)
		if got := len(sent.all) - before; got != cutReportsPerHour {
			t.Fatalf("hour %d: %d reports", hour, got)
		}
		at = at.Add(time.Hour)
	}
	for _, r := range sent.all {
		told[string(r.Item)] = true
	}
	if len(told) != n+1 {
		t.Fatalf("%d of %d Endpoints named", len(told), n+1)
	}
}

// A clock that ran ahead in the run that wrote the reported set, and was set right before the
// next, does not hold the reports back: a report from ahead counts from now. Mutant: the time
// taken as written, which here keeps the budget of the hour full for a day.
func TestAReportFromAheadOfTheClockDoesNotHoldTheOthersBack(t *testing.T) {
	var file []byte
	al := &alert.Memory{}
	records := map[[16]byte]*policyv1.EndpointRecord{id16(2): boundTo(1)}
	var old []apply.Cut
	for i := range cutReportsPerHour {
		id := [16]byte{1, byte(i)}
		records[id] = boundTo(1)
		old = append(old, apply.Cut{Endpoint: id, Reason: reason.HashMismatch})
	}
	run := func(cuts []apply.Cut, at time.Time) *cutTracker {
		c := &cutTracker{save: func(b []byte) { file = b }}
		c.load(file, at)
		c.setState(cuts, records)
		return c
	}
	now := time.Unix(100_000, 0)
	ahead := now.Add(24 * time.Hour)
	var first sentReports
	c := run(old, ahead)
	c.publish(ahead, 1, al, first.report)
	c.publish(ahead.Add(cutReportAfter), 1, al, first.report)
	if len(first.all) != cutReportsPerHour {
		t.Fatalf("%d reports", len(first.all))
	}

	c = run(append(old, apply.Cut{Endpoint: id16(2), Reason: reason.HashMismatch}), now)
	var second sentReports
	c.publish(now, 2, al, second.report)
	c.publish(now.Add(time.Hour), 2, al, second.report)
	newest := id16(2)
	for _, r := range second.all {
		if bytes.Equal(r.Item, newest[:]) {
			return
		}
	}
	t.Fatalf("the new cut was not reported within an hour (%d reports)", len(second.all))
}

// The reported set outlives the agent: a cut that stands over a restart is reported with the
// seq of its first report, so the hub keeps one row, and not again inside the hour. A cut
// that was gone for longer than it is remembered is a new one. Mutants: the set in memory
// only; the seq of the restart.
func TestARestartRepeatsTheSeqOfAStandingCut(t *testing.T) {
	var file []byte
	now := time.Unix(10_000, 0)
	al := &alert.Memory{}
	state := []apply.Cut{{Endpoint: id16(1), Reason: reason.HashMismatch}}
	records := map[[16]byte]*policyv1.EndpointRecord{id16(1): boundTo(7)}
	run := func() *cutTracker {
		c := &cutTracker{save: func(b []byte) { file = b }}
		c.load(file, now)
		c.setState(state, records)
		return c
	}
	var first sentReports
	c := run()
	c.publish(now, 41, al, first.report)
	now = now.Add(cutReportAfter)
	c.publish(now, 41, al, first.report)
	if len(first.all) != 1 || first.all[0].Seq != 41 {
		t.Fatalf("%+v", first.all)
	}
	var second sentReports
	now = now.Add(time.Minute)
	c = run()
	c.publish(now, 99, al, second.report)
	if len(second.all) != 0 {
		t.Fatalf("reported again inside the hour: %+v", second.all)
	}
	now = now.Add(time.Hour)
	c.publish(now, 99, al, second.report)
	if len(second.all) != 1 || second.all[0].Seq != 41 {
		t.Fatalf("%+v", second.all)
	}
	c.setState(nil, records)
	c.publish(now.Add(cutForget), 99, al, second.report)
	now = now.Add(cutForget)
	c.setState(state, records)
	c.publish(now, 200, al, second.report)
	c.publish(now.Add(cutReportAfter), 201, al, second.report)
	if len(second.all) != 2 || second.all[1].Seq != 200 {
		t.Fatalf("%+v", second.all)
	}
}

// dns is not believed about which Endpoints exist or what they bind: an id the state does not
// hold, a disabled one and a profile the record does not bind cause no report, no alert and no
// write. Mutant: the list of dns is used as it came.
func TestWhatTheStateDoesNotBearOutIsIgnored(t *testing.T) {
	var c cutTracker
	al := &alert.Memory{}
	var sent sentReports
	off := boundTo(7)
	off.AdminState = commonv1.AdminState_ADMIN_STATE_SOFT_DISABLED
	c.setState(nil, map[[16]byte]*policyv1.EndpointRecord{id16(2): off, id16(3): boundTo(8)})
	c.setDNS(sock.Stats{CutTotal: 3, Cut: []sock.CutEndpoint{
		cutOf(1, sock.CutDamaged, 7, ""),    // no such Endpoint
		cutOf(2, sock.CutUnreadable, 7, ""), // not enabled
		cutOf(3, sock.CutUnreadable, 7, ""), // does not bind this profile
	}})
	now := time.Unix(10_000, 0)
	files, _, _ := c.due(now, true)
	c.publish(now, 1, al, sent.report)
	c.publish(now.Add(cutReportAfter), 1, al, sent.report)
	if len(files) != 0 || len(sent.all) != 0 || al.Count(alert.EndpointCut) != 0 {
		t.Fatalf("%d files, %d reports, %d alerts", len(files), len(sent.all), al.Count(alert.EndpointCut))
	}
}

// dns is not trusted with the report: an entry that is not well formed is dropped. Mutant:
// its ids and words are passed to the hub as they came.
func TestAMalformedCutEntryIsDropped(t *testing.T) {
	var c cutTracker
	bad := []sock.CutEndpoint{
		{Endpoint: []byte{1}, Why: sock.CutMissing},
		{Endpoint: bytes.Repeat([]byte{1}, 16), Why: "hello"},
		{Endpoint: bytes.Repeat([]byte{2}, 16), Why: sock.CutMissing, Blob: []byte{1}},
		{Endpoint: bytes.Repeat([]byte{3}, 16), Why: sock.CutRefused, Code: "no such code"},
	}
	c.setState(nil, map[[16]byte]*policyv1.EndpointRecord{id16(1): boundTo(1), id16(2): boundTo(1), id16(3): boundTo(1)})
	c.setDNS(sock.Stats{Cut: bad, CutTotal: 4})
	var sent sentReports
	al := &alert.Memory{}
	c.publish(time.Unix(1000, 0), 1, al, sent.report)
	c.publish(time.Unix(2000, 0), 1, al, sent.report)
	if len(sent.all) != 0 || al.Count(alert.EndpointCut) != 0 {
		t.Fatalf("%d reports, %d alerts", len(sent.all), al.Count(alert.EndpointCut))
	}
}

// A newly waiting Endpoint is retried at once, then with a growing back-off that never passes
// 30 s and is counted from the end of the Retry, and a new one starts it again. The files dns
// named are looked at once each, and a refused profile is not. Mutants: the 60 s wait; no
// back-off; a retry storm; a Retry during a catch-up.
func TestCutRepairSchedule(t *testing.T) {
	var c cutTracker
	now := time.Unix(10_000, 0)
	if files, retry, wait := c.due(now, true); files != nil || retry || wait != 0 {
		t.Fatal("something to do with nothing cut")
	}
	one := apply.Cut{Endpoint: [16]byte{1}, Waiting: true}
	c.setState([]apply.Cut{one, {Endpoint: [16]byte{2}}}, nil)
	if _, retry, _ := c.due(now, false); retry {
		t.Fatal("a Retry during a catch-up")
	}
	_, retry, wait := c.due(now, true)
	if !retry || wait <= 0 || wait > 2*time.Second {
		t.Fatalf("first: %v %v", retry, wait)
	}
	if _, retry, _ = c.due(now, true); retry {
		t.Fatal("retried again at once")
	}
	for i := 0; i < 10; i++ {
		now = now.Add(31 * time.Second)
		_, retry, wait = c.due(now, true)
		if !retry || wait > 30*time.Second {
			t.Fatalf("round %d: %v %v", i, retry, wait)
		}
	}
	if wait < 15*time.Second {
		t.Fatalf("no back-off: %v", wait)
	}
	// The Retry took a minute: the next is not due when it ends.
	now = now.Add(time.Minute)
	c.retried(now)
	if _, retry, _ = c.due(now, true); retry {
		t.Fatal("retried as soon as the last one ended")
	}
	c.setState([]apply.Cut{one}, nil)
	if _, retry, _ = c.due(now, true); retry {
		t.Fatal("the same Endpoint restarted the schedule")
	}
	c.setState([]apply.Cut{one, {Endpoint: [16]byte{3}, Waiting: true}}, nil)
	if _, retry, wait = c.due(now, true); !retry || wait > 2*time.Second {
		t.Fatalf("a new one: %v %v", retry, wait)
	}

	list := []sock.CutEndpoint{cutOf(1, sock.CutDamaged, 7, ""), cutOf(2, sock.CutUnreadable, 7, ""),
		cutOf(3, sock.CutRefused, 8, ""), cutOf(4, sock.CutRecord, 0, ""), cutOf(5, sock.CutMissing, 9, "")}
	c.setState(nil, recordsFor(list...))
	c.setDNS(sock.Stats{Cut: list, CutTotal: 5})
	files, retry, wait := c.due(now, true)
	if retry || wait != repairEvery || len(files) != 2 || files[0].hash[0] != 7 || !files[0].unreadable || files[1].hash[0] != 9 || files[1].unreadable {
		t.Fatalf("%+v %v %v", files, retry, wait)
	}
	if files, _, wait = c.due(now.Add(10*time.Second), true); files != nil || wait != 20*time.Second {
		t.Fatalf("looked at again after 10 s: %+v %v", files, wait)
	}
}

// The files looked at in one repairEvery are bounded, and the rest come after it. Mutant: a
// pass writes every file dns names.
func TestRestoresOfOnePassAreBounded(t *testing.T) {
	var c cutTracker
	var list []sock.CutEndpoint
	for i := byte(1); i <= 40; i++ {
		list = append(list, cutOf(i, sock.CutUnreadable, i, ""))
	}
	c.setState(nil, recordsFor(list...))
	c.setDNS(sock.Stats{Cut: list, CutTotal: 40})
	now := time.Unix(10_000, 0)
	seen := map[byte]bool{}
	for round := range 3 {
		files, _, _ := c.due(now, false)
		for _, f := range files {
			seen[f.hash[0]] = true
		}
		if len(files) != maxRestores {
			t.Fatalf("round %d: %d files", round, len(files))
		}
		if again, _, _ := c.due(now.Add(time.Second), false); again != nil {
			t.Fatalf("round %d: %d more in the same window", round, len(again))
		}
		now = now.Add(repairEvery)
	}
	// The first ones were due again, and the ones never looked at still got in before them.
	if len(seen) != 40 {
		t.Fatalf("%d of 40 files ever looked at", len(seen))
	}
}

// The Retry that holds the log worker ends when interrupted, and one that would start over a
// file that waits to be written again does not start. Mutants: no way to end it; the file
// waits behind it.
func TestARetryIsEndedForNewWork(t *testing.T) {
	var c cutTracker
	now := time.Unix(10_000, 0)
	c.interrupt() // none runs
	ctx, end := c.begin(context.Background(), now)
	if ctx.Err() != nil {
		t.Fatal("ended before it began")
	}
	c.interrupt()
	if ctx.Err() == nil {
		t.Fatal("the Retry runs on")
	}
	end()
	list := []sock.CutEndpoint{cutOf(1, sock.CutDamaged, 7, "")}
	c.setState(nil, recordsFor(list...))
	c.setDNS(sock.Stats{Cut: list, CutTotal: 1})
	if !c.newFile(now) {
		t.Fatal("the file is not news")
	}
	ctx, end = c.begin(context.Background(), now)
	defer end()
	if ctx.Err() == nil {
		t.Fatal("a Retry starts over a file that waits")
	}
}

// A cut that ended and begins again is a new one: the grace runs from its new start, before a
// report and after one, and the later report keeps the seq of the first so that the hub keeps
// one row. So for a cut of the state and for one dns found. Mutants: the start of the first
// cut is kept, so a cut of a second, hours later, is told at once; the seq goes with it.
func TestACutThatComesBackHasItsGraceAgain(t *testing.T) {
	records := map[[16]byte]*policyv1.EndpointRecord{id16(1): boundTo(7)}
	for name, set := range map[string]func(*cutTracker, bool){
		"state": func(c *cutTracker, cut bool) {
			var state []apply.Cut
			if cut {
				state = []apply.Cut{{Endpoint: id16(1), Reason: reason.HashMismatch}}
			}
			c.setState(state, records)
		},
		"dns": func(c *cutTracker, cut bool) {
			var s sock.Stats
			if cut {
				s = sock.Stats{Cut: []sock.CutEndpoint{cutOf(1, sock.CutUnreadable, 7, "")}, CutTotal: 1}
			}
			c.setState(nil, records)
			c.setDNS(s)
		},
	} {
		var c cutTracker
		al := &alert.Memory{}
		var sent sentReports
		now := time.Unix(10_000, 0)
		pass := func(at time.Duration, cut bool, seq uint64) time.Duration {
			set(&c, cut)
			return c.publish(now.Add(at), seq, al, sent.report)
		}
		pass(0, true, 40)
		pass(time.Second, false, 40)
		if wait := pass(time.Hour, true, 41); len(sent.all) != 0 || wait != cutReportAfter {
			t.Fatalf("%s: %d reports at the first sight of the second cut, next in %v", name, len(sent.all), wait)
		}
		pass(time.Hour+time.Second, false, 41)
		pass(2*time.Hour, true, 42)
		pass(2*time.Hour+cutReportAfter-time.Second, true, 42)
		if len(sent.all) != 0 {
			t.Fatalf("%s: told %v early", name, sent.all)
		}
		pass(2*time.Hour+cutReportAfter, true, 43)
		if len(sent.all) != 1 || sent.all[0].Seq != 42 {
			t.Fatalf("%s: %+v", name, sent.all)
		}
		pass(3*time.Hour, false, 44)
		pass(6*time.Hour, true, 90)
		if len(sent.all) != 1 {
			t.Fatalf("%s: a reported cut that came back is told at once", name)
		}
		pass(6*time.Hour+cutReportAfter, true, 90)
		if len(sent.all) != 2 || sent.all[1].Seq != 42 {
			t.Fatalf("%s: %+v", name, sent.all)
		}
	}
}

// The saved set holds only what the hub was told, so a restart brings back no start of a cut:
// one that lasted a second before it is not told when it comes back, and a reported one is
// judged from its new start. Mutants: an unreported Endpoint is written; the first sight is.
func TestARestartBringsBackNoStartOfACut(t *testing.T) {
	var file []byte
	now := time.Unix(10_000, 0)
	al := &alert.Memory{}
	records := map[[16]byte]*policyv1.EndpointRecord{id16(1): boundTo(7), id16(2): boundTo(7)}
	one := apply.Cut{Endpoint: id16(1), Reason: reason.HashMismatch}
	two := apply.Cut{Endpoint: id16(2), Reason: reason.HashMismatch}
	run := func() *cutTracker {
		c := &cutTracker{save: func(b []byte) { file = b }}
		c.load(file, now)
		return c
	}
	var sent sentReports
	c := run()
	c.setState([]apply.Cut{one, two}, records)
	c.publish(now, 1, al, sent.report)
	c.setState([]apply.Cut{two}, records)
	c.publish(now.Add(time.Second), 1, al, sent.report)
	c.publish(now.Add(cutReportAfter), 1, al, sent.report)
	if len(sent.all) != 1 || bytes.Contains(file, []byte(strings.Repeat("01", 16))) {
		t.Fatalf("%d reports, saved %s", len(sent.all), file)
	}
	c = run()
	c.setState([]apply.Cut{one, two}, records)
	c.publish(now.Add(2*time.Hour), 9, al, sent.report)
	if len(sent.all) != 1 {
		t.Fatalf("told at the first sight after a restart: %+v", sent.all[1:])
	}
	c.publish(now.Add(2*time.Hour+cutReportAfter), 9, al, sent.report)
	seqs := map[byte]uint64{}
	for _, r := range sent.all[1:] {
		seqs[r.Item[0]] = r.Seq
	}
	if len(sent.all) != 3 || seqs[1] != 9 || seqs[2] != 1 {
		t.Fatalf("%d reports, seqs %v", len(sent.all), seqs)
	}
}

// dns lists at most sock.MaxCuts Endpoints in no order, so one left out of a list that is cut
// short has not ended its cut. Mutant: any absence ends it, and with more cuts than a list holds
// few are ever told.
func TestAnEndpointLeftOutOfAShortListIsStillCut(t *testing.T) {
	var c cutTracker
	al := &alert.Memory{}
	var sent sentReports
	now := time.Unix(10_000, 0)
	c.setState(nil, map[[16]byte]*policyv1.EndpointRecord{id16(1): boundTo(7), id16(2): boundTo(8)})
	one, two := cutOf(1, sock.CutDamaged, 7, ""), cutOf(2, sock.CutDamaged, 8, "")
	for _, pass := range []struct {
		at     time.Duration
		listed sock.CutEndpoint
		told   int
	}{{0, one, 0}, {30 * time.Second, two, 0}, {cutReportAfter, one, 1}, {cutReportAfter + 30*time.Second, two, 2}} {
		c.setDNS(sock.Stats{Cut: []sock.CutEndpoint{pass.listed}, CutTotal: 2})
		c.publish(now.Add(pass.at), 1, al, sent.report)
		if len(sent.all) != pass.told {
			t.Fatalf("after %v: %d reports, want %d", pass.at, len(sent.all), pass.told)
		}
	}
}

// The set is written, and the reports are given, with the lock free, and it is written only for
// a report or a forgotten entry: the reader of the dns socket and the Control receive loop take
// that lock, and dns cannot make the agent write by changing its list. Ending a Retry takes
// another lock. Mutants: a write under the lock; a write for each new entry or reason;
// interrupt under the tracker's lock.
func TestTheSetIsWrittenOffTheLockAndOnlyForReports(t *testing.T) {
	var c cutTracker
	now := time.Unix(10_000, 0)
	within := func(what string, f func()) {
		t.Helper()
		done := make(chan struct{})
		go func() { f(); close(done) }()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("waits for a lock: %s", what)
		}
	}
	writes, reports := 0, 0
	c.save = func([]byte) {
		writes++
		within("the reader, during the write", func() { c.newFile(now) })
	}
	report := func(*hubv1.NodeMessage) {
		reports++
		within("the reader, during a report", func() { c.newFile(now) })
	}
	al := &alert.Memory{}
	c.setState(nil, map[[16]byte]*policyv1.EndpointRecord{id16(1): boundTo(7)})
	flip := func(at time.Duration, i int) {
		code := []reason.Code{reason.BadMagic, reason.BadSection}[i%2]
		c.setDNS(sock.Stats{Cut: []sock.CutEndpoint{cutOf(1, sock.CutRefused, 7, string(code))}, CutTotal: 1})
		c.publish(now.Add(at), 1, al, report)
	}
	for i := range 10 {
		flip(time.Duration(i)*time.Second, i)
	}
	if writes != 0 {
		t.Fatalf("%d writes before anything was told", writes)
	}
	for i := range 10 {
		flip(cutReportAfter+time.Duration(i)*time.Second, i)
	}
	if writes != 1 || reports != 1 {
		t.Fatalf("%d writes, %d reports", writes, reports)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	within("interrupt", c.interrupt)
}

// The reader of the dns socket stores the list and wakes the workers. Mutant: it publishes, and
// so reports, alerts and writes on the reader (this Agent has nothing to do that with).
func TestTheSocketReaderOnlyStoresTheList(t *testing.T) {
	a := &Agent{now: func() time.Time { return time.Unix(10_000, 0) }, cutWake: make(chan struct{}, 1), cutTell: make(chan struct{}, 1)}
	a.onDNSCuts(sock.Stats{Cut: []sock.CutEndpoint{cutOf(1, sock.CutDamaged, 7, "")}, CutTotal: 1})
	if len(a.cutTell) != 1 || len(a.cutWake) != 1 || len(a.cuts.dns) != 1 {
		t.Fatalf("tell %d, wake %d, %d listed", len(a.cutTell), len(a.cutWake), len(a.cuts.dns))
	}
}

// A Retry asks for a wrong blob every few seconds, and the hub counts every report against its
// hourly cap. Each failure of the Retries is reported once an hour and all failed fetches
// together stay within their share; a verdict is never held back by it. Mutants: every Retry
// reports; no bound; a verdict dropped with the share spent.
func TestTheFailuresOfRetriesAreReportedOnceAnHour(t *testing.T) {
	now := time.Unix(10_000, 0)
	a := &Agent{now: func() time.Time { return now }}
	failure := func(i int) quarantine.Failure {
		return quarantine.Failure{Scope: quarantine.ScopeBlob, Item: []byte{byte(i)}, Reason: reason.HashMismatch}
	}
	pass := func(failed, verdicts []quarantine.Failure) (int, int) {
		rep := quarantine.Report{Failed: failed, Quarantined: verdicts}
		a.unsaid(&rep)
		return len(rep.Failed), len(rep.Quarantined)
	}
	one := []quarantine.Failure{failure(1)}
	if n, _ := pass(one, nil); n != 1 {
		t.Fatal(n)
	}
	now = now.Add(59 * time.Minute)
	if n, _ := pass(one, nil); n != 0 {
		t.Fatal("the same failure again inside the hour")
	}
	now = now.Add(time.Minute)
	if n, _ := pass(one, nil); n != 1 {
		t.Fatal("not told again after an hour")
	}
	var many []quarantine.Failure
	for i := 10; i < 100; i++ {
		many = append(many, failure(i))
	}
	if n, _ := pass(many, nil); n != retryReportsPerHour-1 {
		t.Fatalf("%d of %d told beside the one already there", n, len(many))
	}
	if _, v := pass(nil, []quarantine.Failure{failure(200)}); v != 1 {
		t.Fatal("a verdict is held back by the share of the failed fetches")
	}
	if retryReportsPerHour+cutReportsPerHour > 50 {
		t.Fatal("the two shares leave the other reports too little of the hub's 60")
	}
}
