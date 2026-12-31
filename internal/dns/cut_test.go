package dns

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/reason"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/policy"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// wantCut fails unless r is the answer of a cut Endpoint: SERVFAIL with RA and no records.
func wantCut(t *testing.T, label string, r listen.Reply) {
	t.Helper()
	if r.Msg == nil || r.Drop || (r.Status != 0 && r.Status != 200) {
		t.Fatalf("%s: drop=%v status=%d msg=%v", label, r.Drop, r.Status, r.Msg)
	}
	m := r.Msg
	if m.Rcode != dns.RcodeServerFailure || !m.RecursionAvailable || m.Truncated || len(m.Answer) != 0 || len(m.Ns) != 0 {
		t.Fatalf("%s: not the cut answer: %v", label, m)
	}
}

// clockOf gives the world's profile cache a clock the test moves.
func clockOf(w *world) *time.Time {
	now := time.Unix(100000, 0)
	w.h.cfg.Profiles.SetClock(func() time.Time { return now })
	return &now
}

// cold makes the next query of every Endpoint compile and read its files again, as after an
// eviction and a cold profile cache.
func cold(w *world) {
	w.h.cfg.Profiles.Purge()
	w.h.SetImage(w.img)
}

func blobFile(t *testing.T, w *world, name string) string {
	t.Helper()
	p, ok := w.img.ProfilePath(w.profile[name])
	if !ok {
		t.Fatalf("no profile %s in the image", name)
	}
	return p
}

// looked starts a look at the quiet Endpoints and waits for it to end.
func looked(w *world) {
	w.h.CutEndpoints()
	cuts := w.h.srv.Load().cuts
	for end := time.Now().Add(10 * time.Second); cuts.looking.Load(); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			panic("the look at the quiet Endpoints does not end")
		}
	}
}

func listed(w *world, ep byte) *sock.CutEndpoint {
	looked(w)
	list, _ := w.h.CutEndpoints()
	id := epID(ep)
	for i := range list {
		if bytes.Equal(list[i].Endpoint, id[:]) {
			return &list[i]
		}
	}
	return nil
}

// Every transport and every type of a cut Endpoint is SERVFAIL, and nothing is looked up.
// Mutants: PostDefault for a degraded Endpoint (an answer, and a lookup); a cut only for A.
func TestACutEndpointIsServfailOnEveryTransportAndType(t *testing.T) {
	w := newWorld(t)
	types := []uint16{dns.TypeA, dns.TypeAAAA, dns.TypeHTTPS, dns.TypeANY, dns.TypeTXT, dns.TypeMX}
	for _, qt := range types {
		for _, a := range allAskers() {
			wantCut(t, a.name+" "+dns.TypeToString[qt], a.ask(w, epH, "www.example.com", qt))
		}
		wantCut(t, "udp "+dns.TypeToString[qt], w.call(qopt{t: listen.UDP, src: "127.0.0.9", validated: vptr(true)}, "www.example.com", qt))
	}
	if n := w.back.total.Load(); n != 0 {
		t.Fatalf("%d upstream lookups", n)
	}
}

// The Extended DNS Error is Not Ready, without text, and only for a query that sent EDNS.
func TestCutReplyCarriesNotReadyOnlyWithEDNS(t *testing.T) {
	w := newWorld(t)
	dot := qopt{t: listen.DoT, sni: rid(epH) + "." + testZone}
	plain := w.call(dot, "www.example.com", dns.TypeA)
	wantCut(t, "no EDNS", plain)
	if plain.Msg.IsEdns0() != nil {
		t.Fatalf("an OPT nobody asked for: %v", plain.Msg)
	}
	dot.edns = true
	r := w.call(dot, "www.example.com", dns.TypeA)
	wantCut(t, "EDNS", r)
	opt := r.Msg.IsEdns0()
	if opt == nil || len(opt.Option) != 1 {
		t.Fatalf("%v", r.Msg)
	}
	ede, ok := opt.Option[0].(*dns.EDNS0_EDE)
	if !ok || ede.InfoCode != 14 || ede.ExtraText != "" {
		t.Fatalf("%v", opt.Option[0])
	}
}

// Each way a profile or a record can be bad cuts the Endpoint, and the agent is told which.
// Mutant: any of these served by PostDefault, or listed with another reason.
func TestEveryBadStateCutsAndSaysWhy(t *testing.T) {
	junk := []byte("bytes that hash to their name and are no profile")
	junkHash := [32]byte(sha256.Sum256(junk))
	const epRefused, epRecord byte = 11, 12
	build := func() *world {
		return newWorldTuned(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
			put("junk", junk, junkHash)
			addEndpoint(in, record(epRefused, junkHash))
			d, h := mkProfile(t, blob.ActBlock)
			put("rec", d, h)
			bad := record(epRecord, h)
			bad.Schedule = &policyv1.ScheduleRecord{Zone: "Asia/Tehran", Grid: []byte{1}} // a grid of one slot
			addEndpoint(in, bad)
		})
	}
	for _, tc := range []struct {
		name   string
		ep     byte
		why    string
		detail string
		spoil  func(t *testing.T, path string)
	}{
		{"missing", epA, sock.CutMissing, "cut: a profile is missing", func(t *testing.T, p string) { must(t, os.Remove(p)) }},
		{"damaged", epA, sock.CutDamaged, "cut: a profile is damaged", func(t *testing.T, p string) { must(t, os.WriteFile(p, []byte("rotted"), 0o644)) }},
		{"unreadable", epA, sock.CutUnreadable, "cut: a profile cannot be read", func(t *testing.T, p string) {
			must(t, os.Remove(p))
			must(t, os.Mkdir(p, 0o755)) // a read of a directory fails, and not with "no such file"
		}},
		{"refused", epRefused, sock.CutRefused, "cut: a profile was refused", nil},
		{"record", epRecord, sock.CutRecord, "cut: the record does not compile", nil},
	} {
		w := build()
		if tc.spoil != nil {
			tc.spoil(t, blobFile(t, w, "A"))
		}
		wantCut(t, tc.name, w.dot(tc.ep, "www.example.com", dns.TypeA))
		got := listed(w, tc.ep)
		if got == nil || got.Why != tc.why {
			t.Fatalf("%s: listed %+v", tc.name, got)
		}
		switch tc.name {
		case "refused":
			if !bytes.Equal(got.Blob, junkHash[:]) || got.Code == "" || got.Code == string(reason.HashMismatch) {
				t.Fatalf("%s: %+v", tc.name, got)
			}
		case "record":
			if len(got.Blob) != 0 || got.Code != "" {
				t.Fatalf("%s: %+v", tc.name, got)
			}
		default:
			h := w.profile["A"]
			if !bytes.Equal(got.Blob, h[:]) {
				t.Fatalf("%s: blob %x", tc.name, got.Blob)
			}
		}
		r := domainTest(t, w, tc.ep, "www.example.com", 1, "")
		if r.Rcode != uint32(dns.RcodeServerFailure) || len(r.Trace) != 1 || r.Trace[0].Detail != tc.detail || r.DecisionRef != "degraded" {
			t.Fatalf("%s: domain test %+v", tc.name, r)
		}
	}
}

// A file that comes back is served again within the hold, with the filters and with no new
// image, and the Endpoint leaves the list. Mutants: a cut state kept for the life of the
// image; the list never cleared.
func TestACutEndpointIsServedAgainOnceItsFileIsBack(t *testing.T) {
	w := newWorld(t)
	now := clockOf(w)
	p := blobFile(t, w, "A")
	good, err := os.ReadFile(p)
	must(t, err)
	must(t, os.Remove(p))
	wantCut(t, "gone", w.dot(epA, "www.example.com", dns.TypeA))
	if !w.h.CutsChanged() || w.h.CutsChanged() {
		t.Fatal("a new cut must be announced once")
	}
	must(t, os.WriteFile(p, good, 0o644))
	wantCut(t, "within the hold", w.dot(epA, "www.example.com", dns.TypeA))
	*now = now.Add(policy.HoldBad)
	wantA(t, "repaired", w.dot(epA, "www.example.com", dns.TypeA), "0.0.0.0")
	if listed(w, epA) != nil || !w.h.CutsChanged() {
		t.Fatal("still listed, or the change not announced")
	}
}

// One tenant's broken profile is one tenant's outage: the other's answers do not change, with
// a warm cache or a cold one.
func TestOneTenantsBadBlobLeavesTheOtherTenant(t *testing.T) {
	w := newWorld(t)
	wantA(t, "B warm", w.dot(epB, "ads.example.com", dns.TypeA), "0.0.0.0")
	must(t, os.WriteFile(blobFile(t, w, "A"), []byte("rotted"), 0o644))
	for _, state := range []string{"warm", "cold"} {
		if state == "cold" {
			cold(w)
		} else {
			w.h.SetImage(w.img)
		}
		if state == "cold" {
			wantCut(t, "A "+state, w.dot(epA, "www.example.com", dns.TypeA))
		}
		wantA(t, "B blocks "+state, w.dot(epB, "ads.example.com", dns.TypeA), "0.0.0.0")
		wantA(t, "B passes "+state, w.dot(epB, "other.example.com", dns.TypeA), "192.0.2.99")
	}
	if listed(w, epB) != nil || listed(w, epA) == nil {
		t.Fatal("the list names the wrong tenant")
	}
}

// What decides before the policy still decides before the cut: hard_disabled, a revocation,
// Require Authorized IPs, the TC=1 of an unproven claim, system names, the zone's names,
// verify and myip.
func TestWhatComesBeforeTheCut(t *testing.T) {
	w := newWorld(t)
	must(t, os.Remove(blobFile(t, w, "A"))) // A, C, E and F bind it
	wantCut(t, "A", w.dot(epA, "www.example.com", dns.TypeA))
	if rcodeOf(w.dot(epC, "www.example.com", dns.TypeA)) != "REFUSED" {
		t.Error("hard_disabled is not refused first")
	}
	if rcodeOf(w.dot(epE, "www.example.com", dns.TypeA)) != "REFUSED" {
		t.Error("Require Authorized IPs is not first")
	}
	udp := w.call(qopt{t: listen.UDP, src: "127.0.0.1"}, "www.example.com", dns.TypeA)
	if udp.Msg == nil || !udp.Msg.Truncated || udp.Msg.Rcode != dns.RcodeSuccess {
		t.Errorf("an unproven claim over UDP: %+v", udp.Msg)
	}
	if rcodeOf(w.dot(epA, "panel.example.org", dns.TypeA)) != "NOERROR" {
		t.Error("a system name is cut")
	}
	wantA(t, "zone name", w.call(qopt{t: listen.DoT, sni: rid(epA) + "." + testZone}, rid(epA)+"."+testZone, dns.TypeA), "8.8.8.8")
	wantA(t, "verify", w.dot(epA, verifyName(newLabel(t)), dns.TypeA), selfDNSIP)
	wantA(t, "myip", w.dot(epA, "myip."+testZone, dns.TypeA), "127.0.0.1")
	w.h.Revocations().Set([]Revocation{{Kind: policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT, IDs: [][16]byte{epID(epA)}, RevSeq: 8, ExpiresAt: w.now().Add(time.Minute)}})
	if rcodeOf(w.dot(epA, "www.example.com", dns.TypeA)) != "REFUSED" {
		t.Error("a revoked Endpoint is not refused first")
	}
}

// soft_disabled reads no policy: a bad profile does not cut it, its log row keeps its own
// stage and it is not listed. Mutant: degraded tested before soft_disabled.
func TestSoftDisabledIsNotCutByABadProfile(t *testing.T) {
	w, l := recWorld(t)
	must(t, os.Remove(blobFile(t, w, "D")))
	wantA(t, "soft_disabled", w.dot(epD, "www.example.com", dns.TypeA), "192.0.2.20")
	if e := one(t, l, "soft_disabled"); e.Stage != sharedpolicy.StageSoftDisabled || e.Ref.Kind != sharedpolicy.RefNone {
		t.Fatalf("%+v", e)
	}
	if listed(w, epD) != nil || w.h.Counters().Degraded != 0 {
		t.Fatal("a soft_disabled Endpoint is counted as cut")
	}
	r := domainTest(t, w, epD, "www.example.com", 1, "")
	if r.Stage != commonv1.Stage_STAGE_SOFT_DISABLED || r.Rcode != 0 {
		t.Fatalf("%+v", r)
	}
}

// The binding a put could not replace is what the next image still lists (quarantine keeps it,
// apply proves that). dns serves it from that image, after an eviction with a cold profile
// cache, and after a restart.
func TestTheKeptBindingSurvivesANewImageARefillAndARestart(t *testing.T) {
	w := newWorld(t)
	wantA(t, "before", w.dot(epA, "www.example.com", dns.TypeA), "0.0.0.0")
	rec := record(epA, w.profile["A"])
	in := image.Input{Seq: 8, Head: [32]byte{8},
		Endpoints: map[[16]byte]*policyv1.EndpointRecord{epID(epA): rec}, Claims: map[[16]byte]*policyv1.ClaimRecord{},
		Degraded: map[[16]byte]bool{}, Profiles: map[[32]byte]bool{w.profile["A"]: true}, BlockPages: map[[32]byte]bool{},
		Member: storetest.Table(3, 0)}
	name, err := image.Build(&fsx.Writer{}, filepath.Join(w.root, "image"), in)
	must(t, err)
	img2, err := image.Open(filepath.Join(w.root, "image", name))
	must(t, err)
	w.h.SetImage(img2)
	wantA(t, "new image", w.dot(epA, "www.example.com", dns.TypeA), "0.0.0.0")
	w.img = img2
	cold(w)
	wantA(t, "refill", w.dot(epA, "www.example.com", dns.TypeA), "0.0.0.0")
	// A restart: a new Handler with nothing in memory over the same image.
	h, err := New(Config{Resolver: w.res, Reporter: w.rep, Profiles: policy.NewProfiles(8), NeverProxied: neverIR, Now: w.now})
	must(t, err)
	h.SetSettings(w.settings)
	h.SetImage(img2)
	w.h = h
	wantA(t, "restart", w.dot(epA, "www.example.com", dns.TypeA), "0.0.0.0")
}

// A quiet cut Endpoint stays listed while it is still cut, and leaves once a compile without a
// query finds it good: the agent takes one that left the list for a cut that ended. Mutants:
// dropped for being quiet, so a standing cut is read as healed and, when it comes back, as a
// new one; never looked at again, so a healed Endpoint stays listed and is reported to the hub.
func TestAQuietCutEndpointStaysListedUntilItCompiles(t *testing.T) {
	junk := []byte("bytes that hash to their name and are no profile")
	junkHash := [32]byte(sha256.Sum256(junk))
	const ep byte = 11
	w := newWorldTuned(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
		put("junk", junk, junkHash)
		addEndpoint(in, record(ep, junkHash))
	})
	now := clockOf(w)
	p := blobFile(t, w, "A")
	good, err := os.ReadFile(p)
	must(t, err)
	must(t, os.Remove(p))
	wantCut(t, "refused", w.dot(ep, "www.example.com", dns.TypeA))
	wantCut(t, "missing", w.dot(epA, "www.example.com", dns.TypeA))
	if listed(w, ep) == nil || listed(w, epA) == nil || !w.h.CutsChanged() {
		t.Fatal("not listed")
	}
	*now = now.Add(cutKeep + time.Second)
	if listed(w, ep) == nil || listed(w, epA) == nil || w.h.CutsChanged() {
		t.Fatal("a quiet Endpoint that is still cut left the list, or a change is told")
	}
	must(t, os.WriteFile(p, good, 0o644))
	*now = now.Add(cutKeep + time.Second)
	if listed(w, epA) != nil {
		t.Fatal("a quiet Endpoint that is good again stays listed")
	}
	if got := listed(w, ep); got == nil || got.Why != sock.CutRefused || !w.h.CutsChanged() {
		t.Fatalf("the one still cut: %+v", got)
	}
}

// Queries for half of the agent's 90 s, a repair right after the last, then silence: the look
// without a query takes the Endpoint off well before the report is due. Mutant: cutKeep of a
// minute or more, which looks first at second 105 and lets the hub be told of a good file.
func TestARepairAfterTheLastQueryIsSeenBeforeTheReport(t *testing.T) {
	w := newWorld(t)
	now := clockOf(w)
	p := blobFile(t, w, "A")
	good, err := os.ReadFile(p)
	must(t, err)
	must(t, os.Remove(p))
	start := *now
	for s := 0; s <= 45; s += 5 {
		*now = start.Add(time.Duration(s) * time.Second)
		wantCut(t, "cut", w.dot(epA, "www.example.com", dns.TypeA))
		if listed(w, epA) == nil {
			t.Fatal("not listed")
		}
	}
	must(t, os.WriteFile(p, good, 0o644)) // at second 46; nobody asks again
	for s := 50; s <= 70; s += 5 {        // the Stats of every 5 s
		*now = start.Add(time.Duration(s) * time.Second)
		looked(w)
	}
	if listed(w, epA) != nil {
		t.Fatal("still listed 25 s after the repair")
	}
}

type stuckLoader struct {
	calls   atomic.Int32
	release chan struct{}
}

func (l *stuckLoader) Profile([32]byte) (*blob.Profile, error) {
	l.calls.Add(1)
	<-l.release
	return nil, policy.ErrBlobMissing
}

// CutEndpoints is the only call on the telemetry goroutine that could reach the disk, and it
// does not wait for it: with a read that hangs it still returns the list, and starts no second
// look. Mutants: the look runs on the caller (the test stops at its deadline); a look for
// every Stats (two reads).
func TestAHungReadDoesNotHoldTheStats(t *testing.T) {
	w := newWorld(t)
	now := clockOf(w)
	must(t, os.Remove(blobFile(t, w, "A")))
	wantCut(t, "cut", w.dot(epA, "www.example.com", dns.TypeA))
	stuck := &stuckLoader{release: make(chan struct{})}
	w.h.srv.Load().loader = stuck
	*now = now.Add(cutKeep + time.Second)
	done := make(chan int)
	go func() {
		w.h.CutEndpoints()
		for stuck.calls.Load() == 0 {
			time.Sleep(time.Millisecond)
		}
		_, total := w.h.CutEndpoints()
		done <- total
	}()
	select {
	case total := <-done:
		if total != 1 {
			t.Fatalf("%d listed", total)
		}
	case <-time.After(5 * time.Second):
		close(stuck.release)
		t.Fatal("CutEndpoints waits for the read")
	}
	if n := stuck.calls.Load(); n != 1 {
		t.Fatalf("%d reads", n)
	}
	close(stuck.release)
	looked(w)
}

// One look is bounded by the distinct failing files, the longest unasked first. Mutants: no
// bound; the bound on Endpoints that share a file; newest first, so the rest never get a turn.
func TestALookReadsABoundedNumberOfFiles(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newCutList(func() time.Time { return now })
	gen := c.adopt(newWorld(t).img)
	enabled := &policyv1.EndpointRecord{AdminState: commonv1.AdminState_ADMIN_STATE_ENABLED}
	note := func(i int, file byte) {
		c.note(gen, &epState{rec: enabled, id: [16]byte{0xee, byte(i)}, degraded: true, why: sock.CutDamaged, hasBlob: true, blob: [32]byte{file}})
		now = now.Add(time.Millisecond)
	}
	for i := 0; i < maxLookFiles+8; i++ {
		note(i, byte(i))
	}
	note(200, 0) // shares the oldest file
	now = now.Add(cutKeep + time.Second)
	due := c.quiet()
	if len(due) != maxLookFiles+1 || due[0] != ([16]byte{0xee, 0}) || due[len(due)-1] != ([16]byte{0xee, 200}) {
		t.Fatalf("%d due", len(due))
	}
}

// An Endpoint the image marks Degraded has no reason in dns, and the Domain Test does not
// guess one. Mutant: it says the profile is missing, when the agent may have refused it.
func TestADegradedImageEndpointHasANeutralLine(t *testing.T) {
	if got := cutDetail(""); got != "cut: no usable profile binding" {
		t.Fatal(got)
	}
}

// The list outlives images, is bounded with a count of all, tells the agent of as many failed
// profiles as fit, says which Endpoints are due for a look, and takes no word from the image
// before.
func TestCutList(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newCutList(func() time.Time { return now })
	w := newWorld(t)
	gen := c.adopt(w.img)
	enabled := &policyv1.EndpointRecord{AdminState: commonv1.AdminState_ADMIN_STATE_ENABLED}
	const n = sock.MaxCuts + 36
	for i := 0; i < n; i++ {
		st := &epState{rec: enabled, id: [16]byte{0xee, byte(i)}, degraded: true, why: sock.CutDamaged, hasBlob: true, blob: [32]byte{1}}
		if i == n-1 {
			st.blob = [32]byte{2}
		}
		c.note(gen, st)
	}
	list, total := c.snapshot()
	if len(list) != sock.MaxCuts || total != n {
		t.Fatalf("%d of %d", len(list), total)
	}
	seen := map[byte]bool{}
	for _, e := range list {
		seen[e.Blob[0]] = true
	}
	if !seen[1] || !seen[2] {
		t.Fatalf("profiles told: %v", seen)
	}
	// The ones no query asked about for cutKeep are due for a look, and none leaves for that.
	now = now.Add(cutKeep)
	c.note(gen, &epState{rec: enabled, id: [16]byte{0xee, 3}, degraded: true, why: sock.CutDamaged, hasBlob: true, blob: [32]byte{1}})
	now = now.Add(time.Second)
	if due := c.quiet(); len(due) != n-1 {
		t.Fatalf("%d due for a look after %v", len(due), cutKeep)
	}
	if _, total = c.snapshot(); total != n {
		t.Fatalf("after %v: %d", cutKeep, total)
	}
	// An image that no longer serves it, or marks it Degraded itself, or one whose Endpoint
	// is soft_disabled, takes it off; a compile of the image before adds nothing.
	for _, ep := range []byte{epA, epD, epH} {
		c.note(gen, &epState{rec: enabled, id: epID(ep), degraded: true, why: sock.CutMissing})
	}
	next := c.adopt(w.img)
	list, total = c.snapshot()
	if total != 1 || !bytes.Equal(list[0].Endpoint, epA16()) {
		t.Fatalf("after a new image: %d %v", total, list)
	}
	c.note(gen, &epState{rec: enabled, id: [16]byte{0xdd}, degraded: true, why: sock.CutMissing})
	c.note(gen, &epState{rec: enabled, id: epID(epA)})
	if _, total = c.snapshot(); total != 1 {
		t.Fatalf("an old image wrote the list: %d", total)
	}
	c.note(next, &epState{rec: enabled, id: epID(epA)})
	if _, total = c.snapshot(); total != 0 {
		t.Fatalf("a good compile left %d", total)
	}
}

func epA16() []byte { id := epID(epA); return id[:] }

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
