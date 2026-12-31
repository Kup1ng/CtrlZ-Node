package apply_test

// What a rollback to the build before, or a lost state, must not cost a tenant: the policy
// an Endpoint was being served with (p4-nodes 7.2a).

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/apply"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
	"github.com/Kup1ng/CtrlZ-Node/internal/upgrade"
)

// While the upgrade watch can still put the build before back, no Endpoint is switched away
// from the binding it has to a blob only this build opens: that build would find no binding
// it can use. Endpoint 2 has no binding to lose, it is cut, so its blob is judged at the
// start, and it alone. Mutations caught: the whole second look made in Open although a delay
// is set, none of it made there (the cut lasts for the wait), made before the delay, not made
// at all, or a restart before it was due losing it.
func TestTheSecondLookWaitsForTheUpgradeWatch(t *testing.T) {
	skipWindows(t)
	r := newRefusals(t)
	e := r.e
	e.decoder, e.after = "build-2", apply.DefaultRejudgeDelay
	held := func() {
		t.Helper()
		if h, degraded := e.bound(1); degraded || !bytes.Equal(h, ref(r.a)) {
			t.Fatalf("endpoint 1 was switched: %x, degraded %v", h[:4], degraded)
		}
		if h, degraded := e.bound(2); degraded || !bytes.Equal(h, ref(r.c)) || e.rep.RejudgeErr != nil {
			t.Fatalf("endpoint 2 is still cut: %x, degraded %v, %v", h[:4], degraded, e.rep.RejudgeErr)
		}
		st := e.state()
		if st.Decoder != "build-1" || len(st.Q.Quarantined) != 2 || len(st.Refused) != 2 || e.root.HasBlob(storetest.Hash(r.b)) {
			t.Fatalf("judged: decoder %q, %d verdicts", st.Decoder, len(st.Q.Quarantined))
		}
		if len(st.Blocked) != 2 || st.Blocked[key16(1)] == nil || st.Blocked[key16(2)] != nil {
			t.Fatalf("held back: %v", st.Blocked)
		}
	}
	for range 2 { // a restart starts the wait again and keeps the look owed
		e.reopen()
		held()
		e.mono = e.mono.Add(apply.DefaultRejudgeDelay - time.Second)
		if _, ran := e.a.JudgeAgain(); ran {
			t.Fatal("judged before the delay passed")
		}
		held()
	}
	e.mono = e.mono.Add(time.Second)
	res, ran := e.a.JudgeAgain()
	if !ran || res.Err != nil || res.ImageErr != nil || res.Image == "" || res.Image != e.currentName() {
		t.Fatalf("ran %v, %+v", ran, res)
	}
	if e.hub.Opens != 0 {
		t.Fatalf("the second look asked the hub %d times", e.hub.Opens)
	}
	r.check(t)
	if _, ran := e.a.JudgeAgain(); ran {
		t.Fatal("judged twice in one run")
	}
	e.reopen()
	r.check(t)
}

// A blob that one tenant is cut for and another tenant's newer put is held back for: the first
// is served with it from the start, the second keeps the binding it has until the wait is
// over, also through a restart that finds no verdict left. A third is cut because its file was
// lost while a refused put is held back: the hub may still give the file, so nothing of it is
// switched. Mutations caught: the held back put dropped or promoted with the verdict, the wait
// not owed any more once no verdict is left, every cut Endpoint taken for one with nothing to
// lose.
func TestACutEndpointDoesNotWaitForTheUpgradeWatch(t *testing.T) {
	skipWindows(t)
	r := newRefusals(t)
	e := r.e
	lost := e.blob("lost.example.com")
	st := e.state()
	st.Q.Endpoints[key16(2)], st.Blocked[key16(2)] = storetest.Endpoint(2, r.b), storetest.Endpoint(2, r.b)
	delete(st.Q.Quarantined, storetest.Hash(r.page))
	st.Q.Endpoints[key16(4)], st.Q.Degraded[key16(4)] = storetest.Endpoint(4, lost), true
	st.Q.Wanted[storetest.Hash(lost)] = storetest.Ref(lost)
	st.Blocked[key16(4)] = storetest.Endpoint(4, r.c)
	if err := e.root.SaveApplied(st); err != nil {
		t.Fatal(err)
	}
	e.decoder, e.after = "build-2", apply.DefaultRejudgeDelay
	e.reopen()
	is := func(when string, id byte, want []byte, cut bool) {
		t.Helper()
		if h, degraded := e.bound(id); degraded != cut || !bytes.Equal(h, ref(want)) {
			t.Fatalf("%s: endpoint %d: degraded %v, bound to %x", when, id, degraded, h[:4])
		}
	}
	is("at the start", 1, r.a, false)
	is("at the start", 2, r.b, false)
	is("at the start", 4, lost, true)
	if st := e.state(); len(st.Q.Quarantined) != 1 || st.Blocked[key16(1)] == nil || st.Blocked[key16(4)] == nil {
		t.Fatalf("verdicts %v, held back %v", st.Q.Quarantined, st.Blocked)
	}

	// Endpoint 4 is deleted, and with it the last verdict.
	c := storetest.Hash(r.c)
	e.mustApply(&policyv1.ConfigEntry{DelEndpoints: [][]byte{bytes.Repeat([]byte{4}, 16)}, DelBlobs: [][]byte{c[:]}})
	if st := e.state(); len(st.Q.Quarantined) != 0 {
		t.Fatalf("verdicts %v: the restart proves nothing", st.Q.Quarantined)
	}
	e.reopen()
	is("after a restart", 1, r.a, false)
	e.mono = e.mono.Add(apply.DefaultRejudgeDelay)
	if res, ran := e.a.JudgeAgain(); !ran || res.Err != nil {
		t.Fatalf("ran %v, %+v", ran, res)
	}
	for _, id := range []byte{1, 2} {
		is("after the wait", id, r.b, false)
	}
	is("after the wait", 3, r.other, false)
}

// A state.bin put back from before an upgrade holds the older build's verdict on a blob that
// the served image binds. When the state reaches the image again during the wait for the
// second look, the first account keeps what the image serves: the file opens here, and a
// verdict nobody has looked at yet must not cut the Endpoint, nor bring back the older binding.
// The second account keeps its own. A snapshot past the floor also gives the blob to two more
// accounts. Endpoint 3, which the image does not have, is served with it at once: the file is
// open. Endpoint 4 has an older binding in the image and keeps it until the second look, as
// the upgrade watch can still put the build before back. Mutations caught: a binding of the
// image refused for a verdict of the state; a blob opened for one Endpoint not looked at for
// the others; a record that is served left held back; Endpoint 4 switched during the wait.
func TestAnOlderVerdictDoesNotCutWhatTheImageServes(t *testing.T) {
	skipWindows(t)
	for _, tc := range []struct {
		gone, snapshot bool // gone: whether the older binding of Endpoint 1 is not there any more
	}{{}, {gone: true}, {snapshot: true}, {gone: true, snapshot: true}} {
		e := newEnv(t)
		e.decoder, e.noSnap = "build-1", true
		e.reopen()
		a, b, c := e.blob("a.example.com"), e.blob("b.example.com"), e.blob("c.example.com")
		e.mustApply(putEntry([][]byte{a, c}, storetest.Endpoint(1, a), storetest.Endpoint(2, c), storetest.Endpoint(4, c)))
		old, _, err := e.root.LoadApplied()
		if err != nil {
			t.Fatal(err)
		}
		second := e.chain.Marshal(t, putEntry([][]byte{b}, storetest.Endpoint(1, b)))
		if res := e.a.ApplyEntry(context.Background(), second); res.Err != nil || !res.Report.Advanced {
			t.Fatalf("%+v", res)
		}
		h := storetest.Hash(b)
		old.Q.Quarantined[h] = reason.BadSection
		old.Refused = map[[32]byte]*policyv1.BlobRef{h: storetest.Ref(b)}
		if err := e.root.SaveApplied(old); err != nil {
			t.Fatal(err)
		}
		if tc.gone {
			// Endpoint 4 keeps c, so only the blob of Endpoint 1's older binding goes.
			if err := os.Remove(e.root.BlobPath(storetest.Hash(a))); err != nil {
				t.Fatal(err)
			}
			e.hub.Remove(storetest.Hash(a))
		}
		e.hub.Remove(h)
		e.decoder, e.after = "build-2", apply.DefaultRejudgeDelay
		e.reopen()
		if e.a.Floor() != 2 || e.a.AppliedSeq() != 1 || len(e.state().Q.Quarantined) != 1 {
			t.Fatalf("floor %d applied %d: the test proves nothing", e.a.Floor(), e.a.AppliedSeq())
		}
		want := map[byte][]byte{1: b, 2: c, 4: c}
		held := 0
		var res apply.Result
		if tc.snapshot {
			want[3], held = b, 1
			res = e.a.ApplySnapshot(context.Background(), &signv1.Snapshot{
				Seq: 9, EntryHash: bytes.Repeat([]byte{9}, 32),
				Blobs: []*policyv1.BlobRef{storetest.Ref(b), storetest.Ref(c)},
				Endpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, b), storetest.Endpoint(2, c),
					storetest.Endpoint(3, b), storetest.Endpoint(4, b)}})
		} else {
			res = e.a.ApplyEntry(context.Background(), second)
		}
		if res.Err != nil || !res.Report.Advanced || len(res.Report.Degraded) != 0 {
			t.Fatalf("%+v: %+v", tc, res)
		}
		check := func(when string) {
			t.Helper()
			for id, want := range want {
				got, degraded := e.bound(id)
				ep, ok := e.current().ByEndpointID(key16(id))
				if degraded || !ok || ep.Degraded || !bytes.Equal(got, ref(want)) || !bytes.Equal(ep.Record.Base.Profile1Hash, ref(want)) {
					t.Fatalf("%+v, %s: endpoint %d degraded %v, bound to %x", tc, when, id, degraded, got[:4])
				}
			}
			st := e.state()
			if len(st.Q.Quarantined) != 0 || len(st.Refused) != 0 {
				t.Fatalf("%+v, %s: verdicts %v", tc, when, st.Q.Quarantined)
			}
			if len(st.Blocked) != held || held == 1 && st.Blocked[key16(4)] == nil {
				t.Fatalf("%+v, %s: held back %v", tc, when, st.Blocked)
			}
		}
		check("at the floor")
		if tc.snapshot {
			e.reopen() // Endpoint 4 is still held back, so the look is still owed
			check("after a restart in the wait")
		}
		e.mono = e.mono.Add(apply.DefaultRejudgeDelay)
		if res, ran := e.a.JudgeAgain(); !ran || res.Err != nil {
			t.Fatalf("%+v: ran %v, %+v", tc, ran, res)
		}
		if tc.snapshot {
			want[4], held = b, 0
		}
		check("after the wait")
		e.reopen()
		check("after a restart")
	}
}

// A verdict of the new build during the wait is not the older build's, although the state is
// still under its name. After a rollback the older build looks again, at the start for the
// tenant that is cut and after the wait for the one that kept its binding. No test can make one
// build refuse what the other opens, so it is the look that is checked, by its reads.
// Mutation caught: the name kept, with which the older build looks at nothing.
func TestAVerdictOfTheWaitIsNotTheOlderBuilds(t *testing.T) {
	skipWindows(t)
	r := newRefusals(t)
	e := r.e
	e.decoder, e.after = "build-2", apply.DefaultRejudgeDelay
	e.reopen()
	bad := badBlob(t, "bad.example.com")
	e.hub.Add(bad)
	e.mustApply(putEntry([][]byte{bad}, storetest.Endpoint(3, bad), storetest.Endpoint(4, bad)))
	if st := e.state(); len(st.Q.Quarantined) != 3 || st.Decoder != "" {
		t.Fatalf("decoder %q, %d verdicts", st.Decoder, len(st.Q.Quarantined))
	}

	staged := 0
	e.hook = func(p string, s fsx.Step) error {
		if filepath.Base(filepath.Dir(p)) == "incoming" && s == fsx.StepCreate {
			staged++
		}
		return nil
	}
	e.decoder = "build-1" // the build before is put back
	e.reopen()
	if staged != 1 {
		t.Fatalf("the start looked at %d blobs, want the one that cuts endpoint 4", staged)
	}
	if h, degraded := e.bound(3); degraded || !bytes.Equal(h, ref(r.other)) {
		t.Fatal("endpoint 3 lost its binding")
	}
	e.mono = e.mono.Add(apply.DefaultRejudgeDelay)
	if res, ran := e.a.JudgeAgain(); !ran || res.Err != nil {
		t.Fatalf("ran %v, %+v", ran, res)
	}
	if st := e.state(); st.Decoder != "build-1" || len(st.Q.Quarantined) != 1 || st.Blocked[key16(3)] == nil || st.Blocked[key16(4)] == nil {
		t.Fatalf("decoder %q, verdicts %v, held back %v", st.Decoder, st.Q.Quarantined, st.Blocked)
	}
}

// With nothing refused there is nothing to wait for and nothing to switch.
func TestNoSecondLookWithNothingRefused(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	e.decoder = "build-1"
	e.reopen()
	a := e.blob("a.example.com")
	e.mustApply(putEntry([][]byte{a}, storetest.Endpoint(1, a)))
	e.decoder, e.after = "build-2", apply.DefaultRejudgeDelay
	e.reopen()
	e.mono = e.mono.Add(apply.DefaultRejudgeDelay)
	if _, ran := e.a.JudgeAgain(); ran || e.state().Decoder != "build-2" {
		t.Fatalf("ran %v, decoder %q", ran, e.state().Decoder)
	}
}

// A second look made later that cannot save ends no verdict and switches nothing, and it is
// still owed: it is made again after another wait, with no restart. Mutation caught: the look
// given up for the run.
func TestALaterSecondLookThatCannotSaveKeepsTheVerdicts(t *testing.T) {
	skipWindows(t)
	r := newRefusals(t)
	e := r.e
	e.decoder, e.after = "build-2", apply.DefaultRejudgeDelay
	e.reopen()
	e.mono = e.mono.Add(apply.DefaultRejudgeDelay)
	e.hook = func(string, fsx.Step) error { return fsx.ErrInjected }
	res, ran := e.a.JudgeAgain()
	if !ran || res.Err == nil {
		t.Fatalf("ran %v, %+v", ran, res)
	}
	e.hook = nil
	if h, _ := e.bound(1); !bytes.Equal(h, ref(r.a)) || e.state().Decoder != "build-1" || len(e.state().Q.Quarantined) != 2 {
		t.Fatalf("a failed look changed the node: decoder %q", e.state().Decoder)
	}
	if _, ran := e.a.JudgeAgain(); ran {
		t.Fatal("made again at once")
	}
	e.mono = e.mono.Add(apply.DefaultRejudgeDelay)
	if res, ran := e.a.JudgeAgain(); !ran || res.Err != nil {
		t.Fatalf("ran %v, %+v", ran, res)
	}
	r.check(t)
	e.reopen()
	r.check(t)
}

// A disk that takes no write at the start and again five minutes later does not leave a tenant
// without DNS until the agent is restarted. The Endpoint that is cut is looked at again soon,
// by itself, since it has no binding a rollback could lose; the other tenant's switch keeps the
// wait. Mutations caught: the look given up after a failure; no early look for the cut ones
// after the start failed, or after the later look failed; the whole look made at that time.
func TestAFailedSecondLookIsMadeAgain(t *testing.T) {
	skipWindows(t)
	const soon = 30 * time.Second
	wait := apply.DefaultRejudgeDelay
	for _, tc := range []struct {
		name  string
		later bool // whether the disk stays full until the whole look has failed too
	}{{name: "the start"}, {name: "the start and the later look", later: true}} {
		r := newRefusals(t)
		e := r.e
		full := func(string, fsx.Step) error { return fsx.ErrInjected }
		e.hook = full
		e.decoder, e.after = "build-2", wait
		start := e.mono
		e.reopen()
		if e.rep.RejudgeErr == nil {
			t.Fatalf("%s: the start could write: the test proves nothing", tc.name)
		}
		at := func(d time.Duration) (apply.Result, bool) {
			e.mono = start.Add(d)
			return e.a.JudgeAgain()
		}
		cut := func() bool {
			_, degraded := e.bound(2)
			return degraded
		}
		if _, ran := at(soon - time.Second); ran {
			t.Fatalf("%s: made again at once", tc.name)
		}
		mended := soon // when the look for the cut Endpoint succeeds
		if tc.later {
			if res, ran := at(soon); !ran || res.Err == nil {
				t.Fatalf("%s: ran %v, %+v", tc.name, ran, res)
			}
			if res, ran := at(wait); !ran || res.Err == nil {
				t.Fatalf("%s: ran %v, %+v", tc.name, ran, res)
			}
			mended = wait + soon
		}
		if !cut() {
			t.Fatalf("%s: not cut: the test proves nothing", tc.name)
		}
		e.hook = nil
		if res, ran := at(mended); !ran || res.Err != nil {
			t.Fatalf("%s: ran %v, %+v", tc.name, ran, res)
		}
		if cut() {
			t.Fatalf("%s: still cut", tc.name)
		}
		if h, _ := e.bound(1); !bytes.Equal(h, ref(r.a)) || len(e.state().Q.Quarantined) != 2 {
			t.Fatalf("%s: more than the cut Endpoint was judged: %x", tc.name, h[:4])
		}
		due := wait // the whole look, when the earlier one was not tried
		if tc.later {
			due = 2 * wait
		}
		if _, ran := at(due - time.Second); ran {
			t.Fatalf("%s: the rest did not wait", tc.name)
		}
		if res, ran := at(due); !ran || res.Err != nil {
			t.Fatalf("%s: ran %v, %+v", tc.name, ran, res)
		}
		r.check(t)
		if _, ran := at(due + wait); ran {
			t.Fatalf("%s: made once more after it worked", tc.name)
		}
	}
}

// When the cut Endpoint's verdict is the only one, the early look after a failed start is the
// whole look: nothing is left to do after the wait. Mutation caught: the whole look made all
// the same, a second image for nothing.
func TestAnEarlyLookThatJudgedEverythingEndsTheWait(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	e.decoder = "build-1"
	e.reopen()
	a, c := e.blob("a.example.com"), storetest.Blob(t, "c.example.com")
	e.mustApply(putEntry([][]byte{a}, storetest.Endpoint(1, a)))
	st := e.state()
	h, cut := storetest.Hash(c), storetest.Endpoint(2, c)
	st.Q.Quarantined[h] = reason.BadSection
	st.Refused = map[[32]byte]*policyv1.BlobRef{h: storetest.Ref(c)}
	st.Q.Endpoints[key16(2)], st.Q.Degraded[key16(2)] = cut, true
	st.Blocked = map[[16]byte]*policyv1.EndpointRecord{key16(2): cut}
	if err := os.WriteFile(e.root.QuarantinePath(h), c, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.root.SaveApplied(st); err != nil {
		t.Fatal(err)
	}
	e.reopen() // the same build: the image is that of this state

	e.hook = func(string, fsx.Step) error { return fsx.ErrInjected }
	e.decoder, e.after = "build-2", apply.DefaultRejudgeDelay
	start := e.mono
	e.reopen()
	if e.rep.RejudgeErr == nil {
		t.Fatal("the start could write: the test proves nothing")
	}
	e.hook = nil
	e.mono = start.Add(30 * time.Second)
	if res, ran := e.a.JudgeAgain(); !ran || res.Err != nil {
		t.Fatalf("ran %v, %+v", ran, res)
	}
	if h, degraded := e.bound(2); degraded || !bytes.Equal(h, ref(c)) || e.state().Decoder != "build-2" {
		t.Fatalf("endpoint 2 degraded %v, bound to %x", degraded, h[:4])
	}
	name := e.currentName()
	e.mono = start.Add(apply.DefaultRejudgeDelay)
	if res, ran := e.a.JudgeAgain(); ran || e.currentName() != name {
		t.Fatalf("looked again with nothing left: %+v", res)
	}
}

// A state.bin copied before a Retry bound an Endpoint is at the seq of the image that Retry
// built, so it sets no floor, and the image built from it at the start would cut what dns
// serves (Plan D167 item 2). An Endpoint the state cuts takes the image's binding when every
// file of it opens; with the file lost it is cut as before. The other account keeps its own.
func TestAStateOfTheSameSeqDoesNotCutWhatTheImageServes(t *testing.T) {
	skipWindows(t)
	for _, lost := range []bool{false, true} {
		e := newEnv(t)
		c := e.blob("c.example.com")
		b := storetest.Blob(t, "b.example.com")
		e.mustApply(putEntry([][]byte{b, c}, storetest.Endpoint(1, b), storetest.Endpoint(2, c)))
		statePath := e.root.Path(store.DirState, "state.bin")
		old, err := os.ReadFile(statePath)
		if err != nil {
			t.Fatal(err)
		}
		e.hub.Add(b)
		if res := e.a.Retry(context.Background()); res.Err != nil || res.ImageErr != nil {
			t.Fatalf("%+v", res)
		}
		if h, degraded := e.bound(1); degraded || !bytes.Equal(h, ref(b)) {
			t.Fatalf("the Retry did not bind: the test proves nothing")
		}
		if err := os.WriteFile(statePath, old, 0o600); err != nil {
			t.Fatal(err)
		}
		if lost {
			if err := os.Remove(e.root.BlobPath(storetest.Hash(b))); err != nil {
				t.Fatal(err)
			}
			e.hub.Remove(storetest.Hash(b))
		}
		for _, when := range []string{"at the start", "after a restart"} {
			e.reopen()
			if e.a.Floor() != 0 || e.a.AppliedSeq() != 1 {
				t.Fatalf("floor %d applied %d", e.a.Floor(), e.a.AppliedSeq())
			}
			if h, degraded := e.bound(1); degraded != lost || !bytes.Equal(h, ref(b)) {
				t.Fatalf("lost %v, %s: endpoint 1 degraded %v, bound to %x", lost, when, degraded, h[:4])
			}
			if h, degraded := e.bound(2); degraded || !bytes.Equal(h, ref(c)) {
				t.Fatalf("lost %v, %s: endpoint 2 degraded %v, bound to %x", lost, when, degraded, h[:4])
			}
			if _, degraded := e.state().Q.Degraded[key16(1)]; degraded != lost {
				t.Fatalf("lost %v, %s: the state marks it %v", lost, when, degraded)
			}
		}
	}
}

// The other way round at one seq: the state was written and the image swap was not reached, so
// the state holds the newer binding and keeps it. The cut Endpoint of another account stays as
// both have it. Mutation caught: the image's binding taken for an Endpoint that is not cut.
func TestAStateAheadOfItsImageKeepsItsOwnBinding(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a := e.blob("a.example.com")
	b, d := storetest.Blob(t, "b.example.com"), storetest.Blob(t, "d.example.com")
	e.mustApply(putEntry([][]byte{a, b}, storetest.Endpoint(1, a), storetest.Endpoint(2, b)))
	e.mustApply(putEntry([][]byte{d}, storetest.Endpoint(1, d)))
	e.hub.Add(d)
	e.hook = func(p string, _ fsx.Step) error {
		if filepath.Base(p) == image.CurrentLink {
			return fsx.ErrInjected
		}
		return nil
	}
	if res := e.a.Retry(context.Background()); res.Err != nil || res.ImageErr == nil {
		t.Fatalf("%+v", res)
	}
	if h, _ := e.bound(1); !bytes.Equal(h, ref(a)) {
		t.Fatal("the image was swapped: the test proves nothing")
	}
	e.hook = nil
	e.reopen()
	if h, degraded := e.bound(1); degraded || !bytes.Equal(h, ref(d)) {
		t.Fatalf("endpoint 1 degraded %v, bound to %x", degraded, h[:4])
	}
	if _, degraded := e.bound(2); !degraded {
		t.Fatal("endpoint 2 has a binding nobody gave")
	}
}

// The delay outlasts the watch by which a failed upgrade is put back. A node resumes a cut
// watch at its boot, when the agent starts its wait again.
func TestTheSecondLookComesAfterTheUpgradeWatch(t *testing.T) {
	if watch := upgrade.WatchSeconds * time.Second; apply.DefaultRejudgeDelay < 3*watch {
		t.Fatalf("delay %v, watch %v", apply.DefaultRejudgeDelay, watch)
	}
}

// What a node holds after a put it refused is a state the build before reads: a file of
// version 2, its bindings the ones served. Mutations caught: the version raised by an apply.
func TestARefusedPutLeavesAStateOfVersion2(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	good, bad := e.blob("good.example.com"), badBlob(t, "bad.example.com")
	e.hub.Add(bad)
	e.mustApply(putEntry([][]byte{good}, storetest.Endpoint(1, good)))
	e.mustApply(putEntry([][]byte{bad}, storetest.Endpoint(1, bad)))
	raw, err := os.ReadFile(e.root.Path(store.DirState, "state.bin"))
	if err != nil {
		t.Fatal(err)
	}
	body, err := fsx.Unseal("CZST", raw)
	if err != nil || binary.LittleEndian.Uint32(body) != 2 {
		t.Fatalf("%v: %x", err, body[:4])
	}
}

// The state is lost under a served image, and a snapshot then names a put this build
// refuses. The Endpoint keeps the binding the image served, in the state and in the image
// built at the floor. Two tenants, so that one's binding is never the other's. Mutations
// caught: previous bindings taken from the empty state alone (the Endpoint is cut), a
// binding of the image given to an Endpoint the snapshot moved on, or to one whose served
// binding this build cannot open.
func TestASnapshotAfterALostStateKeepsTheServedBinding(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, b, b2, rotted := e.blob("a.example.com"), e.blob("b.example.com"), e.blob("b2.example.com"), e.blob("rotted.example.com")
	bad := badBlob(t, "bad.example.com")
	e.hub.Add(bad)
	e.mustApply(putEntry([][]byte{a, b, rotted},
		storetest.Endpoint(1, a), storetest.Endpoint(2, b), storetest.Endpoint(3, rotted)))
	damageState(t, e)
	if err := os.WriteFile(e.root.BlobPath(storetest.Hash(rotted)), []byte("rot"), 0o640); err != nil {
		t.Fatal(err)
	}
	e.hub.Remove(storetest.Hash(rotted))
	e.reopen()
	if e.rep.Load.Corrupt == nil || e.a.Floor() != 1 {
		t.Fatalf("%+v, floor %d", e.rep.Load, e.a.Floor())
	}

	res := e.a.ApplySnapshot(context.Background(), &signv1.Snapshot{
		Seq: 9, EntryHash: bytes.Repeat([]byte{9}, 32),
		Blobs: []*policyv1.BlobRef{storetest.Ref(bad), storetest.Ref(b2)},
		Endpoints: []*policyv1.EndpointRecord{
			storetest.Endpoint(1, bad), storetest.Endpoint(2, b2), storetest.Endpoint(3, bad)},
	})
	if res.Err != nil || res.ImageErr != nil || !res.Report.Advanced || e.a.Floor() != 0 {
		t.Fatalf("%+v", res)
	}
	for id, want := range map[byte][]byte{1: a, 2: b2} {
		if h, degraded := e.bound(id); degraded || !bytes.Equal(h, ref(want)) {
			t.Fatalf("endpoint %d: degraded %v, bound to %x", id, degraded, h[:4])
		}
	}
	if _, degraded := e.bound(3); !degraded {
		t.Fatal("endpoint 3 was given a binding that cannot be opened")
	}
	if st := e.state(); st.Blocked[key16(1)] == nil {
		t.Fatalf("the held back put was not kept: %v", st.Blocked)
	}
}
