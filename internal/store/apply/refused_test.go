package apply_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"

	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/apply"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// badBlob is a profile blob whose bytes hash to their name and do not open.
func badBlob(t *testing.T, token string) []byte {
	t.Helper()
	b := append([]byte(nil), storetest.Blob(t, token)...)
	b[0] = 'X'
	return b
}

func testPage(t *testing.T, title string) []byte {
	t.Helper()
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(&policyv1.BlockPage{
		Title: title, ProfileId: bytes.Repeat([]byte{7}, 16), UnblockMode: policyv1.UnblockMode_UNBLOCK_MODE_NONE})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func pageRef(d []byte) *policyv1.BlobRef {
	ref := storetest.Ref(d)
	ref.Kind = policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE
	return ref
}

func (e *env) state() *store.Applied {
	var out *store.Applied
	e.a.Inspect(func(a *store.Applied) { out = a.Clone() })
	return out
}

// bound is the profile hash the image dns reads binds Endpoint id to, and whether that
// Endpoint is degraded.
func (e *env) bound(id byte) ([]byte, bool) {
	e.t.Helper()
	ep, ok := e.current().ByEndpointID(key16(id))
	if !ok {
		e.t.Fatalf("no endpoint %d in the image", id)
	}
	return ep.Record.Base.Profile1Hash, ep.Degraded
}

func ref(d []byte) []byte { h := storetest.Hash(d); return h[:] }

// refusals is a node whose build "build-1" refused blobs that in truth open. No test can
// make this build's decoder wrong, so the state is written as that build would have left
// it: the good bytes in quarantine/ under a verdict. Endpoint 1 kept its previous binding
// to a, Endpoint 2 (another tenant) has none and is degraded, a block page is refused, and
// Endpoint 3 is a tenant that nothing happened to.
type refusals struct {
	e                    *env
	a, b, c, other, page []byte
}

func newRefusals(t *testing.T) *refusals {
	t.Helper()
	e := newEnv(t)
	e.decoder = "build-1"
	e.reopen()
	r := &refusals{e: e, a: e.blob("a.example.com"), b: storetest.Blob(t, "b.example.com"), c: storetest.Blob(t, "c.example.com"),
		other: e.blob("other.example.com"), page: testPage(t, "Blocked")}
	e.mustApply(putEntry([][]byte{r.a, r.other}, storetest.Endpoint(1, r.a), storetest.Endpoint(3, r.other)))

	st, _, err := e.root.LoadApplied()
	if err != nil {
		t.Fatal(err)
	}
	q := st.Q
	st.Refused = map[[32]byte]*policyv1.BlobRef{}
	for _, d := range [][]byte{r.b, r.c, r.page} {
		h := storetest.Hash(d)
		q.Quarantined[h] = reason.BadSection
		st.Refused[h] = storetest.Ref(d)
		if err := os.WriteFile(e.root.QuarantinePath(h), d, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	st.Refused[storetest.Hash(r.page)] = pageRef(r.page)
	e2 := storetest.Endpoint(2, r.c)
	q.Endpoints[key16(2)], q.Degraded[key16(2)] = e2, true
	// The put of Endpoint 9, which has since been deleted: it must not come back.
	st.Blocked = map[[16]byte]*policyv1.EndpointRecord{key16(1): storetest.Endpoint(1, r.b), key16(2): e2, key16(9): storetest.Endpoint(9, r.b)}
	if err := e.root.SaveApplied(st); err != nil {
		t.Fatal(err)
	}
	e.reopen() // the same build: nothing is judged, and the image is that of this state
	if got := e.state(); len(got.Q.Quarantined) != 3 {
		t.Fatalf("the same build judged again: %v", got.Q.Quarantined)
	}
	e.hub = storetest.NewHub() // the panel is gone from here on
	return r
}

// check holds the node to the state after the second look.
func (r *refusals) check(t *testing.T) {
	t.Helper()
	e := r.e
	for id, want := range map[byte][]byte{1: r.b, 2: r.c, 3: r.other} {
		if h, degraded := e.bound(id); degraded || !bytes.Equal(h, ref(want)) {
			t.Fatalf("endpoint %d: degraded %v, bound to %x", id, degraded, h[:4])
		}
	}
	st := e.state()
	if len(st.Q.Quarantined) != 0 || len(st.Refused) != 0 || len(st.Blocked) != 0 || len(st.Q.Wanted) != 0 || len(st.Q.Pending) != 0 {
		t.Fatalf("left over: %v %v %v %v %v", st.Q.Quarantined, st.Refused, st.Blocked, st.Q.Wanted, st.Q.Pending)
	}
	if st.Decoder != "build-2" || !st.Q.BlockPages[storetest.Hash(r.page)] {
		t.Fatalf("decoder %q, page held %v", st.Decoder, st.Q.BlockPages[storetest.Hash(r.page)])
	}
	if _, ok := st.Q.Endpoints[key16(9)]; ok {
		t.Fatal("a deleted Endpoint came back")
	}
	for _, d := range [][]byte{r.b, r.c, r.page} {
		h := storetest.Hash(d)
		if !e.root.BlobIntact(h) {
			t.Fatalf("blob %x is not held", h[:4])
		}
		if _, err := os.Stat(e.root.QuarantinePath(h)); err == nil {
			t.Fatalf("the set-aside copy of %x stayed", h[:4])
		}
	}
}

// A build that opens what an older one refused switches the Endpoints to the puts the
// refusal held back, from the set-aside copies, with the hub out of reach. Mutations
// caught: no second look, the blocked put not kept or not made pending, the kind not kept
// (the page would be judged as a profile), a fetch from the hub, the result not saved.
func TestANewBuildRecoversRefusedBlobsWithTheHubGone(t *testing.T) {
	skipWindows(t)
	r := newRefusals(t)
	r.e.decoder = "build-2"
	r.e.reopen()
	if r.e.rep.RejudgeErr != nil {
		t.Fatal(r.e.rep.RejudgeErr)
	}
	r.check(t)
	if r.e.hub.Opens != 0 {
		t.Fatalf("the second look asked the hub %d times", r.e.hub.Opens)
	}
	r.e.reopen()
	r.check(t)
}

// The second look also reads blobs/, and waits for what is nowhere. The verdicts are of two
// good profiles of two tenants: the bytes of the first are only in blobs/ (a Retry that read
// them from there sets nothing aside), so its Endpoint is served at the start with the hub not
// giving them; those of the second are gone, so its Endpoint waits, its cut counts as waiting
// and a Retry fetches them. A third binds bytes that are no profile and stays cut. Mutations
// caught: only quarantine/ read, no wait for a gone blob, a still refused profile let through.
func TestTheSecondLookReadsBlobsAndWaitsForAGoneOne(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	e.decoder = "build-1"
	e.reopen()
	one, two := e.blob("one.example.com"), e.blob("two.example.com")
	junk := []byte("bytes that hash to their name and are no profile")
	e.hub.Add(junk)
	e.mustApply(putEntry([][]byte{one, two, junk},
		storetest.Endpoint(1, one), storetest.Endpoint(2, two), storetest.Endpoint(3, junk)))
	h1, h2 := storetest.Hash(one), storetest.Hash(two)

	st, _, err := e.root.LoadApplied()
	if err != nil {
		t.Fatal(err)
	}
	for id, d := range map[byte][]byte{1: one, 2: two} {
		h := storetest.Hash(d)
		delete(st.Q.Profiles, h)
		st.Q.Quarantined[h] = reason.BadMagic
		st.Refused[h] = storetest.Ref(d)
		st.Q.Degraded[key16(id)] = true
		st.Blocked[key16(id)] = storetest.Endpoint(id, d)
	}
	if err := e.root.SaveApplied(st); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(e.root.BlobPath(h2)); err != nil {
		t.Fatal(err)
	}
	e.hub.Remove(h1)
	e.decoder = "build-2"
	e.reopen()

	var cuts []apply.Cut
	look := func() { e.a.Inspect(func(a *store.Applied) { cuts = apply.CutEndpoints(a) }) }
	look()
	if len(cuts) != 2 || cuts[0].Endpoint != key16(2) || cuts[1].Endpoint != key16(3) {
		t.Fatalf("after the start: %+v", cuts)
	}
	if !cuts[0].Waiting || cuts[0].Reason != reason.HashMismatch || cuts[1].Waiting || cuts[1].Reason == reason.HashMismatch {
		t.Fatalf("%+v", cuts)
	}
	if h, degraded := e.bound(1); degraded || !bytes.Equal(h, ref(one)) || !e.root.BlobIntact(h1) {
		t.Fatal("endpoint 1 is not served from the file in blobs/")
	}
	if res := e.a.Retry(context.Background()); res.Err != nil {
		t.Fatalf("%+v", res)
	}
	look()
	if len(cuts) != 1 || cuts[0].Endpoint != key16(3) {
		t.Fatalf("after the Retry: %+v", cuts)
	}
}

// Every write of that start, cut in turn. A cut that takes the rest of the writes with it
// stands for a crash; a single failed write for a full disk. Neither stops the node, the
// state on disk is always the old one or the new one, and the next start finishes the job.
// Mutations caught: set-aside files trimmed or verdicts dropped before the save, an image
// build that fails the start, a sweep by the state in memory after a save that did reach
// the disk.
func TestACutAtEveryWriteOfTheSecondLook(t *testing.T) {
	skipWindows(t)
	writes := 0
	{
		r := newRefusals(t)
		r.e.decoder = "build-2"
		r.e.hook = func(string, fsx.Step) error { writes++; return nil }
		r.e.reopen()
		r.check(t)
	}
	if writes < 15 {
		t.Fatalf("only %d writes recorded", writes)
	}
	for _, crash := range []bool{true, false} {
		for i := 0; i < writes; i++ {
			t.Run(fmt.Sprintf("crash=%v write %02d", crash, i), func(t *testing.T) {
				t.Parallel()
				r := newRefusals(t)
				r.e.decoder = "build-2"
				n := 0
				r.e.hook = func(string, fsx.Step) error {
					defer func() { n++ }()
					if n == i || (crash && n > i) {
						return fsx.ErrInjected
					}
					return nil
				}
				if err := r.e.tryReopen(); err != nil {
					t.Fatalf("the cut stopped the node: %v", err)
				}
				r.e.hook = nil

				st, rep, err := r.e.root.LoadApplied()
				if err != nil || rep.Fresh || len(rep.Lost) != 0 {
					t.Fatalf("%v %+v", err, rep)
				}
				before := st.Decoder == "build-1" && len(st.Q.Quarantined) == 3 && len(st.Blocked) == 3
				after := st.Decoder == "build-2" && len(st.Q.Quarantined) == 0 && len(st.Q.Profiles) == 4
				if !before && !after {
					t.Fatalf("a half state: decoder %q, %d verdicts", st.Decoder, len(st.Q.Quarantined))
				}
				r.e.reopen() // the restart
				r.check(t)
			})
		}
	}
}

// An image that cannot be built after the second look is built by the next call, and the
// node runs meanwhile, also through a restart before the disk recovers, which finds the
// result saved already and judges nothing. Mutations caught: no rebuild owed, an image that
// cannot be built stopping every start but the one that judged.
func TestAFailedImageBuildAfterTheSecondLookIsMadeGoodLater(t *testing.T) {
	skipWindows(t)
	r := newRefusals(t)
	r.e.decoder = "build-2"
	images := string(filepath.Separator) + store.DirImage + string(filepath.Separator)
	r.e.hook = func(p string, _ fsx.Step) error {
		if strings.Contains(p, images) {
			return fsx.ErrInjected
		}
		return nil
	}
	r.e.reopen()
	for start := range 2 {
		if start > 0 {
			if err := r.e.tryReopen(); err != nil {
				t.Fatalf("the second start: %v", err)
			}
		}
		if r.e.rep.Image != apply.ImageStale || r.e.rep.ImageErr == nil {
			t.Fatalf("start %d: image %v, %v", start, r.e.rep.Image, r.e.rep.ImageErr)
		}
		if h, _ := r.e.bound(1); !bytes.Equal(h, ref(r.a)) {
			t.Fatal("the failing build changed the image")
		}
	}
	r.e.hook = nil
	res := r.e.a.Retry(context.Background())
	if res.Image == "" || res.ImageErr != nil {
		t.Fatalf("%+v", res)
	}
	r.check(t)
}

// A second look that cannot stage its bytes ends no verdict: the state stays as loaded
// and the next start tries again. Mutation: the result saved although a blob was never
// looked at, which would leave it to the hub.
func TestASecondLookThatCannotStageKeepsTheVerdicts(t *testing.T) {
	skipWindows(t)
	r := newRefusals(t)
	r.e.decoder = "build-2"
	r.e.hook = func(p string, _ fsx.Step) error {
		if filepath.Base(filepath.Dir(p)) == "incoming" {
			return fsx.ErrInjected
		}
		return nil
	}
	r.e.reopen()
	st := r.e.state()
	if r.e.rep.RejudgeErr == nil || st.Decoder != "build-1" || len(st.Q.Quarantined) != 3 || len(st.Blocked) != 3 {
		t.Fatalf("err %v, decoder %q, %d verdicts", r.e.rep.RejudgeErr, st.Decoder, len(st.Q.Quarantined))
	}
	r.e.hook = nil
	r.e.reopen()
	r.check(t)
}

// A blob that is still bad stays refused under the new build, is reported to nobody a
// second time, and is not read again by the next start of that build. The refusals are
// made by real Applies, so this is also what an entry records: the kind, the size and the
// put held back, for each of two tenants. Mutations caught: nothing recorded at the
// refusal, the build's name not saved or not compared, the second refusal reported.
func TestAStillBadBlobStaysRefusedAndIsNotReadAgain(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	e.decoder = "build-1"
	e.reopen()
	good, bad := e.blob("good.example.com"), badBlob(t, "bad.example.com")
	badPage := []byte("not a block page")
	e.hub.Add(bad)
	e.hub.Add(badPage)
	e.mustApply(putEntry([][]byte{good}, storetest.Endpoint(1, good)))
	ent := putEntry([][]byte{bad}, storetest.Endpoint(1, bad), storetest.Endpoint(2, bad))
	ent.PutBlobs = append(ent.PutBlobs, pageRef(badPage))
	e.mustApply(ent)

	bh, ph := storetest.Hash(bad), storetest.Hash(badPage)
	check := func(decoder string) {
		t.Helper()
		st := e.state()
		if st.Decoder != decoder || len(st.Q.Quarantined) != 2 || len(st.Q.Pending) != 0 || len(st.Q.Wanted) != 0 {
			t.Fatalf("decoder %q, verdicts %v, pending %v, wanted %v", st.Decoder, st.Q.Quarantined, st.Q.Pending, st.Q.Wanted)
		}
		if st.Refused[bh].GetKind() != policyv1.BlobKind_BLOB_KIND_PROFILE || st.Refused[bh].GetSize() != uint64(len(bad)) ||
			st.Refused[ph].GetKind() != policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE {
			t.Fatalf("refused %v", st.Refused)
		}
		if len(st.Blocked) != 2 || !proto.Equal(st.Blocked[key16(1)], storetest.Endpoint(1, bad)) || !proto.Equal(st.Blocked[key16(2)], storetest.Endpoint(2, bad)) {
			t.Fatalf("blocked %v", st.Blocked)
		}
		if h, degraded := e.bound(1); degraded || !bytes.Equal(h, ref(good)) {
			t.Fatal("endpoint 1 lost its previous binding")
		}
		if _, degraded := e.bound(2); !degraded {
			t.Fatal("endpoint 2 has no binding")
		}
		for _, h := range [][32]byte{bh, ph} {
			if _, err := os.Stat(e.root.QuarantinePath(h)); err != nil {
				t.Fatalf("set-aside copy: %v", err)
			}
		}
	}
	check("build-1")

	staged := 0
	e.hook = func(p string, s fsx.Step) error {
		if filepath.Base(filepath.Dir(p)) == "incoming" && s == fsx.StepCreate {
			staged++
		}
		return nil
	}
	e.decoder = "build-2"
	e.reopen()
	if staged != 2 {
		t.Fatalf("the new build looked at %d blobs, want 2", staged)
	}
	check("build-2")
	if res := e.a.Retry(context.Background()); len(res.Report.Quarantined) != 0 {
		t.Fatalf("reported a second time: %+v", res.Report)
	}
	staged = 0
	e.reopen()
	if staged != 0 {
		t.Fatalf("a start of the same build looked at %d blobs", staged)
	}
	check("build-2")
}

// A verdict on a profile nothing binds is dropped by the new build: once loaded nothing
// would ever delete the blob. Mutation: every verdict requeued.
func TestAVerdictNothingBindsIsDroppedByANewBuild(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	e.decoder = "build-1"
	e.reopen()
	bad := badBlob(t, "bad.example.com")
	bh := e.hub.Add(bad)
	e.mustApply(putEntry([][]byte{bad}))
	if st := e.state(); len(st.Q.Quarantined) != 1 {
		t.Fatalf("%v", st.Q.Quarantined)
	}
	e.decoder = "build-2"
	e.reopen()
	st := e.state()
	if len(st.Q.Quarantined) != 0 || len(st.Refused) != 0 || len(st.Q.Wanted) != 0 {
		t.Fatalf("%v %v %v", st.Q.Quarantined, st.Refused, st.Q.Wanted)
	}
	if _, err := os.Stat(e.root.QuarantinePath(bh)); err == nil {
		t.Fatal("the set-aside copy stayed")
	}
}

// version2 is a node directory as a build that recorded no verdicts left it (../testdata).
type version2 struct {
	a, b, c, missing, page, refusedPage, state []byte
}

func installVersion2(t *testing.T, e *env) version2 {
	t.Helper()
	v := version2{a: storetest.Blob(t, "a.example.com"), b: storetest.Blob(t, "b.example.com"),
		c: storetest.Blob(t, "c.example.com"), missing: storetest.Blob(t, "missing.example.com"),
		page: testPage(t, "Blocked here"), refusedPage: testPage(t, "Blocked there"),
		state: storetest.HexFile(t, filepath.Join("..", "testdata", "state-v2.hex"))}
	for _, d := range [][]byte{v.a, v.b, v.page} {
		if err := e.root.PutBlob(storetest.Hash(d), d); err != nil {
			t.Fatal(err)
		}
	}
	for _, d := range [][]byte{v.c, v.refusedPage} {
		if err := os.WriteFile(e.root.QuarantinePath(storetest.Hash(d)), d, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(e.root.Path(store.DirState, "state.bin"), v.state, 0o600); err != nil {
		t.Fatal(err)
	}
	return v
}

// The first start of this build over an older one's state, with a disk that takes no write,
// and an image that does not match the state: tagged here as a build with another encoding
// would have. The node starts on it. Mutations caught: the old image kept only after a
// second look that succeeded, an image that is not tagged with the encoding of today
// stopping the start.
func TestAnUpgradeStartsWhenNothingCanBeWritten(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	v := installVersion2(t, e)
	st, _, err := e.root.LoadApplied()
	if err != nil {
		t.Fatal(err)
	}
	tag := sha256.Sum256(append([]byte("another encoding of "), v.state...))
	in := image.Input{Seq: st.Q.AppliedSeq, Head: st.Q.Head, Endpoints: st.Q.Endpoints, Claims: st.Q.Claims,
		Degraded: st.Q.Degraded, Profiles: map[[32]byte]bool{}, BlockPages: st.Q.BlockPages,
		Member: st.Member, FreeDNS: st.FreeDNS, Tag: hex.EncodeToString(tag[:])}
	for h := range st.Q.Profiles {
		in.Profiles[h] = true
	}
	old, err := image.Build(e.root.W, e.imagesDir(), in)
	if err != nil {
		t.Fatal(err)
	}
	if err := image.SetCurrent(e.root.W, e.imagesDir(), old); err != nil {
		t.Fatal(err)
	}

	e.decoder = "build-2"
	e.hook = func(string, fsx.Step) error { return fsx.ErrInjected }
	if err := e.tryReopen(); err != nil {
		t.Fatalf("a full disk kept the node down: %v", err)
	}
	if e.rep.RejudgeErr == nil || e.rep.Image != apply.ImageStale || e.rep.ImageErr == nil || e.currentName() != old {
		t.Fatalf("%+v, current %s", e.rep, e.currentName())
	}

	e.hook = nil
	if res := e.a.Retry(context.Background()); res.ImageErr != nil || res.Image == "" || e.currentName() == old {
		t.Fatalf("the image was not built once the disk was free: %+v", res)
	}
	e.reopen()
	if h, degraded := e.bound(3); degraded || !bytes.Equal(h, ref(v.c)) {
		t.Fatal("the next start did not judge again")
	}
}

// Blobs lost at load on a disk that takes no write: neither the repaired state nor its image
// can be saved, and the node starts all the same, with the other tenant served as before.
// Mutations caught: the save of the repaired state failing the start, the start requiring an
// image of exactly the repaired state.
func TestLostBlobsAndAFullDiskDoNotKeepTheNodeDown(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, b := e.blob("a.example.com"), e.blob("b.example.com")
	e.mustApply(putEntry([][]byte{a, b}, storetest.Endpoint(1, a), storetest.Endpoint(2, b)))
	if err := os.Remove(e.root.BlobPath(storetest.Hash(a))); err != nil {
		t.Fatal(err)
	}
	e.hook = func(string, fsx.Step) error { return fsx.ErrInjected }
	for start := range 2 {
		if err := e.tryReopen(); err != nil {
			t.Fatalf("start %d: %v", start, err)
		}
		if len(e.rep.Load.Lost) != 1 || e.rep.SaveErr == nil || e.rep.Image != apply.ImageStale {
			t.Fatalf("start %d: %+v", start, e.rep)
		}
		if h, degraded := e.bound(2); degraded || !bytes.Equal(h, ref(b)) {
			t.Fatal("tenant B lost its binding")
		}
	}
	e.hook = nil
	if res := e.a.Retry(context.Background()); res.Err != nil || res.ImageErr != nil {
		t.Fatalf("%+v", res)
	}
	e.reopen()
	for id, want := range map[byte][]byte{1: a, 2: b} {
		if h, degraded := e.bound(id); degraded || !bytes.Equal(h, ref(want)) {
			t.Fatalf("endpoint %d after the disk recovered", id)
		}
	}
}

// A swap the last run did not get through leaves an image one entry behind the state. A
// start that cannot build goes on with it, as that run did. With no image at all there is
// nothing for dns, and the start fails. Mutations caught: only an image of the state's seq
// kept, a node starting with no image.
func TestAStartKeepsAnOlderImageAndFailsWithNone(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	a, a2, b := e.blob("a.example.com"), e.blob("a2.example.com"), e.blob("b.example.com")
	e.mustApply(putEntry([][]byte{a, b}, storetest.Endpoint(1, a), storetest.Endpoint(2, b)))
	old := e.currentName()
	e.hook = func(p string, s fsx.Step) error {
		if filepath.Base(p) == image.CurrentLink && s == fsx.StepCreate {
			return fsx.ErrInjected
		}
		return nil
	}
	if res := e.apply(putEntry([][]byte{a2}, storetest.Endpoint(1, a2))); !res.Report.Advanced || res.ImageErr == nil {
		t.Fatalf("%+v", res)
	}
	e.hook = func(string, fsx.Step) error { return fsx.ErrInjected }
	if err := e.tryReopen(); err != nil {
		t.Fatalf("the older image did not carry the start: %v", err)
	}
	if e.a.AppliedSeq() != 2 || e.rep.Image != apply.ImageStale || e.currentName() != old {
		t.Fatalf("seq %d, %+v, current %s", e.a.AppliedSeq(), e.rep, e.currentName())
	}
	if err := os.Remove(filepath.Join(e.imagesDir(), image.CurrentLink)); err != nil {
		t.Fatal(err)
	}
	if err := e.tryReopen(); err == nil {
		t.Fatal("the node started with nothing for dns to serve")
	}
}

// A lost blob makes a Pending from the Endpoint's current record while a newer put is held
// back. When that older blob is then refused, the newer put stays, and a build that opens
// it switches the Endpoint. Mutation caught: the dropped Pending replacing the held put.
func TestARepairedPendingDoesNotReplaceTheHeldBackPut(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	e.decoder = "build-1"
	e.reopen()
	good, other := e.blob("good.example.com"), e.blob("other.example.com")
	p1, p2 := badBlob(t, "older.example.com"), storetest.Blob(t, "newer.example.com")
	h1, h2 := storetest.Hash(p1), storetest.Hash(p2)
	e.mustApply(putEntry([][]byte{good, other}, storetest.Endpoint(1, good), storetest.Endpoint(2, other)))

	// Endpoint 1 is bound to p1, which was once good and is not on disk any more, and the
	// put of p2 was refused.
	st, _, err := e.root.LoadApplied()
	if err != nil {
		t.Fatal(err)
	}
	st.Q.Endpoints[key16(1)] = storetest.Endpoint(1, p1)
	st.Q.Profiles[h1] = st.Q.Profiles[storetest.Hash(good)]
	st.Q.Quarantined[h2] = reason.BadSection
	st.Refused = map[[32]byte]*policyv1.BlobRef{h2: storetest.Ref(p2)}
	st.Blocked = map[[16]byte]*policyv1.EndpointRecord{key16(1): storetest.Endpoint(1, p2)}
	if err := os.WriteFile(e.root.QuarantinePath(h2), p2, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := e.root.SaveApplied(st); err != nil {
		t.Fatal(err)
	}
	e.reopen()
	if got := e.state(); got.Q.Pending[key16(1)] == nil {
		t.Fatalf("the repair made no Pending: %+v", e.rep.Load)
	}
	e.hub.Add(p1)
	if res := e.a.Retry(context.Background()); res.Err != nil || len(res.Report.Quarantined) != 1 {
		t.Fatalf("%+v", res)
	}
	if got := e.state(); !proto.Equal(got.Blocked[key16(1)], storetest.Endpoint(1, p2)) {
		t.Fatalf("blocked %v", got.Blocked)
	}

	e.decoder = "build-2"
	e.reopen()
	for id, want := range map[byte][]byte{1: p2, 2: other} {
		if h, degraded := e.bound(id); degraded || !bytes.Equal(h, ref(want)) {
			t.Fatalf("endpoint %d: degraded %v, bound to %x", id, degraded, h[:4])
		}
	}
}

// A state file of version 2 is judged again at the first start: a degraded Endpoint recovers, and a refused block page
// is told from a profile by its bytes. Mutations caught: an unrecorded kind taken for a
// profile, no blocked put for a degraded Endpoint of an old file.
func TestAVersion2StateIsJudgedAgain(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	v := installVersion2(t, e)
	c, missing, refusedPage := v.c, v.missing, v.refusedPage
	e.decoder = "build-2"
	e.reopen()
	if e.rep.RejudgeErr != nil || e.rep.Load.Corrupt != nil || e.hub.Opens != 0 {
		t.Fatalf("%+v, hub asked %d times", e.rep, e.hub.Opens)
	}
	if h, degraded := e.bound(3); degraded || !bytes.Equal(h, ref(c)) {
		t.Fatal("the degraded Endpoint did not recover")
	}
	if _, degraded := e.bound(4); !degraded {
		t.Fatal("an Endpoint that waits for a blob is no longer degraded")
	}
	st := e.state()
	if len(st.Q.Quarantined) != 0 || !st.Q.BlockPages[storetest.Hash(refusedPage)] || st.Q.Wanted[storetest.Hash(missing)] == nil ||
		len(st.Q.Pending) != 1 || st.Decoder != "build-2" {
		t.Fatalf("%v %v %v %q", st.Q.Quarantined, st.Q.Wanted, st.Q.Pending, st.Decoder)
	}
}

// del_blobs ends a verdict only when nothing binds the hash, the blocked put included;
// a newer put or a delete of the Endpoint ends what was held back. Mutations caught:
// del_blobs never ending a verdict, ending one a blocked put still binds, a blocked put
// that outlives a newer put or its Endpoint.
func TestDelBlobsEndsAVerdictThatNothingBinds(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	good, bad := e.blob("good.example.com"), badBlob(t, "bad.example.com")
	bh := e.hub.Add(bad)
	e.mustApply(putEntry([][]byte{good}, storetest.Endpoint(1, good), storetest.Endpoint(2, good)))
	e.mustApply(putEntry([][]byte{bad}, storetest.Endpoint(1, bad), storetest.Endpoint(2, bad)))
	verdicts := func(want, blocked int) {
		t.Helper()
		st := e.state()
		_, err := os.Stat(e.root.QuarantinePath(bh))
		if len(st.Q.Quarantined) != want || len(st.Refused) != want || len(st.Blocked) != blocked || (err == nil) != (want == 1) {
			t.Fatalf("verdicts %d refused %d blocked %d copy %v", len(st.Q.Quarantined), len(st.Refused), len(st.Blocked), err)
		}
	}
	del := &policyv1.ConfigEntry{DelBlobs: [][]byte{bh[:]}}
	e.mustApply(del)
	verdicts(1, 2) // bound by both blocked puts
	e.mustApply(putEntry(nil, storetest.Endpoint(1, good)))
	verdicts(1, 1)
	e.mustApply(&policyv1.ConfigEntry{DelBlobs: [][]byte{bh[:]}})
	verdicts(1, 1) // still bound by the other tenant's
	e.mustApply(&policyv1.ConfigEntry{DelEndpoints: [][]byte{bytes.Repeat([]byte{2}, 16)}, DelBlobs: [][]byte{bh[:]}})
	verdicts(0, 0)
}

// A blob that is refused only when a Retry fetches it: quarantine drops the pending put,
// and the state keeps it. Mutation: a dropped pending put forgotten.
func TestAPutRefusedByARetryIsKept(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	good, bad := e.blob("good.example.com"), badBlob(t, "bad.example.com")
	e.mustApply(putEntry([][]byte{good}, storetest.Endpoint(1, good)))
	e.mustApply(putEntry([][]byte{bad}, storetest.Endpoint(1, bad))) // the hub does not have it yet
	if st := e.state(); len(st.Q.Pending) != 1 || len(st.Blocked) != 0 {
		t.Fatalf("%v %v", st.Q.Pending, st.Blocked)
	}
	bh := e.hub.Add(bad)
	if res := e.a.Retry(context.Background()); res.Err != nil || len(res.Report.Quarantined) != 1 {
		t.Fatalf("%+v", res)
	}
	st := e.state()
	if len(st.Q.Pending) != 0 || !proto.Equal(st.Blocked[key16(1)], storetest.Endpoint(1, bad)) || st.Refused[bh] == nil {
		t.Fatalf("%v %v %v", st.Q.Pending, st.Blocked, st.Refused)
	}
}

// A snapshot keeps the verdict it carries, and fills the blocked puts from its own
// records, those it could not open itself included. Mutations caught: a snapshot that
// drops the build's name, the kinds or a held-back put.
func TestASnapshotKeepsTheRefusedPuts(t *testing.T) {
	skipWindows(t)
	e := newEnv(t)
	e.decoder = "build-1"
	e.reopen()
	good := e.blob("good.example.com")
	old, fresh := badBlob(t, "old.example.com"), badBlob(t, "fresh.example.com")
	oh, fh := e.hub.Add(old), e.hub.Add(fresh)
	e.mustApply(putEntry([][]byte{good, old}, storetest.Endpoint(1, good), storetest.Endpoint(2, old)))

	res := e.a.ApplySnapshot(context.Background(), &signv1.Snapshot{
		Seq: 9, EntryHash: bytes.Repeat([]byte{9}, 32),
		Blobs:     []*policyv1.BlobRef{storetest.Ref(good), storetest.Ref(old), storetest.Ref(fresh)},
		Endpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, fresh), storetest.Endpoint(2, old)},
	})
	if res.Err != nil || !res.Report.Advanced {
		t.Fatalf("%+v", res)
	}
	st := e.state()
	if st.Decoder != "build-1" || st.Refused[oh] == nil || st.Refused[fh] == nil || len(st.Q.Quarantined) != 2 {
		t.Fatalf("decoder %q refused %v", st.Decoder, st.Refused)
	}
	if !proto.Equal(st.Blocked[key16(1)], storetest.Endpoint(1, fresh)) || !proto.Equal(st.Blocked[key16(2)], storetest.Endpoint(2, old)) {
		t.Fatalf("blocked %v", st.Blocked)
	}
	if h, degraded := e.bound(1); degraded || !bytes.Equal(h, ref(good)) {
		t.Fatal("endpoint 1 lost its previous binding")
	}
}

// A second look whose save fails does not keep the node from freeing the disk: what nothing
// names goes once dns acknowledges an image. What that look may have promoted stays, because
// the save can have reached the disk although it reported an error, as it does here, and the
// next start reads that state. Mutations caught: no file noted after a failed second look
// (an upgrade on a full disk never frees anything), every file noted (the promoted blobs
// are lost).
func TestAFailedSecondLookStillFreesWhatItCannotHavePromoted(t *testing.T) {
	skipWindows(t)
	r := newRefusals(t)
	e := r.e
	stray := storetest.Blob(t, "stray.example.com")
	if err := e.root.PutBlob(storetest.Hash(stray), stray); err != nil {
		t.Fatal(err)
	}
	e.decoder = "build-2"
	e.hook = failStateSync
	e.reopen()
	if e.rep.RejudgeErr == nil || e.rep.Orphans != 1 {
		t.Fatalf("%+v", e.rep)
	}
	e.hook = nil
	e.serve()
	e.a.Retry(context.Background())
	if e.holds(stray) {
		t.Fatal("a file nothing names stayed after an acknowledgement")
	}
	e.reopen()
	if len(e.rep.Load.Lost) != 0 {
		t.Fatalf("a blob the saved state names was deleted: %x", e.rep.Load.Lost)
	}
	r.check(t)
}
