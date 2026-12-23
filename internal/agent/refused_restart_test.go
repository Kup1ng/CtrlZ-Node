package agent_test

// Refused blobs and a full disk through the agent itself (p4-nodes 7.2a). The rules are
// tested in internal/store/apply; here it is that the agent wires them.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	"github.com/Kup1ng/CtrlZ-Shared/reason"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/fsx"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// applyOne starts the lab's agent on a log of one entry and stops it once it has applied it.
func applyOne(l *lab, blob []byte) {
	l.t.Helper()
	l.addEntry([][]byte{blob}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, blob)}, PairTable: storetest.Table(3, 0)})
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(headNotice(1))
	eventually(l.t, "entry 1 applied", func() bool { return lastHB(s).AppliedSeq == 1 })
	l.stop()
}

// The agent names its build to apply, so an agent of another version switches an Endpoint to
// a put that the version before it had refused. Mutation caught: the agent not passing its
// version, which leaves every verdict for ever.
func TestANewAgentVersionJudgesRefusedBlobsAgain(t *testing.T) {
	l := newLab(t)
	a, b := storetest.Blob(t, "a.example.com"), storetest.Blob(t, "b.example.com")
	applyOne(l, a)

	// What this version would leave had it refused a put of b: the bytes set aside, the
	// verdict and the put held back.
	root, err := store.Open(l.cfg.Root, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := root.LoadApplied()
	if err != nil {
		t.Fatal(err)
	}
	if st.Decoder != l.cfg.Version {
		t.Fatalf("the state names the build %q, the agent is %q", st.Decoder, l.cfg.Version)
	}
	h, id := storetest.Hash(b), [16]byte(storetest.Endpoint(1, b).EndpointId)
	st.Q.Quarantined[h] = reason.BadSection
	st.Refused = map[[32]byte]*policyv1.BlobRef{h: storetest.Ref(b)}
	st.Blocked = map[[16]byte]*policyv1.EndpointRecord{id: storetest.Endpoint(1, b)}
	if err := os.WriteFile(root.QuarantinePath(h), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := root.SaveApplied(st); err != nil {
		t.Fatal(err)
	}

	l.cfg.Version = "vnext"
	l.start() // the second look is made before New returns
	im, err := image.OpenCurrent(filepath.Join(l.cfg.Root, store.DirImage))
	if err != nil {
		t.Fatal(err)
	}
	ep, ok := im.ByEndpointID(id)
	if !ok || ep.Degraded || !bytes.Equal(ep.Record.Base.Profile1Hash, h[:]) {
		t.Fatalf("the Endpoint did not switch: found %v, %+v", ok, ep)
	}
}

// An agent that cannot build its image at start runs on the one dns has, tells dns of it,
// connects, and says that the publish failed. Mutations caught: the start failing, no alert.
func TestAnAgentThatCannotBuildItsImageStillStarts(t *testing.T) {
	l := newLab(t)
	var full atomic.Bool
	images := string(filepath.Separator) + store.DirImage + string(filepath.Separator)
	l.cfg.FSHook = func(p string, _ fsx.Step) error {
		if full.Load() && strings.Contains(p, images) {
			return fsx.ErrInjected
		}
		return nil
	}
	applyOne(l, storetest.Blob(t, "a.example.com"))
	old, err := image.CurrentName(filepath.Join(l.cfg.Root, store.DirImage))
	if err != nil {
		t.Fatal(err)
	}

	// Another version saves the state under its name, so the image is built again at start.
	l.cfg.Version = "vnext"
	full.Store(true)
	l.start()
	if l.alerts.Count(alert.ImagePublishFailed) == 0 {
		t.Fatal("no alert for the image that could not be built")
	}
	l.attachDNS()
	l.waitDNS("the old image at dns", func() bool { m := l.lastDNS(sock.TypeImage); return m != nil && m.Image.Name == old })
	s := l.session()
	_ = s.Send(serverTime())
	eventually(t, "a Heartbeat", func() bool { return lastHB(s).AppliedSeq == 1 })
}

// A Retry that builds the image a full disk had prevented and then fails its own save must
// still name that image to dns: it is current, and no later Retry has anything to rebuild.
// Mutation caught: the agent dropping the result of a failed Retry, which leaves dns on the
// old image until some commit succeeds, and raises no alert while the publish fails.
func TestAFailedRetryStillSendsTheImageItBuilt(t *testing.T) {
	l := newLab(t)
	var imagesFull, stateFull atomic.Bool
	images := string(filepath.Separator) + store.DirImage + string(filepath.Separator)
	state := string(filepath.Separator) + store.DirState + string(filepath.Separator)
	l.cfg.FSHook = func(p string, _ fsx.Step) error {
		if imagesFull.Load() && strings.Contains(p, images) || stateFull.Load() && strings.Contains(p, state) {
			return fsx.ErrInjected
		}
		return nil
	}
	// The hub does not serve the second blob yet, so it stays wanted.
	a, missing := storetest.Blob(t, "a.example.com"), storetest.Blob(t, "missing.example.com")
	l.addEntry([][]byte{a}, &policyv1.ConfigEntry{PutBlobs: []*policyv1.BlobRef{storetest.Ref(missing)},
		PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, a), storetest.Endpoint(2, missing)}, PairTable: storetest.Table(3, 0)})
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(headNotice(1))
	eventually(t, "entry 1 applied", func() bool { return lastHB(s).AppliedSeq == 1 })
	l.stop()
	current := func() string {
		n, err := image.CurrentName(filepath.Join(l.cfg.Root, store.DirImage))
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	old := current()

	// From here the blob arrives, so every Retry has a state to commit and fails doing it.
	// A new version saves the state and cannot build its image.
	l.hub.SetBlob(storetest.Hash(missing), missing)
	l.cfg.Version, l.cfg.RetryEvery, l.cfg.LogPoll = "vnext", 50*time.Millisecond, 50*time.Millisecond
	imagesFull.Store(true)
	l.start()
	l.attachDNS()
	l.waitDNS("the old image at dns", func() bool { m := l.lastDNS(sock.TypeImage); return m != nil && m.Image.Name == old })
	alerted := l.alerts.Count(alert.ImagePublishFailed)
	eventually(t, "a failed Retry alerts", func() bool { return l.alerts.Count(alert.ImagePublishFailed) > alerted })

	// The image can be written now and the state still cannot. In this order, so that no
	// Retry finds both writable.
	stateFull.Store(true)
	imagesFull.Store(false)
	l.waitDNS("the rebuilt image at dns", func() bool {
		m := l.lastDNS(sock.TypeImage)
		return m != nil && m.Image.Name != old && m.Image.Name == current()
	})
}
