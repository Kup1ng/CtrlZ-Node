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
// a put that the version before it had refused: not before the delay, and also with the hub
// gone. Mutations caught: the agent not passing its version (every verdict stays for ever)
// or no delay (switched during the upgrade watch), the second look never made, or made only
// from the pass that a hub out of reach never lets come round.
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

	switched := func() bool {
		im, err := image.OpenCurrent(filepath.Join(l.cfg.Root, store.DirImage))
		if err != nil {
			t.Fatal(err)
		}
		ep, ok := im.ByEndpointID(id)
		if !ok || ep.Degraded {
			t.Fatalf("the Endpoint lost its binding: found %v, %+v", ok, ep)
		}
		return bytes.Equal(ep.Record.Base.Profile1Hash, h[:])
	}
	l.cfg.Version, l.cfg.LogPoll = "vnext", 50*time.Millisecond
	l.hub.Stop()
	l.start() // the delay of a node
	time.Sleep(time.Second)
	if switched() {
		t.Fatal("switched while the upgrade watch can still put the build before back")
	}
	l.stop()

	l.cfg.RejudgeDelay = 100 * time.Millisecond
	l.start()
	eventuallyWithin(t, 30*time.Second, "the Endpoint switched", switched)
}

// What a start sets aside or drops is said, not only repaired. Mutations caught: a damaged
// state set aside in silence (the node then serves its old image until it has caught up,
// with nothing to say why), and the same for the other files a start gives up on.
func TestADamagedFileAtStartRaisesAnAlert(t *testing.T) {
	for _, c := range []struct{ file, detail string }{
		{filepath.Join(store.DirState, "state.bin"), "the applied state could not be read and was set aside"},
		{filepath.Join(store.DirPush, "used"), "the stored push failed its check and was dropped"},
		{filepath.Join(store.DirConfig, "revocations.json"), "the stored revocations could not be read"},
	} {
		t.Run(filepath.Base(c.file), func(t *testing.T) {
			l := newLab(t)
			if _, err := store.Open(l.cfg.Root, nil); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(l.cfg.Root, c.file), []byte("damaged"), 0o600); err != nil {
				t.Fatal(err)
			}
			l.start()
			if n, got := l.alerts.Count(alert.StateDamaged), l.alerts.Last(alert.StateDamaged); n != 1 || got != c.detail {
				t.Fatalf("%d alerts, the last %q", n, got)
			}
		})
	}
}

// A state.bin that is gone, or an older copy, has the effect of a damaged one and loads
// without a fault: the image ahead of it is what shows it, and at the image's own seq the
// binding the start takes back from it. A new node raises nothing. Mutations caught: only a
// damaged file said, the older copy at the same seq repaired in silence.
func TestAStateBehindTheServedImageRaisesAnAlert(t *testing.T) {
	const behind = "the applied state is missing or older than the served image; dns keeps that image until the node has caught up"
	for _, c := range []struct{ name, detail string }{
		{"missing", behind}, {"older", behind}, {"older at the same seq", "the applied state was repaired at start"},
	} {
		t.Run(c.name, func(t *testing.T) {
			l := newLab(t)
			applyOne(l, storetest.Blob(t, "a.example.com"))
			if n := l.alerts.Count(alert.StateDamaged); n != 0 {
				t.Fatalf("a new node raised %d alerts: %q", n, l.alerts.Last(alert.StateDamaged))
			}
			path := filepath.Join(l.cfg.Root, store.DirState, "state.bin")
			switch c.name {
			case "missing":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
			case "older":
				old, err := os.ReadFile(path)
				if err != nil {
					t.Fatal(err)
				}
				b := storetest.Blob(t, "b.example.com")
				l.addEntry([][]byte{b}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(2, b)}})
				l.start()
				s := l.session()
				_ = s.Send(serverTime())
				_ = s.Send(headNotice(2))
				eventually(t, "entry 2 applied", func() bool { return lastHB(s).AppliedSeq == 2 })
				l.stop()
				if err := os.WriteFile(path, old, 0o600); err != nil {
					t.Fatal(err)
				}
			default:
				// The image serves the Endpoint and the state cuts it, at one seq.
				root, err := store.Open(l.cfg.Root, nil)
				if err != nil {
					t.Fatal(err)
				}
				st, _, err := root.LoadApplied()
				if err != nil {
					t.Fatal(err)
				}
				for id := range st.Q.Endpoints {
					st.Q.Degraded[id] = true
				}
				if err := root.SaveApplied(st); err != nil {
					t.Fatal(err)
				}
			}
			l.start()
			if n, got := l.alerts.Count(alert.StateDamaged), l.alerts.Last(alert.StateDamaged); n != 1 || got != c.detail {
				t.Fatalf("%d alerts, the last %q", n, got)
			}
		})
	}
}

// A second look that fails is made again until it works, and it is said once, not at each
// try. Mutations caught: an alert for every try; the look given up after the first.
func TestALookThatKeepsFailingIsSaidOnce(t *testing.T) {
	l := newLab(t)
	a, b := storetest.Blob(t, "a.example.com"), storetest.Blob(t, "b.example.com")
	applyOne(l, a)
	root, err := store.Open(l.cfg.Root, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, _, err := root.LoadApplied()
	if err != nil {
		t.Fatal(err)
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

	var full atomic.Bool
	var tries atomic.Int32
	state := string(filepath.Separator) + store.DirState + string(filepath.Separator)
	l.cfg.FSHook = func(p string, s fsx.Step) error {
		if full.Load() && strings.Contains(p, state) {
			if s == fsx.StepCreate {
				tries.Add(1)
			}
			return fsx.ErrInjected
		}
		return nil
	}
	l.cfg.Version, l.cfg.LogPoll, l.cfg.RejudgeDelay = "vnext", 50*time.Millisecond, 100*time.Millisecond
	full.Store(true)
	l.start()
	eventuallyWithin(t, 30*time.Second, "three tries", func() bool { return tries.Load() >= 3 })
	if n := l.alerts.Count(alert.StateDamaged); n != 1 {
		t.Fatalf("%d alerts for one fault", n)
	}
	full.Store(false)
	eventuallyWithin(t, 30*time.Second, "the Endpoint switched", func() bool {
		im, err := image.OpenCurrent(filepath.Join(l.cfg.Root, store.DirImage))
		if err != nil {
			t.Fatal(err)
		}
		ep, ok := im.ByEndpointID(id)
		return ok && bytes.Equal(ep.Record.Base.Profile1Hash, h[:])
	})
}

// staleImage saves the state with another free DNS value, so that image/current no longer
// matches it and the next start builds again, as after a cut.
func staleImage(l *lab) {
	l.t.Helper()
	root, err := store.Open(l.cfg.Root, nil)
	if err != nil {
		l.t.Fatal(err)
	}
	st, _, err := root.LoadApplied()
	if err != nil {
		l.t.Fatal(err)
	}
	st.FreeDNS = &policyv1.FreeDns{Version: 9}
	if err := root.SaveApplied(st); err != nil {
		l.t.Fatal(err)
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

	staleImage(l)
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
	// The start finds an image to build and cannot.
	l.hub.SetBlob(storetest.Hash(missing), missing)
	staleImage(l)
	l.cfg.RetryEvery, l.cfg.LogPoll = 50*time.Millisecond, 50*time.Millisecond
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
