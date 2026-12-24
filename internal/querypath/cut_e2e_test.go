package querypath_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// startFiltering starts the agent of n, gives it entry 1, the NodeConfig and the zone's
// certificate, and returns the session and the two ways a test asks an Endpoint.
func startFiltering(t *testing.T, n *node) (*fakehub.Session, func(byte, string) (*dns.Msg, error), func(byte, string) bool) {
	t.Helper()
	n.startAgent()
	s, err := n.hub.NextSession(15 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Send(serverTime())
	_ = s.Send(nodeConfigMsg(nodeConfig(1, commonv1.ResolveMode_RESOLVE_MODE_RECURSIVE)))
	_ = s.Send(headNotice(1))
	if _, err := s.Wait(60*time.Second, func(m *hubv1.NodeMessage) bool { return m.GetApplyResult().GetSeq() == 1 && m.GetApplyResult().Ok }); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the NodeConfig", func() bool { return lastNodeVersion(s) == 1 })
	_ = s.Send(n.certBundleMsg())
	eventually(t, 30*time.Second, "the zone key", func() bool { return n.keyFiles() >= 1 })

	c := &clients{n: n}
	ask := func(ep byte, name string) (*dns.Msg, error) { return c.dot(rid(ep)+"."+zoneName, q(name, dns.TypeA)) }
	filtered := func(ep byte, blocked string) bool {
		r, err := ask(ep, blocked)
		if err != nil || r.Rcode != dns.RcodeSuccess || hasA(r, ipV1) {
			return false
		}
		r, err = ask(ep, allowedName)
		return err == nil && hasA(r, ipV1)
	}
	return s, ask, filtered
}

// One tenant's blob that the hub cannot serve must not hold the log worker: while the Retry
// for it stalls, the next entry is applied and another tenant's damaged file is written
// again, both well inside the 60 s a fetch may take. Mutants: the Retry is not ended by a
// head notice; it is not ended for a new file, so the other tenant stays cut behind it.
func TestAStalledBlobDoesNotHoldTheLogWorker(t *testing.T) {
	n := newNode(t)
	// What ends a stalled fetch is then the 60 s of blobfetch, not the idle limit.
	n.cfg.TransferIdle = 2 * time.Minute
	fu := newFakeUnbound(t, "127.0.0.1", 5313, ipV1)
	const theirs = "theirs.example.com"
	d1, h1 := profile(t, blockedName)
	d2, h2 := profile(t, theirs)
	d3, h3 := profile(t, "stalled.example.com")
	ep1, cl1 := endpoint(1, h1)
	ep2, cl2 := endpoint(2, h2)
	ep3, cl3 := endpoint(3, h3)
	ep4, cl4 := endpoint(4, h1)

	// The first fetch, the Apply's, fails at once; while armed, a later one stalls.
	var armed atomic.Bool
	var calls atomic.Int32
	stalled := make(chan struct{}, 16)
	armed.Store(true)
	n.hub.Script(func(h *fakehub.Hub) {
		h.BlobHook = func(ctx context.Context, hash [32]byte) error {
			if hash != h3 {
				return nil
			}
			if calls.Add(1) == 1 || !armed.Load() {
				return errors.New("not available")
			}
			select {
			case stalled <- struct{}{}:
			default:
			}
			<-ctx.Done()
			return ctx.Err()
		}
	})
	waitStalled := func(what string) {
		t.Helper()
		select {
		case <-stalled:
		case <-time.After(45 * time.Second):
			t.Fatalf("no fetch of the Retry: %s", what)
		}
	}
	n.addEntry([][]byte{d1, d2}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{ep1, ep2},
		PutClaims: []*policyv1.ClaimRecord{cl1, cl2}, PairTable: storetest.Table(3, 0)})
	s, _, filtered := startFiltering(t, n)
	n.startDNS(fu.addr)
	eventually(t, 90*time.Second, "both Endpoints filtered", func() bool { return filtered(1, blockedName) && filtered(2, theirs) })

	n.addEntry([][]byte{d3}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{ep3}, PutClaims: []*policyv1.ClaimRecord{cl3}})
	_ = s.Send(headNotice(2))
	waitStalled("after entry 2")
	armed.Store(false)
	n.addEntry(nil, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{ep4}, PutClaims: []*policyv1.ClaimRecord{cl4}})
	_ = s.Send(headNotice(3))
	if _, err := s.Wait(30*time.Second, func(m *hubv1.NodeMessage) bool { return m.GetApplyResult().GetSeq() == 3 && m.GetApplyResult().Ok }); err != nil {
		t.Fatalf("the entry waited behind the Retry: %v", err)
	}

	for len(stalled) > 0 {
		<-stalled
	}
	armed.Store(true)
	waitStalled("after entry 3")
	n.dnsCancel()
	<-n.dnsDone
	path := filepath.Join(n.cfg.Root, "blobs", hex.EncodeToString(h2[:]))
	if err := os.WriteFile(path, []byte("rotted"), 0o640); err != nil {
		t.Fatal(err)
	}
	n.startDNS(fu.addr)
	eventually(t, 30*time.Second, "the other tenant filtered again while the Retry stalls", func() bool { return filtered(2, theirs) })
}

// A profile file that rots under a running node (p4-nodes 7.6a), through the real agent, the
// real dns role and their socket: the Endpoint's DNS is cut and never answered unfiltered, the
// hub is told which Endpoint, the node alerts, writes the file again and serves the Endpoint
// with its filters, and the other tenant sees none of it. Mutants: PostDefault for a cut
// Endpoint; a Stats that carries no cut list; an agent that does not restore.
func TestARottedProfileCutsOneEndpointUntilTheNodeRepairsIt(t *testing.T) {
	n := newNode(t)
	fu := newFakeUnbound(t, "127.0.0.1", 5312, ipV1)
	const theirs = "theirs.example.com"
	d1, h1 := profile(t, blockedName)
	d2, h2 := profile(t, theirs)
	ep1, cl1 := endpoint(1, h1)
	ep2, cl2 := endpoint(2, h2)
	n.addEntry([][]byte{d1, d2}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{ep1, ep2},
		PutClaims: []*policyv1.ClaimRecord{cl1, cl2}, PairTable: storetest.Table(3, 0)})
	// The file is written again within seconds, so the report's grace is cut to see it.
	n.cfg.CutReportAfter = time.Second

	s, ask, filtered := startFiltering(t, n)
	n.startDNS(fu.addr)
	eventually(t, 90*time.Second, "both Endpoints filtered", func() bool { return filtered(1, blockedName) && filtered(2, theirs) })

	// dns holds what it compiled, so the rot is seen by the process that starts next.
	n.dnsCancel()
	<-n.dnsDone
	path := filepath.Join(n.cfg.Root, "blobs", hex.EncodeToString(h1[:]))
	if err := os.WriteFile(path, []byte("rotted"), 0o640); err != nil {
		t.Fatal(err)
	}
	n.startDNS(fu.addr)
	eventually(t, 60*time.Second, "the other tenant after the restart", func() bool { return filtered(2, theirs) })

	const probe = "while-cut.example.com"
	r, err := ask(1, probe)
	if err != nil || r.Rcode != dns.RcodeServerFailure || len(r.Answer) != 0 {
		t.Fatalf("the rotted profile: %v %v", r, err)
	}
	if fu.asked(probe) != 0 {
		t.Fatal("a cut query reached the resolver")
	}
	if !filtered(2, theirs) {
		t.Fatal("the other tenant is touched")
	}

	if _, err := s.Wait(30*time.Second, func(m *hubv1.NodeMessage) bool {
		rep := m.GetQuarantineReport()
		return rep.GetScope() == hubv1.Scope_SCOPE_RECORD && rep.GetSection() == "policy_cut" && bytes.Equal(rep.GetItem(), ep1.EndpointId)
	}); err != nil {
		t.Fatalf("the hub was not told: %v", err)
	}
	eventually(t, 10*time.Second, "the alert", func() bool { return n.alerts.Count(alert.EndpointCut) > 0 })

	eventually(t, 60*time.Second, "the Endpoint filtered again", func() bool { return filtered(1, blockedName) })
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, d1) {
		t.Fatalf("the file was not written again: %v", err)
	}
	eventually(t, 30*time.Second, "the alert cleared", func() bool { return n.alerts.Cleared(alert.EndpointCut) > 0 })
	for _, m := range s.Messages() {
		if rep := m.GetQuarantineReport(); rep.GetSection() == "policy_cut" && !bytes.Equal(rep.GetItem(), ep1.EndpointId) {
			t.Fatal("another Endpoint was reported cut")
		}
	}
}

// The Retry of a cut Endpoint runs every few seconds, and the hub counts every report against
// its cap before it drops a repeat. With the real agent: a blob the hub keeps serving wrong is
// reported once by the entry that named it and once by all the Retries after it. Mutant: every
// Retry reports it.
func TestAWrongBlobIsReportedOnceByTheRetries(t *testing.T) {
	n := newNode(t)
	d, h := profile(t, blockedName)
	ep, cl := endpoint(1, h)
	var fetches atomic.Int32
	n.hub.Script(func(hub *fakehub.Hub) {
		hub.BlobHook = func(_ context.Context, hash [32]byte) error {
			if hash == h {
				fetches.Add(1)
			}
			return nil
		}
	})
	n.addEntry([][]byte{d}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{ep},
		PutClaims: []*policyv1.ClaimRecord{cl}, PairTable: storetest.Table(3, 0)})
	n.hub.SetBlob(h, []byte("not the bytes the entry names"))
	s, _, _ := startFiltering(t, n)
	eventually(t, 60*time.Second, "the entry's fetch and three Retries", func() bool { return fetches.Load() >= 4 })
	time.Sleep(time.Second) // what the last Retry had to say is on its way
	reports := 0
	for _, m := range s.Messages() {
		if rep := m.GetQuarantineReport(); rep.GetScope() == hubv1.Scope_SCOPE_BLOB && bytes.Equal(rep.GetItem(), h[:]) {
			reports++
		}
	}
	if reports != 2 {
		t.Fatalf("%d reports after %d fetches", reports, fetches.Load())
	}
}
