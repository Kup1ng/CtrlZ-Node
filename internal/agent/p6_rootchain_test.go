package agent_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hubconn"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// The agent's side of a root rotation and the host fields of the Heartbeat (p6-ops 4.2 step 3,
// 7.4), against the fake hub. The keys are those of the shared root-chain vectors, so a chain
// built here is one a real hub could serve, and the signatures are checked by the same
// manifest.VerifyRoot the node runs.

func rcKey(name string) (ed25519.PrivateKey, *signv1.PublicKey) {
	seed := sha256.Sum256([]byte("ctrlz-vector-key:" + name))
	priv := ed25519.NewKeyFromSeed(seed[:])
	pub := priv.Public().(ed25519.PublicKey)
	return priv, &signv1.PublicKey{KeyId: manifest.KeyID(pub), Ed25519: pub}
}

func rcRoot(version uint64) *signv1.Root {
	var keys []*signv1.PublicKey
	id := func(n string) []byte { _, p := rcKey(n); return p.KeyId }
	for _, n := range []string{"o1", "o2", "o3", "p1", "c1"} {
		_, pub := rcKey(n)
		keys = append(keys, pub)
	}
	exp := int64(1 << 40)
	return &signv1.Root{Version: version, ExpiresAt: exp, Keys: keys, Threshold: 2, RootKeyIds: [][]byte{id("o1"), id("o2"), id("o3")}, Roles: []*signv1.RoleGrant{
		{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{id("o1"), id("o2"), id("o3")}, Threshold: 2, ExpiresAt: exp},
		{Role: signv1.Role_ROLE_POLICY, KeyIds: [][]byte{id("p1")}, Threshold: 1, ExpiresAt: exp},
		{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{id("c1")}, Threshold: 1, ExpiresAt: exp},
	}}
}

// rcEnvelope is the rotation to version v, signed by the named keys.
func rcEnvelope(t *testing.T, v uint64, signers ...string) []byte {
	t.Helper()
	payload, err := (proto.MarshalOptions{Deterministic: true}).Marshal(rcRoot(v))
	if err != nil {
		t.Fatal(err)
	}
	env := &signv1.Envelope{PayloadType: manifest.TypeRoot, Payload: payload}
	for _, n := range signers {
		priv, pub := rcKey(n)
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: pub.KeyId, Sig: ed25519.Sign(priv, manifest.SigningInput(manifest.TypeRoot, payload))})
	}
	b, err := proto.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// rootHolder is the agent's root as the Config sees it: the version 1 root until the agent has
// written a newer keys/root.json and says so through RootChanged, as boot's cache does.
type rootHolder struct {
	mu   sync.Mutex
	path string
	cur  *signv1.Root
}

func (h *rootHolder) get() (*signv1.Root, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cur, nil
}

func (h *rootHolder) changed() {
	r, err := hubconn.LoadRoot(h.path)
	if err != nil {
		return
	}
	h.mu.Lock()
	h.cur = r
	h.mu.Unlock()
}

func rcLab(t *testing.T) (*lab, *rootHolder) {
	t.Helper()
	l := newLab(t)
	h := &rootHolder{path: filepath.Join(l.cfg.Root, "keys", hubconn.RootFile), cur: rcRoot(1)}
	l.cfg.TrustRoot, l.cfg.RootChanged = h.get, h.changed
	// Nothing outside the test's directory is read or written by the P6 parts.
	l.cfg.RootZoneDir = filepath.Join(l.dir, "rootzone")
	l.cfg.VersionsDir = filepath.Join(l.dir, "versions")
	l.cfg.BundlesDir = filepath.Join(l.dir, "bundles")
	l.cfg.RebootRequired = func() bool { return false }
	l.cfg.OSVersion = func() string { return "Ubuntu 24.04.3 LTS" }
	return l, h
}

func rcConfig(version uint64, chain ...[]byte) *hubv1.HubMessage {
	c := testNodeConfig(version)
	c.RootChain = chain
	return configMsg(c)
}

func hasFault(hb *hubv1.Heartbeat, f hubv1.NodeFault) bool {
	for _, x := range hb.Faults {
		if x == f {
			return true
		}
	}
	return false
}

// The chain moves the agent's root through every envelope above the one it holds, keeps each,
// and the Heartbeat reports the version it reached.
func TestRootChainMovesTheAgentsRoot(t *testing.T) {
	l, h := rcLab(t)
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	// version 1 is the held root: an item at or below it costs nothing and is not a refusal.
	_ = s.Send(rcConfig(1, rcEnvelope(t, 1, "o1", "o2"), rcEnvelope(t, 2, "o1", "o2"), rcEnvelope(t, 3, "o2", "o3")))
	eventually(t, "root_version 3 in the Heartbeat", func() bool { return lastHB(s).RootVersion == 3 })
	if hasFault(lastHB(s), hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED) {
		t.Error("root_refused stands after a good chain")
	}
	keys := filepath.Join(l.cfg.Root, "keys")
	for _, f := range []string{"root.json", "roots/2.json", "roots/3.json"} {
		if _, err := os.Stat(filepath.Join(keys, f)); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	if _, err := os.Stat(filepath.Join(keys, "roots", "1.json")); err == nil {
		t.Error("the held version was written again")
	}
	if r, _ := h.get(); r.Version != 3 {
		t.Errorf("the root the agent trusts is version %d, want 3", r.Version)
	}
}

// An envelope the held root does not vouch for changes nothing and raises root_refused; the steps
// before it stay, and a later good chain lifts the fault.
func TestRefusedRootEnvelopeRaisesTheFaultAndKeepsTheGoodSteps(t *testing.T) {
	l, h := rcLab(t)
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	// 2 is good; 3 carries one signature of a threshold of two.
	_ = s.Send(rcConfig(1, rcEnvelope(t, 2, "o1", "o2"), rcEnvelope(t, 3, "o1")))
	eventually(t, "root_refused in the Heartbeat", func() bool {
		return hasFault(lastHB(s), hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED)
	})
	eventually(t, "root_version 2", func() bool { return lastHB(s).RootVersion == 2 })
	if _, err := os.Stat(filepath.Join(l.cfg.Root, "keys", "roots", "3.json")); err == nil {
		t.Error("a refused envelope was kept")
	}
	// The same chain with 3 properly signed moves on and lifts the fault.
	_ = s.Send(rcConfig(2, rcEnvelope(t, 2, "o1", "o2"), rcEnvelope(t, 3, "o1", "o3")))
	eventually(t, "root_version 3", func() bool { return lastHB(s).RootVersion == 3 })
	eventually(t, "root_refused cleared", func() bool {
		return !hasFault(lastHB(s), hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED)
	})
	if r, _ := h.get(); r.Version != 3 {
		t.Errorf("the root the agent trusts is version %d, want 3", r.Version)
	}
}

// A refusal is lifted by a config that offers no chain at all: nothing is refused any more.
func TestRootRefusedIsLiftedByAConfigWithNoChain(t *testing.T) {
	l, _ := rcLab(t)
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(rcConfig(1, rcEnvelope(t, 3, "o1", "o2")))
	eventually(t, "root_refused", func() bool { return hasFault(lastHB(s), hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED) })
	_ = s.Send(rcConfig(2))
	eventually(t, "root_refused cleared by an empty chain", func() bool {
		return !hasFault(lastHB(s), hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED)
	})
}

// A chain is applied even when the config that carries it is refused for its version: a node that
// was off while the chain grew must not wait for a newer config to see it.
func TestRootChainIsAppliedWithAConfigThatIsNotNewer(t *testing.T) {
	l, _ := rcLab(t)
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(nodeConfigMsg(5))
	eventually(t, "config 5 applied", func() bool { return lastHB(s).NodeConfigVersion == 5 })
	_ = s.Send(rcConfig(4, rcEnvelope(t, 2, "o1", "o2")))
	eventually(t, "root_version 2 from a config of version 4", func() bool { return lastHB(s).RootVersion == 2 })
}

// A chain that skips a version moves nothing: the root stays at the held version, the fault is
// raised and no file is written.
func TestRootChainThatSkipsAVersionMovesNothing(t *testing.T) {
	l, h := rcLab(t)
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(rcConfig(1, rcEnvelope(t, 3, "o1", "o2")))
	eventually(t, "root_refused", func() bool { return hasFault(lastHB(s), hubv1.NodeFault_NODE_FAULT_ROOT_REFUSED) })
	if r, _ := h.get(); r.Version != 1 {
		t.Errorf("the root moved to %d", r.Version)
	}
	if _, err := os.Stat(filepath.Join(l.cfg.Root, "keys", hubconn.RootFile)); err == nil {
		t.Error("keys/root.json was written for a chain that applied nothing")
	}
}

// The host fields of the Heartbeat (7.4): the reboot flag, the printable OS string, and a
// Heartbeat that passes the hub's own door.
func TestHeartbeatCarriesTheHostFields(t *testing.T) {
	l, _ := rcLab(t)
	l.cfg.RebootRequired = func() bool { return true }
	l.cfg.OSVersion = func() string { return "Ubuntu 24.04.3 LTS é\n" + strings.Repeat("x", 100) }
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	eventually(t, "a Heartbeat with the host fields", func() bool { return lastHB(s).RebootRequired })
	hb := lastHB(s)
	if !strings.HasPrefix(hb.OsVersion, "Ubuntu 24.04.3 LTS ") || len(hb.OsVersion) > 64 {
		t.Errorf("os_version %q", hb.OsVersion)
	}
	for _, r := range hb.OsVersion {
		if r < 0x20 || r >= 0x7f {
			t.Errorf("os_version holds the byte %#x, which the hub's door refuses", r)
		}
	}
	if err := wire.ValidateHeartbeat(hb); err != nil {
		t.Errorf("the hub's door refuses the Heartbeat: %v", err)
	}
}

// The host filter fault (7.5) follows the host's ruleset: raised while a table that is not the
// agent's drops at a hook, lifted when the rule goes, left alone while nft cannot be asked for a
// moment, and raised when it cannot be asked at all.
func TestHostFilterFaultFollowsTheRuleset(t *testing.T) {
	l := systemLab(t)
	l.cfg.FilterEvery = 50 * time.Millisecond
	var mode atomic.Int32 // 0 no answer, 1 a filter, 2 a clean ruleset
	inner := l.runner.Reply
	l.runner.Reply = func(c fake.Call) ([]byte, error) {
		if c.String() == "nft -j -t list ruleset" {
			switch mode.Load() {
			case 1:
				return []byte(`{"nftables":[{"chain":{"family":"ip","table":"filter","name":"INPUT","type":"filter","hook":"input","prio":0,"policy":"drop"}}]}`), nil
			case 2:
				return []byte(`{"nftables":[{"chain":{"family":"inet","table":"ctrlz_agent","name":"input","type":"filter","hook":"input","prio":0,"policy":"drop"}}]}`), nil
			}
			return nil, errors.New("nft is busy")
		}
		return inner(c)
	}
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	// nft has not answered since the start: after a few rounds that is a check that does not run.
	eventually(t, "host_filter raised for a ruleset that is never read", func() bool { return hasFault(lastHB(s), hubv1.NodeFault_NODE_FAULT_HOST_FILTER) })
	mode.Store(2) // only the agent's own table drops
	eventually(t, "host_filter lifted", func() bool { return !hasFault(lastHB(s), hubv1.NodeFault_NODE_FAULT_HOST_FILTER) })
	mode.Store(1)
	eventually(t, "host_filter raised", func() bool { return hasFault(lastHB(s), hubv1.NodeFault_NODE_FAULT_HOST_FILTER) })
	mode.Store(0)
	time.Sleep(400 * time.Millisecond)
	if !hasFault(lastHB(s), hubv1.NodeFault_NODE_FAULT_HOST_FILTER) {
		t.Error("an nft that could not be asked lifted the fault")
	}
	mode.Store(2)
	eventually(t, "host_filter lifted again", func() bool { return !hasFault(lastHB(s), hubv1.NodeFault_NODE_FAULT_HOST_FILTER) })
}

// The upgrade commands refuse on a node that serves, by this file (7.3): 1 while a table the
// node applied makes it the advertised node of a pair, 0 once it does not.
func TestServingFileFollowsTheAdvertisedNode(t *testing.T) {
	l := newLab(t)
	b1 := storetest.Blob(t, "a.example.com")
	l.addEntry([][]byte{b1}, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{storetest.Endpoint(1, b1)}, PairTable: storetest.Table(3, 0)})
	l.start()
	l.attachDNS()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(headNotice(1))
	serving := func() string {
		return strings.TrimSpace(l.files.Get(filepath.Join(l.cfg.Root, agent.ServingFile)))
	}
	eventually(t, "serving 1 for the advertised node", func() bool { return serving() == "1" })
	push := func(version uint64, withdrawn ...int) {
		pt := storetest.Table(3, version, withdrawn...)
		pt.ExpiresAt = time.Now().Unix() + 1800
		_ = s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_PairTable{PairTable: l.keys.Sign(t, pt)}})
	}
	push(51, 0) // the hub withdraws node 0, the advertised primary: this node stops serving
	eventually(t, "serving 0 after the withdrawal", func() bool { return serving() == "0" })
	push(53)
	eventually(t, "serving 1 again", func() bool { return serving() == "1" })
}
