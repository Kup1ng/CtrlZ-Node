// The writer of the record. The recorder copies this file into internal/agent of a checkout of N-1
// and runs it there, so every writer it drives is N-1's: the enrolment, the agent's start, Apply,
// the push, the catalogue, the zone certificate, the revocation, the role hold, the DNS role and
// its spool. It reads nothing of the release that holds this file but internal/skew, which the
// recorder copies along.
package agent

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hubconn"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/dnsrole"
	"github.com/Kup1ng/CtrlZ-Node/internal/enroll"
	"github.com/Kup1ng/CtrlZ-Node/internal/querypath"
	"github.com/Kup1ng/CtrlZ-Node/internal/skew"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// recorded is what the writer hands the recorder beside the node's files.
type recorded struct {
	Answers map[string]string `json:"answers"`
	Node    skew.Facts        `json:"node"`
	Pool    []byte            `json:"zone_ca"`
}

func recWait(t *testing.T, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(60 * time.Second)
	for !f() {
		if time.Now().After(end) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

func recExists(p string) bool { _, err := os.Stat(p); return err == nil }

// recHeartbeat is the newest Heartbeat of the stream, an empty one before the first.
func recHeartbeat(s *fakehub.Session) *hubv1.Heartbeat {
	msgs := s.Messages()
	for i := len(msgs) - 1; i >= 0; i-- {
		if hb := msgs[i].GetHeartbeat(); hb != nil {
			return hb
		}
	}
	return &hubv1.Heartbeat{}
}

func TestZZSkewRecord(t *testing.T) {
	out := os.Getenv("CTRLZ_SKEW_OUT")
	if out == "" {
		t.Skip("run by the recorder of internal/skew")
	}
	signer := skew.NewSigner()
	rootJSON, err := protojson.Marshal(signer.Root())
	if err != nil {
		t.Fatal(err)
	}
	eh := newEnrollHub(t)
	rig := newBootRig(t, eh.caPEM, eh.pin, rootJSON)
	if err := os.WriteFile(rig.env.ConfPath, []byte(skew.AgentConf), 0o644); err != nil {
		t.Fatal(err)
	}

	// The node key of the record is derived, so the enrolment in progress is given it and N-1
	// finishes it: node.key and node.crt are then written by N-1's enrolment.
	nodeKey, err := skew.NodeKey()
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(nodeKey)
	if err != nil {
		t.Fatal(err)
	}
	enrolID := sha256.Sum256([]byte("ctrlz skew enrolment"))
	pending, _ := json.Marshal(map[string]any{"v": 1, "enrollment_id": hex.EncodeToString(enrolID[:16]),
		"key_pkcs8": base64.StdEncoding.EncodeToString(der), "started": time.Now().Unix()})
	if err := os.WriteFile(filepath.Join(rig.keys, enroll.PendingFile), pending, 0o600); err != nil {
		t.Fatal(err)
	}
	_ = os.Remove(filepath.Join(rig.keys, enroll.TokenFile))
	eh.id, eh.pub = enrolID[:16], &nodeKey.PublicKey
	eh.approve.Store(true)

	// The tree the install makes (packaging/dirs.conf) for what the DNS role writes.
	for _, d := range []string{"spool/log", "spool/cnt", "spool/bad"} {
		if err := os.MkdirAll(filepath.Join(rig.env.Root, filepath.FromSlash(d)), 0o750); err != nil {
			t.Fatal(err)
		}
	}
	versions := t.TempDir()
	if err := os.WriteFile(filepath.Join(versions, "node"), []byte("5\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	hub := fakehub.New()
	hub.Start()
	t.Cleanup(hub.Stop)
	var units fake.Units
	runner := &fake.Runner{}
	runner.Reply = func(c fake.Call) ([]byte, error) {
		if o, err, ok := units.Handle(c); ok {
			return o, err
		}
		if c.Name == "unbound" {
			return []byte("Version 1.20.0\n"), nil
		}
		return nil, nil
	}
	rig.env.TuneEnroll = func(c *enroll.Config) {
		c.PollEvery = 20 * time.Millisecond
		c.Dial = func(ctx context.Context, _ string) (net.Conn, error) { return eh.lis.DialContext(ctx) }
	}
	rig.env.Tune = func(c *Config) {
		c.SockGroup = ""
		c.PeerCheck = func(net.Conn) error { return nil }
		c.Dial = func(hubconn.Role) (*grpc.ClientConn, error) { return hub.Dial() }
		c.Runner = runner
		c.Files = fake.NewFiles(map[string]string{
			"/proc/sys/net/ipv4/ip_local_port_range":   "32768 39999\n",
			"/proc/sys/net/ipv4/tcp_syncookies":        "1\n",
			"/proc/self/limits":                        "Max core file size 0 0 bytes\n",
			"/proc/sys/kernel/core_pattern":            "|/lib/systemd/systemd-coredump %P\n",
			"/etc/systemd/coredump.conf.d/ctrlz.conf":  "[Coredump]\nStorage=none\nProcessSizeMax=0\n",
			"/proc/sys/net/netfilter/nf_conntrack_max": "999999\n",
			"/etc/resolv.conf":                         "nameserver 9.9.9.9\n",
		})
		c.VersionsDir, c.BundlesDir = versions, filepath.Join(rig.env.Root, "bundles")
		c.RootZoneDir = t.TempDir()
		c.NoSystem, c.SkipHostChecks = true, true
		c.HeartbeatEvery = 50 * time.Millisecond
		c.ServerTimeTimeout = time.Hour
		c.TableEvery, c.CountersPoll, c.ActivityEvery = 50*time.Millisecond, time.Hour, time.Hour
		c.RetryEvery, c.LogPoll, c.ProbeEvery = time.Hour, time.Hour, time.Hour
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- boot(ctx, rig.env) }()
	stopAgent := func() {
		cancel()
		if done != nil {
			<-done
			done = nil
		}
	}
	t.Cleanup(stopAgent)
	s, err := hub.NextSession(30 * time.Second)
	if err != nil {
		t.Fatalf("no Control stream: %v; console: %s", err, rig.out.String())
	}
	send := func(m *hubv1.HubMessage) {
		if err := s.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_ServerTime{ServerTime: &hubv1.ServerTime{Now: time.Now().Unix()}}})

	// Two NodeConfig versions, so that keys of both generations are on disk.
	var cfg *hubv1.NodeConfig
	for v := uint64(1); v <= 2; v++ {
		if cfg, err = skew.NodeConfig(v); err != nil {
			t.Fatal(err)
		}
		send(&hubv1.HubMessage{Body: &hubv1.HubMessage_NodeConfig{NodeConfig: cfg}})
		recWait(t, "the NodeConfig", func() bool { return recHeartbeat(s).NodeConfigVersion == v })
	}

	// The DNS role, with analytics on so that it writes a spool.
	up, stopUp, err := skew.Upstream()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopUp)
	plain, dot, doh, err := skew.FreePorts()
	if err != nil {
		t.Fatal(err)
	}
	dnsCtx, dnsCancel := context.WithCancel(context.Background())
	dnsDone := make(chan error, 1)
	ready := make(chan struct{})
	go func() {
		dnsDone <- dnsrole.Run(dnsCtx, dnsrole.Config{
			Root: rig.env.Root, AgentConf: rig.env.ConfPath, SockPath: rig.env.SockPath,
			Ports:   listen.Ports{DNS: uint16(plain), TLS: uint16(dot), HTTPS: uint16(doh)},
			Build:   querypath.Factory(querypath.Options{LocalUnbound: netip.MustParseAddrPort(up), IntervalUnit: 200 * time.Millisecond, Analytics: true}),
			OnReady: func(*listen.Server) { close(ready) },
		})
	}()
	stopDNS := func() {
		dnsCancel()
		if dnsDone != nil {
			<-dnsDone
			dnsDone = nil
		}
	}
	t.Cleanup(stopDNS)
	select {
	case <-ready:
	case <-time.After(30 * time.Second):
		t.Fatal("the dns role did not come up")
	}

	// Entry 1: two Endpoints that filter different names, a hard disabled one, one that is
	// revoked below, their claims, the pair table and the catalogue. Entry 2 changes one.
	p1, err := skew.BlockProfile(skew.NameBlocked)
	if err != nil {
		t.Fatal(err)
	}
	p2, err := skew.BlockProfile(skew.NameTheirs)
	if err != nil {
		t.Fatal(err)
	}
	ref, tables, err := skew.Catalog(7)
	if err != nil {
		t.Fatal(err)
	}
	for h, b := range tables {
		hub.SetBlob(h, b)
	}
	chain := &storetest.Chain{}
	addEntry := func(blobs [][]byte, ent *policyv1.ConfigEntry) {
		for _, b := range blobs {
			hub.SetBlob(storetest.Hash(b), b)
			ent.PutBlobs = append(ent.PutBlobs, storetest.Ref(b))
		}
		stored := chain.Next(t, ent)
		hub.Script(func(h *fakehub.Hub) {
			h.Entries = append(h.Entries, &hubv1.StoredEntry{Seq: chain.Seq, EntryHash: chain.Head[:], EntryBytes: stored})
		})
		payload, err := proto.Marshal(&signv1.SignedHead{Seq: chain.Seq, EntryHash: chain.Head[:], CreatedAt: time.Now().Unix()})
		if err != nil {
			t.Fatal(err)
		}
		head := signer.Sign(manifest.TypeHead, payload)
		hub.Script(func(h *fakehub.Hub) { h.Head = head })
		send(&hubv1.HubMessage{Body: &hubv1.HubMessage_HeadNotice{HeadNotice: &hubv1.HeadNotice{Seq: chain.Seq, Class: commonv1.EntryClass_ENTRY_CLASS_POLICY}}})
		if _, err := s.Wait(60*time.Second, func(m *hubv1.NodeMessage) bool {
			return m.GetApplyResult().GetSeq() == chain.Seq && m.GetApplyResult().Ok
		}); err != nil {
			t.Fatalf("entry %d was not applied: %v", chain.Seq, err)
		}
	}
	var eps []*policyv1.EndpointRecord
	var claims []*policyv1.ClaimRecord
	for n, p := range map[byte][]byte{skew.EndpointOne: p1, skew.EndpointTwo: p1, skew.EndpointDisabled: p1, skew.EndpointRevoked: p1} {
		admin := commonv1.AdminState_ADMIN_STATE_ENABLED
		if n == skew.EndpointDisabled {
			admin = commonv1.AdminState_ADMIN_STATE_HARD_DISABLED
		}
		ep, cl := skew.Endpoint(n, p, storetest.Table(3, 0).GlobalPairId, admin)
		eps, claims = append(eps, ep), append(claims, cl)
	}
	addEntry([][]byte{p1, p2}, &policyv1.ConfigEntry{PutEndpoints: eps, PutClaims: claims, PairTable: storetest.Table(3, 0), Catalog: ref})
	two, _ := skew.Endpoint(skew.EndpointTwo, p2, storetest.Table(3, 0).GlobalPairId, commonv1.AdminState_ADMIN_STATE_ENABLED)
	addEntry(nil, &policyv1.ConfigEntry{PutEndpoints: []*policyv1.EndpointRecord{two}})

	cb, zoneCA, err := skew.Zone(&nodeKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_CertBundle{CertBundle: cb}})
	pt := storetest.Table(3, 100)
	// Twenty years, like the certificate: a node drops a stored table that has expired, and the
	// record is used long after it was made.
	pt.ExpiresAt = time.Now().AddDate(20, 0, 0).Unix()
	payload, err := proto.Marshal(pt)
	if err != nil {
		t.Fatal(err)
	}
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_PairTable{PairTable: signer.Sign(manifest.TypePairTable, payload)}})
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_Revocation{Revocation: &policyv1.Revocation{RevSeq: 1000,
		Kind: policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT, Ids: [][]byte{skew.EndpointID(skew.EndpointRevoked)},
		IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 3600}}})
	digest := wire.RoleAddrsDigest(cfg)
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_RoleHold{RoleHold: &hubv1.RoleHold{Held: false, RoleAddrsSha256: digest[:]}}})

	cfgDir := filepath.Join(rig.env.Root, "config")
	for what, p := range map[string]string{
		"the push": filepath.Join(rig.env.Root, "push", "push"), "the revocation": filepath.Join(cfgDir, "revocations.json"),
		"the role decision": filepath.Join(cfgDir, "role-hold"), "the catalogue": filepath.Join(rig.env.Root, "catalog", "use.ref"),
	} {
		recWait(t, what, func() bool { return recExists(p) })
	}

	// What N-1 answers, asked until the zone key and the last image are in force.
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(zoneCA)
	target := skew.Target{Plain: plain, DoT: dot, DoH: doh, Roots: pool}
	blockedOne := skew.Question{Endpoint: skew.EndpointOne, Name: skew.NameBlocked, Via: "dot"}
	blockedTwo := skew.Question{Endpoint: skew.EndpointTwo, Name: skew.NameTheirs, Via: "dot"}
	t.Cleanup(func() {
		if t.Failed() {
			for _, q := range skew.Questions() {
				t.Log(q.Key(), target.Ask(q))
			}
		}
	})
	recWait(t, "both Endpoints filtered", func() bool {
		return strings.Contains(target.Ask(blockedOne), "0.0.0.0") && strings.Contains(target.Ask(blockedTwo), "0.0.0.0")
	})
	res := recorded{Answers: map[string]string{}, Pool: zoneCA}
	for _, q := range skew.Questions() {
		res.Answers[q.Key()] = target.Ask(q)
	}
	// One Heartbeat after the last change.
	seen := len(s.Messages())
	recWait(t, "a last Heartbeat", func() bool {
		for _, m := range s.Messages()[seen:] {
			if m.GetHeartbeat() != nil {
				return true
			}
		}
		return false
	})
	hb := recHeartbeat(s)
	res.Node = skew.Facts{AppliedSeq: hb.AppliedSeq, EntryHash: hex.EncodeToString(chain.Head[:]),
		NodeConfigVersion: hb.NodeConfigVersion, CatalogVersion: hb.CatalogVersion, TableVersion: 100}

	// The agent stops first: the DNS role then writes the window in progress into the spool with
	// nobody to upload it, so the record holds spool files of N-1.
	stopAgent()
	time.Sleep(time.Second)
	stopDNS()

	copyTree := func(from, to string) {
		err := filepath.WalkDir(from, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(from, p)
			if err != nil {
				return err
			}
			dst := filepath.Join(to, rel)
			switch {
			case d.Type()&fs.ModeSymlink != 0:
				target, err := os.Readlink(p)
				if err != nil {
					return err
				}
				return os.WriteFile(dst+".skewlink", []byte(filepath.Base(target)), 0o644)
			case d.IsDir():
				return os.MkdirAll(dst, 0o750)
			case !d.Type().IsRegular():
				return nil
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			return os.WriteFile(dst, b, 0o644)
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	copyTree(rig.env.Root, filepath.Join(out, filepath.FromSlash(skew.NodeRoot)))
	copyTree(versions, filepath.Join(out, filepath.FromSlash(skew.VersionsDir)))
	if err := os.WriteFile(filepath.Join(out, filepath.FromSlash(skew.ConfFile)), []byte(skew.AgentConf), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := json.MarshalIndent(res, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "result.json"), b, 0o644); err != nil {
		t.Fatal(err)
	}
}
