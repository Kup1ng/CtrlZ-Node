// The version skew test of the Node on a running node (p7-admin-ops 13.5): a node of this tree
// starts on everything a node of N-1 left on its disk and answers as it did, takes what a panel of
// this tree sends, and leaves a disk that N-1 reads, which is what a probation that ends in a
// rollback does. The record and the reader of N-1 are in internal/skew.
package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hubconn"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/dnsrole"
	"github.com/Kup1ng/CtrlZ-Node/internal/querypath"
	"github.com/Kup1ng/CtrlZ-Node/internal/skew"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// skewAnswers are the questions a node of this tree answers otherwise than N-1 did on the same
// disk, each with the answer it gives and why that is right.
var skewAnswers = map[string]struct{ now, why string }{}

// skewRewritten are the files of N-1 that a node of this tree writes or removes on the same state,
// by path or by a directory ending in "/", each with why the node of N-1 loses nothing by it. What
// is written there is what TestSkewPreviousNodeReadsWhatThisOneWrites has N-1 read.
var skewRewritten = map[string]string{
	"root/config/revocations.json":     "the list in force is saved again with the time it was saved; the same items, which N-1 reads",
	"root/image/00000000000000000001/": "an image that is not current is removed at every start, by N-1 too (apply.Open)",
}

// skewRefusals are the alerts that mean a file of the other release was not taken.
var skewRefusals = []string{alert.StateDamaged, alert.ConfigFallback, alert.CertBundleRefused, alert.CertBundleUnreadable,
	alert.CertBundleDates, alert.CertBundleUnstored, alert.CatalogRefused, alert.CatalogDNSRefused, alert.RootRefused,
	alert.ImagePublishFailed, alert.ChainMismatch, alert.PushRefused, alert.QuarantineTwoNodes, alert.RevocationsNotSaved,
	alert.SpoolBadFile, alert.SpoolOff, alert.EndpointCut}

type skewNode struct {
	meta    skew.Meta
	entries []skew.Entry
	disk    skew.Node
	signer  *skew.Signer
	pool    *x509.CertPool
	alerts  *alert.Memory
	out     *bytes.Buffer
	sock    string
	osRel   string
	target  skew.Target
	stopA   func()
	stopD   func()
}

func newSkewNode(t *testing.T) *skewNode {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the image swap is a symlink rename, which is Linux")
	}
	meta, es, err := skew.Load(skew.Previous)
	if err != nil {
		t.Fatal(err)
	}
	// A short directory: a unix socket path is short.
	dir, err := os.MkdirTemp("", "czs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	es = skew.Redate(es, time.Now())
	disk, err := skew.Materialize(dir, es)
	if err != nil {
		t.Fatal(err)
	}
	n := &skewNode{meta: meta, entries: es, disk: disk, signer: skew.NewSigner(), alerts: &alert.Memory{}, out: &bytes.Buffer{},
		sock: filepath.Join(dir, "a.sock"), osRel: filepath.Join(dir, "os-release")}
	if err := os.WriteFile(n.osRel, []byte("PRETTY_NAME=\"Ubuntu 24.04 LTS\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	n.pool = x509.NewCertPool()
	if !n.pool.AppendCertsFromPEM(n.recorded(t, skew.ZoneCAPath)) {
		t.Fatal("the record holds no zone authority")
	}
	t.Cleanup(n.stop)
	return n
}

func (n *skewNode) recorded(t *testing.T, path string) []byte {
	t.Helper()
	for _, e := range n.entries {
		if e.Path == path {
			return e.Data
		}
	}
	t.Fatalf("the record holds no %s", path)
	return nil
}

// start runs the agent and the DNS role on the disk. With a nil hub the node reaches none.
func (n *skewNode) start(t *testing.T, hub *fakehub.Hub) {
	t.Helper()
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
	env := bootEnv{
		Version: "n", Root: n.disk.Root, ConfPath: n.disk.Conf, SockPath: n.sock, OSReleasePath: n.osRel, Out: io.Discard,
		Hostname:  func() (string, error) { return "node-1.example", nil },
		LookupUID: func(string) (uint32, error) { return 0, nil },
		Tune: func(c *Config) {
			c.SockGroup = ""
			c.PeerCheck = func(net.Conn) error { return nil }
			c.Dial = func(hubconn.Role) (*grpc.ClientConn, error) {
				if hub != nil {
					return hub.Dial()
				}
				return grpc.NewClient("passthrough:///down", grpc.WithTransportCredentials(insecure.NewCredentials()),
					grpc.WithContextDialer(func(context.Context, string) (net.Conn, error) { return nil, errors.New("no hub") }))
			}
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
			c.Alert = n.alerts
			c.VersionsDir, c.BundlesDir = n.disk.Versions, filepath.Join(n.disk.Root, "bundles")
			c.RootZoneDir = t.TempDir()
			c.NoSystem, c.SkipHostChecks = true, true
			c.HeartbeatEvery = 50 * time.Millisecond
			c.ServerTimeTimeout = time.Hour
			c.TableEvery, c.CountersPoll, c.ActivityEvery = 50*time.Millisecond, time.Hour, time.Hour
			c.RetryEvery, c.LogPoll, c.ProbeEvery = time.Hour, time.Hour, time.Hour
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- boot(ctx, env) }()
	n.stopA = func() {
		cancel()
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("the agent ended with %v", err)
		}
	}

	up, stopUp, err := skew.Upstream()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stopUp)
	plain, dot, doh, err := skew.FreePorts()
	if err != nil {
		t.Fatal(err)
	}
	n.target = skew.Target{Plain: plain, DoT: dot, DoH: doh, Roots: n.pool}
	dnsCtx, dnsCancel := context.WithCancel(context.Background())
	dnsDone := make(chan error, 1)
	go func() {
		dnsDone <- dnsrole.Run(dnsCtx, dnsrole.Config{
			Root: n.disk.Root, AgentConf: n.disk.Conf, SockPath: n.sock,
			Ports: listen.Ports{DNS: uint16(plain), TLS: uint16(dot), HTTPS: uint16(doh)},
			Build: querypath.Factory(querypath.Options{LocalUnbound: netip.MustParseAddrPort(up), IntervalUnit: 200 * time.Millisecond, Analytics: true}),
		})
	}()
	n.stopD = func() {
		dnsCancel()
		if err := <-dnsDone; err != nil && !errors.Is(err, context.Canceled) {
			t.Errorf("the dns role ended with %v", err)
		}
	}
}

// stop ends the agent first, as the recorder does, so that dns leaves its spool files.
func (n *skewNode) stop() {
	if n.stopA != nil {
		n.stopA()
		n.stopA = nil
	}
	if n.stopD != nil {
		time.Sleep(200 * time.Millisecond)
		n.stopD()
		n.stopD = nil
	}
}

func skewWait(t *testing.T, what string, f func() bool) {
	t.Helper()
	end := time.Now().Add(60 * time.Second)
	for !f() {
		if time.Now().After(end) {
			t.Fatalf("timed out: %s", what)
		}
		time.Sleep(30 * time.Millisecond)
	}
}

// want is the answer a node of this tree gives to a question of the record.
func (n *skewNode) want(q skew.Question) string {
	if d, ok := skewAnswers[q.Key()]; ok {
		return d.now
	}
	return n.meta.Answers[q.Key()]
}

// sameAnswers asks every question of the record and reports each that is answered otherwise.
func (n *skewNode) sameAnswers(t *testing.T) {
	t.Helper()
	// The first question of each Endpoint that is filtered shows that the policy is in force.
	for _, q := range []skew.Question{{Endpoint: skew.EndpointOne, Name: skew.NameBlocked, Via: "dot"},
		{Endpoint: skew.EndpointTwo, Name: skew.NameTheirs, Via: "dot"}} {
		skewWait(t, "the answer "+q.Key()+" of the record", func() bool { return n.target.Ask(q) == n.want(q) })
	}
	for _, q := range skew.Questions() {
		if got := n.target.Ask(q); got != n.want(q) {
			t.Errorf("%s: %q, and the node of N-1 answered %q", q.Key(), got, n.meta.Answers[q.Key()])
		}
	}
}

func (n *skewNode) noRefusals(t *testing.T) {
	t.Helper()
	for _, code := range skewRefusals {
		if n.alerts.Count(code) != 0 {
			t.Errorf("alert %s: %s", code, n.alerts.Last(code))
		}
	}
}

// A node that was upgraded while the hub cannot be reached answers from the disk N-1 left as N-1
// did, for every Endpoint and way in, and takes away nothing N-1 would miss.
//
// Catches: a reader of this tree that refuses or misreads a file of N-1 (the state, the image, the
// stored NodeConfig, the zone key, the catalogue reference, the role hold, the revocations,
// agent.conf), and a start that rewrites or removes what a rollback needs.
func TestSkewPreviousNodeDiskStartsAndAnswers(t *testing.T) {
	n := newSkewNode(t)
	n.start(t, nil)
	n.sameAnswers(t)
	n.stop()
	n.noRefusals(t)

	rewritten := func(path string) bool {
		for p := range skewRewritten {
			if p == path || strings.HasSuffix(p, "/") && strings.HasPrefix(path, p) {
				return true
			}
		}
		return false
	}
	for _, e := range n.entries {
		if strings.HasSuffix(e.Path, "/") || rewritten(e.Path) {
			continue
		}
		p := filepath.Join(n.disk.Dir, filepath.FromSlash(e.Path))
		if e.Link != "" {
			if got, err := os.Readlink(p); err != nil || filepath.Base(got) != e.Link {
				t.Errorf("%s points at %q (%v), and N-1 left it at %q", e.Path, got, err, e.Link)
			}
			continue
		}
		b, err := os.ReadFile(p)
		switch {
		case err != nil:
			t.Errorf("%s of N-1: %v", e.Path, err)
		case sha256.Sum256(b) != sha256.Sum256(e.Data):
			t.Errorf("%s of N-1 was rewritten", e.Path)
		}
	}
}

// The probation of an upgrade, and its end in a rollback: the node of this tree takes a new
// NodeConfig, a new entry, a new catalogue, a pushed table, a zone certificate and a revocation
// from a panel of this tree, serves them, and is put back. N-1 reads every file without a
// complaint, holds the same position and decides the same for every Endpoint.
//
// Catches: a writer of this tree whose file N-1 refuses or reads otherwise (a new version of
// state.bin, of the image, of a sealed file or of the catalogue tables, a renamed spool file).
func TestSkewPreviousNodeReadsWhatThisOneWrites(t *testing.T) {
	n := newSkewNode(t)
	var head [32]byte
	hub := fakehub.New()
	for seq := uint64(1); seq <= n.meta.Node.AppliedSeq; seq++ {
		b := n.recorded(t, skew.NodeRoot+"/log/"+fmt.Sprintf("%020d", seq)+".entry")
		head = wire.EntryHash(head, b)
		hub.Entries = append(hub.Entries, &hubv1.StoredEntry{Seq: seq, EntryHash: bytes.Clone(head[:]), EntryBytes: b})
	}
	if got := hex.EncodeToString(head[:]); got != n.meta.Node.EntryHash {
		t.Fatalf("the entries of the record end at %s, and N-1 was at %s", got, n.meta.Node.EntryHash)
	}
	signHead := func(seq uint64, h [32]byte) *signv1.Envelope {
		b, err := proto.Marshal(&signv1.SignedHead{Seq: seq, EntryHash: h[:], CreatedAt: time.Now().Unix()})
		if err != nil {
			t.Fatal(err)
		}
		return n.signer.Sign(manifest.TypeHead, b)
	}
	hub.Head = signHead(n.meta.Node.AppliedSeq, head)
	hub.Start()
	t.Cleanup(hub.Stop)
	n.start(t, hub)
	s, err := hub.NextSession(30 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	send := func(m *hubv1.HubMessage) {
		t.Helper()
		if err := s.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	heartbeat := func() *hubv1.Heartbeat {
		msgs := s.Messages()
		for i := len(msgs) - 1; i >= 0; i-- {
			if hb := msgs[i].GetHeartbeat(); hb != nil {
				return hb
			}
		}
		return &hubv1.Heartbeat{}
	}
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_ServerTime{ServerTime: &hubv1.ServerTime{Now: time.Now().Unix()}}})
	// What this tree tells the hub it holds is what N-1 last told it.
	skewWait(t, "the position of the record in a Heartbeat", func() bool {
		hb := heartbeat()
		return hb.AppliedSeq == n.meta.Node.AppliedSeq && hb.NodeConfigVersion == n.meta.Node.NodeConfigVersion &&
			hb.CatalogVersion == n.meta.Node.CatalogVersion
	})
	n.sameAnswers(t)

	cfg, err := skew.NodeConfig(n.meta.Node.NodeConfigVersion + 1)
	if err != nil {
		t.Fatal(err)
	}
	cfg.NodeTargetVersion = 6
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_NodeConfig{NodeConfig: cfg}})
	skewWait(t, "the new NodeConfig", func() bool { return heartbeat().NodeConfigVersion == cfg.Version })

	profile, err := skew.BlockProfile(skew.NameBlocked, skew.NameLater)
	if err != nil {
		t.Fatal(err)
	}
	ref, tables, err := skew.Catalog(n.meta.Node.CatalogVersion+1, "filtered-later.example")
	if err != nil {
		t.Fatal(err)
	}
	ep, _ := skew.Endpoint(skew.EndpointOne, profile, storetest.Table(3, 0).GlobalPairId, commonv1.AdminState_ADMIN_STATE_ENABLED)
	chain := &storetest.Chain{Seq: n.meta.Node.AppliedSeq, Head: head}
	stored := chain.Next(t, &policyv1.ConfigEntry{PutBlobs: []*policyv1.BlobRef{storetest.Ref(profile)},
		PutEndpoints: []*policyv1.EndpointRecord{ep}, Catalog: ref})
	hub.SetBlob(storetest.Hash(profile), profile)
	for h, b := range tables {
		hub.SetBlob(h, b)
	}
	hub.Script(func(h *fakehub.Hub) {
		h.Entries = append(h.Entries, &hubv1.StoredEntry{Seq: chain.Seq, EntryHash: chain.Head[:], EntryBytes: stored})
		h.Head = signHead(chain.Seq, chain.Head)
	})
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_HeadNotice{HeadNotice: &hubv1.HeadNotice{Seq: chain.Seq, Class: commonv1.EntryClass_ENTRY_CLASS_POLICY}}})
	if _, err := s.Wait(60*time.Second, func(m *hubv1.NodeMessage) bool {
		return m.GetApplyResult().GetSeq() == chain.Seq && m.GetApplyResult().Ok
	}); err != nil {
		t.Fatalf("the new entry was not applied: %v", err)
	}

	key, err := skew.NodeKey()
	if err != nil {
		t.Fatal(err)
	}
	bundle, ca, err := skew.Zone(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	n.pool.AppendCertsFromPEM(ca)
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_CertBundle{CertBundle: bundle}})
	pt := storetest.Table(3, n.meta.Node.TableVersion+1)
	pt.ExpiresAt = time.Now().Unix() + 1800
	payload, err := proto.Marshal(pt)
	if err != nil {
		t.Fatal(err)
	}
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_PairTable{PairTable: n.signer.Sign(manifest.TypePairTable, payload)}})
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_Revocation{Revocation: &policyv1.Revocation{RevSeq: 1001,
		Kind: policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT, Ids: [][]byte{skew.EndpointID(9)},
		IssuedAt: time.Now().Unix(), ExpiresAt: time.Now().Unix() + 600}}})
	digest := wire.RoleAddrsDigest(cfg)
	send(&hubv1.HubMessage{Body: &hubv1.HubMessage_RoleHold{RoleHold: &hubv1.RoleHold{Held: false, RoleAddrsSha256: digest[:]}}})

	later := skew.Question{Endpoint: skew.EndpointOne, Name: skew.NameLater, Via: "dot"}
	skewWait(t, "the new rule in force", func() bool { return strings.Contains(n.target.Ask(later), "0.0.0.0") })
	skewWait(t, "the new catalogue and the second revocation", func() bool {
		b, err := os.ReadFile(filepath.Join(n.disk.Root, "config", "revocations.json"))
		var l sock.Revocations
		return err == nil && json.Unmarshal(b, &l) == nil && heartbeat().CatalogVersion == ref.CatalogVersion &&
			slices.ContainsFunc(l.Items, func(it sock.RevItem) bool { return it.Seq == 1001 })
	})
	// The record holds a push and a certificate already: what N-1 is to read below is the new
	// ones, so wait until both files are others.
	rewrittenNow := func(path string) bool {
		b, err := os.ReadFile(filepath.Join(n.disk.Dir, filepath.FromSlash(path)))
		return err == nil && !bytes.Equal(b, n.recorded(t, path))
	}
	zones := 0
	for _, e := range n.entries {
		if strings.HasPrefix(e.Path, skew.NodeRoot+"/keys/zone-") {
			zones++
			skewWait(t, "the new certificate in "+e.Path, func() bool { return rewrittenNow(e.Path) })
		}
	}
	if zones != 1 {
		t.Fatalf("the record holds %d zone certificate files", zones)
	}
	skewWait(t, "the new table on disk", func() bool { return rewrittenNow(skew.NodeRoot + "/push/push") })
	n.stop()
	n.noRefusals(t)

	ours, err := skew.Decisions(filepath.Join(n.disk.Root, "image"))
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Problems  []string          `json:"problems"`
		Facts     skew.Facts        `json:"facts"`
		Highest   uint64            `json:"push_highest"`
		Held      bool              `json:"role_held"`
		Certs     int               `json:"zone_certs"`
		Revoked   int               `json:"revocations"`
		SpoolBad  int               `json:"spool_bad"`
		Taken     []string          `json:"spool_taken"`
		Installed uint64            `json:"installed"`
		Decisions map[string]string `json:"decisions"`
	}
	skew.RunReader(t, skew.BuildReader(t, skew.Previous), map[string]any{"mode": "state", "dir": n.disk.Dir}, &got)
	if len(got.Problems) != 0 {
		t.Errorf("N-1 cannot take what this tree wrote: %q", got.Problems)
	}
	want := skew.Facts{AppliedSeq: chain.Seq, EntryHash: hex.EncodeToString(chain.Head[:]), NodeConfigVersion: cfg.Version,
		CatalogVersion: ref.CatalogVersion, TableVersion: pt.Version}
	if got.Facts != want {
		t.Errorf("after the rollback N-1 holds %+v, and this tree was at %+v", got.Facts, want)
	}
	if got.Highest != pt.Version || got.Held || got.Certs != 1 || got.Revoked < 2 || got.SpoolBad != 0 || got.Installed != 5 {
		t.Errorf("N-1 reads push %d, held %v, %d certificates, %d revocations, %d bad spool files, floor %d",
			got.Highest, got.Held, got.Certs, got.Revoked, got.SpoolBad, got.Installed)
	}
	// This tree's dns wrote a file of each kind, and N-1 took it: without one, "none set aside"
	// says nothing about what this tree seals into the spool.
	old := map[string]bool{}
	for _, e := range n.entries {
		if name, ok := strings.CutPrefix(e.Path, skew.NodeRoot+"/spool/"); ok {
			old[name] = true
		}
	}
	for _, dir := range []string{"log/", "cnt/"} {
		if !slices.ContainsFunc(got.Taken, func(name string) bool { return strings.HasPrefix(name, dir) && !old[name] }) {
			t.Errorf("N-1 took no %s spool file of this tree: %q", dir, got.Taken)
		}
	}
	if len(ours) == 0 || !slices.Equal(skewLines(ours), skewLines(got.Decisions)) {
		t.Errorf("N-1 decides otherwise on the image of this tree:\n%q\n%q", skewLines(got.Decisions), skewLines(ours))
	}
}

func skewLines(m map[string]string) []string {
	var out []string
	for _, k := range skew.Sorted(m) {
		out = append(out, k+" "+m[k])
	}
	return out
}
