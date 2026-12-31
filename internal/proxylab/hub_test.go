//go:build linux && ctrlz_xraylab

package proxylab

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/zonekeys"
	"github.com/Kup1ng/CtrlZ-Node/internal/catalog/catalogtest"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// hubSide is the Panel of the lab: the fake hub of internal/agent/fakehub on an address of the far
// namespace, with the TLS and the pin a real node holds, and everything the node needs to serve. The
// node's own key and certificate are made here and written before its first start, so it does not
// enrol.
type hubSide struct {
	hub   *fakehub.Hub
	keys  *storetest.Keys
	chain storetest.Chain
	zone  *authority
	block *authority // the block page's root
	node  leaf
	ca    *authority
	pin   [32]byte

	mu  sync.Mutex
	cfg *hubv1.NodeConfig
	ver uint64
	cur *fakehub.Session
	// The pair table as it is pushed, built once: labPeer belongs to the test that made the hub.
	table *policyv1.PairTable
	// The node's certificates: the zone's, which the Panel sends on every stream, and the block
	// page intermediates, which follow it at a pace (see drive).
	zoneCert *hubv1.HubMessage
	blocks   []*hubv1.HubMessage
}

// pushLife is how long a pushed table holds, as the Panel's hubfail.PushLife says. A table with no
// expiry ahead of the server's time is refused as expired.
const pushLife = 30 * time.Minute

// The pause before the first intermediate, and between two. The node lets 16 CertBundles wait and
// then drops the oldest without a word, so the 65 in one burst can push the zone's out before it is
// taken, and dns then has no certificate on that stream at all. The Panel sends an intermediate
// only when the node asks for one, so it never bursts like that.
const (
	certLead = 500 * time.Millisecond
	certGap  = 20 * time.Millisecond
)

func newHubSide(t testing.TB) *hubSide {
	t.Helper()
	h := &hubSide{hub: fakehub.New(), keys: storetest.NewKeys(t), ca: newAuthority(t, "lab node ca"),
		zone: newAuthority(t, "lab zone ca"), block: newAuthority(t, "lab block root")}
	h.node = h.ca.issue(t, hex.EncodeToString(storetest.NodeID(0)), nil, nil, x509.ExtKeyUsageClientAuth)
	srv := h.ca.issue(t, "lab hub", nil, []net.IP{net.ParseIP(hubIP)}, x509.ExtKeyUsageServerAuth)
	h.pin = srv.spki
	var lis net.Listener
	if err := inNS(nsFar, func() (err error) {
		lis, err = net.Listen("tcp", hubIP+":9443")
		return err
	}); err != nil {
		t.Fatalf("the hub cannot listen: %v", err)
	}
	h.hub.StartOn(lis, grpc.Creds(credentials.NewTLS(&tls.Config{Certificates: []tls.Certificate{srv.tls},
		MinVersion: tls.VersionTLS13, NextProtos: []string{"h2"}, ClientAuth: tls.RequestClientCert})))
	h.table = pairTable(1)
	h.zoneCert = h.certBundle(t)
	for a := range blockAccounts {
		h.blocks = append(h.blocks, h.blockBundle(t, a))
	}
	h.fill(t)
	go h.accept()
	return h
}

// fill puts the policy of the lab into the log: the profile, the block page, the catalogue (whose
// never-proxied list must exist, or every Redirect is Bypass) and every Endpoint.
func (h *hubSide) fill(t testing.TB) {
	t.Helper()
	cat := catalogtest.New(t, 1, 7)
	for k, b := range cat.Files {
		h.hub.SetBlob(k, b)
	}
	page := blockPageBlob(t)
	profile := profileBlob(t, page)
	pageHash := storetest.Hash(page)
	eps := endpointIDs()
	for first := 0; first < len(eps); first += 100 {
		e := &policyv1.ConfigEntry{}
		if first == 0 {
			e.PairTable = pairTable(0)
			e.Catalog = cat.Ref
			h.hub.SetBlob(storetest.Hash(profile), profile)
			h.hub.SetBlob(pageHash, page)
			e.PutBlobs = []*policyv1.BlobRef{storetest.Ref(profile),
				{Hash: pageHash[:], Size: uint64(len(page)), Kind: policyv1.BlobKind_BLOB_KIND_BLOCK_PAGE}}
		}
		for _, ep := range eps[first:min(first+100, len(eps))] {
			e.PutEndpoints = append(e.PutEndpoints, endpointRecord(ep, profile))
		}
		stored := h.chain.Next(t, e)
		h.hub.Script(func(f *fakehub.Hub) {
			f.Entries = append(f.Entries, &hubv1.StoredEntry{Seq: h.chain.Seq, EntryHash: h.chain.Head[:], EntryBytes: stored})
		})
	}
	sh, err := proto.Marshal(&signv1.SignedHead{Seq: h.chain.Seq, EntryHash: h.chain.Head[:], CreatedAt: time.Now().Unix()})
	if err != nil {
		t.Fatal(err)
	}
	head := h.keys.SignPayload("ctrlz/head", sh)
	h.hub.Script(func(f *fakehub.Hub) { f.Head = head })
}

func (h *hubSide) certBundle(t testing.TB) *hubv1.HubMessage {
	t.Helper()
	l := h.zone.issue(t, zoneName, []string{zoneName, "*." + zoneName, "*.verify." + zoneName}, nil, x509.ExtKeyUsageServerAuth)
	kder, err := x509.MarshalPKCS8PrivateKey(l.key)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := zonekeys.Seal(&h.node.key.PublicKey, kder)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(append([]byte(nil), l.certPEM...), h.zone.pem...)
	return &hubv1.HubMessage{Body: &hubv1.HubMessage_CertBundle{CertBundle: &hubv1.CertBundle{
		Kind: signv1.Kind_KIND_CERTS, WrappedKey: wrapped, ChainPem: chain, NotAfter: time.Now().Add(19 * 24 * time.Hour).Unix()}}}
}

// blockBundle is the block page intermediate of one account (p4b 10.3): path length 0, serverAuth
// alone, and name constraints that exclude the node's zone, the panel and every address. The
// headers case needs it, because only over TLS does a request head reach ctrlz-block whole.
func (h *hubSide) blockBundle(t testing.TB, account int) *hubv1.HubMessage {
	t.Helper()
	k := newKey(t)
	tmpl := &x509.Certificate{SerialNumber: nextSerial(t), Subject: pkix.Name{CommonName: "lab block intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(6 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{serverAuth},
		PermittedDNSDomainsCritical: true, ExcludedDNSDomains: []string{zoneName, panelHost},
		ExcludedIPRanges: []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, h.block.cert, &k.PublicKey, h.block.key)
	if err != nil {
		t.Fatal(err)
	}
	p8, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := zonekeys.Seal(&h.node.key.PublicKey, p8)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), h.block.pem...)
	return &hubv1.HubMessage{Body: &hubv1.HubMessage_CertBundle{CertBundle: &hubv1.CertBundle{Kind: signv1.Kind_KIND_CERTS,
		WrappedKey: wrapped, ChainPem: chain, NotAfter: tmpl.NotAfter.Unix(), Use: hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE,
		AccountHash: id16(0xac, account), BlockRootEpoch: []byte(blockEpoch)}}}
}

// identity is what the install and the enrolment leave on a node's disk.
func (h *hubSide) identity(t testing.TB) (files map[string][]byte, rootJSON []byte) {
	t.Helper()
	root, err := protojson.Marshal(h.keys.Root)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: h.ca.cert.Raw})
	return map[string][]byte{
		"node.key": h.node.keyPEM, "node.crt": h.node.certPEM, "node_ca.pem": caPEM,
		"hub.pin": []byte("sha256//" + base64.StdEncoding.EncodeToString(h.pin[:]) + "\n"), "root.json": root,
	}, root
}

// accept drives every Control stream the node opens: the whole state a hub sends on a new stream,
// then the server's time, without which the node goes into local mode.
func (h *hubSide) accept() {
	for {
		s, err := h.hub.NextSession(time.Hour)
		if err != nil {
			continue
		}
		go h.drive(s)
	}
}

func serverTime() *hubv1.HubMessage {
	return &hubv1.HubMessage{Body: &hubv1.HubMessage_ServerTime{ServerTime: &hubv1.ServerTime{Now: time.Now().Unix()}}}
}

// pushedTable is the pair table as the Panel pushes it: signed again for each push, with an expiry
// ahead. The version stays, so each later push is a redelivery that only extends it.
func (h *hubSide) pushedTable() *hubv1.HubMessage {
	pt := proto.CloneOf(h.table)
	pt.ExpiresAt = time.Now().Add(pushLife).Unix()
	payload, err := proto.Marshal(pt)
	if err != nil {
		panic(err) // a fixed message of the lab: it marshals or the lab is broken
	}
	return &hubv1.HubMessage{Body: &hubv1.HubMessage_PairTable{PairTable: h.keys.SignPayload(manifest.TypePairTable, payload)}}
}

func (h *hubSide) drive(s *fakehub.Session) {
	h.mu.Lock()
	cfg, seq := h.cfg, h.chain.Seq
	h.cur = s
	h.mu.Unlock()
	msgs := []*hubv1.HubMessage{serverTime()}
	if cfg != nil {
		msgs = append(msgs, &hubv1.HubMessage{Body: &hubv1.HubMessage_NodeConfig{NodeConfig: cfg}})
	}
	msgs = append(msgs, h.pushedTable(), &hubv1.HubMessage{Body: &hubv1.HubMessage_HeadNotice{
		HeadNotice: &hubv1.HeadNotice{Seq: seq, Class: commonv1.EntryClass_ENTRY_CLASS_POLICY}}}, h.zoneCert)
	for _, m := range msgs {
		if s.Send(m) != nil {
			return
		}
	}
	pause := certLead
	for _, m := range h.blocks {
		select {
		case <-s.Done():
			return
		case <-time.After(pause):
		}
		pause = certGap
		if s.Send(m) != nil {
			return
		}
	}
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	for {
		select {
		case <-s.Done():
			return
		case <-tick.C:
			// The Panel pushes the table again with its time.
			if s.Send(serverTime()) != nil || s.Send(h.pushedTable()) != nil {
				return
			}
		}
	}
}

// configure makes c the NodeConfig of the next stream, under a version above every one before it,
// and sends it on the open one.
func (h *hubSide) configure(c *hubv1.NodeConfig) {
	h.mu.Lock()
	h.ver++
	c.Version = h.ver
	h.cfg = c
	cur := h.cur
	h.mu.Unlock()
	if cur != nil {
		_ = cur.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_NodeConfig{NodeConfig: c}})
	}
}

// forget drops the current stream, so that only a heartbeat of a stream opened after it counts.
func (h *hubSide) forget() {
	h.mu.Lock()
	h.cur = nil
	h.mu.Unlock()
}

// heartbeat is the newest Heartbeat of the current stream, or nil.
func (h *hubSide) heartbeat() *hubv1.Heartbeat {
	h.mu.Lock()
	cur := h.cur
	h.mu.Unlock()
	if cur == nil {
		return nil
	}
	msgs := cur.Messages()
	for i := len(msgs) - 1; i >= 0; i-- {
		if hb := msgs[i].GetHeartbeat(); hb != nil {
			return hb
		}
	}
	return nil
}

// healthy counts the configs of want that the node reports healthy.
func healthy(hb *hubv1.Heartbeat, want map[string][sha256.Size]byte) int {
	n := 0
	for _, c := range hb.GetXrayConfigs() {
		// Healthy alone is not enough: an edit that is refused or waits leaves the outbound of
		// before serving as last good, and that one is healthy too.
		sum, ok := want[string(c.GetId())]
		if ok && c.GetHealthy() && c.GetState() == hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_APPLIED &&
			bytes.Equal(c.GetFragmentSha256(), sum[:]) {
			n++
		}
	}
	return n
}
