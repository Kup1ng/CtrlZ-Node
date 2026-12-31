package agent_test

// G8 and G3 for the block intermediate (p4b-proxy 15.4, T-208): the key of an
// intermediate, and the root's scalar, are never in a file on the node, in a log, in
// an alert, in the text of an error or in a command, on the good path, on the paths
// that refuse a bundle, and across a restart of the node (which loses the keys: the
// part asks the hub again).
//
// The block process is the real internal/blockpage server on the other end of the
// real block socket codec, so the key travels the whole way it travels in production
// and is used for a real TLS handshake (the positive control: a scan that finds
// nothing proves something only when the key did arrive). Only the agent and the
// part are the test's side of the wire; the hub's CertBundle is built here.
//
// The part-only test runs everywhere. The agent test needs the lab (Linux).
//
// Mutants: the part logs the unsealed key or the error text of the unseal; the agent
// puts the bundle in the stored state; the block server logs a refused intermediate
// with its bytes; a key kept in keys/ like a zone key. Each fails a scan below.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/alert"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/blockside"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock/sockfake"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/zonekeys"
	"github.com/Kup1ng/CtrlZ-Node/internal/blockpage"
	"github.com/Kup1ng/CtrlZ-Node/internal/testsink"
)

var (
	bkEpoch   = []byte("EPOCH001")
	bkAccount = []byte("0123456789abcdef")
)

const bkZone, bkPanel = "dns.example.net", "panel.example.net"

// bkAuthority is one account's root, as the hub derives it. The node never holds its
// key, and the bundle carries only the root's certificate. The scan for the root's
// scalar is therefore a structural guard only: it cannot fire today, and it would catch
// a later change that makes the node derive, request or keep a root scalar. The
// intermediate's canaries are the ones that prove something, since they travel unsealed
// through the part and the TLS handshake shows they arrived.
type bkAuthority struct {
	key  *ecdsa.PrivateKey
	cert *x509.Certificate
}

func newBkAuthority(t testing.TB) *bkAuthority {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tm := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Ctrl Z Block Page test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(1000 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 1, KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tm, tm, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &bkAuthority{key: k, cert: c}
}

// bundle is a CertBundle for the account with a fresh intermediate sealed to sealTo,
// and the canaries it holds: the intermediate's private key in the encodings a leak
// could use. mut changes the intermediate's template to make a bundle the node refuses.
func (a *bkAuthority) bundle(t testing.TB, sealTo *ecdsa.PublicKey, mut func(*x509.Certificate)) (*hubv1.CertBundle, [][]byte) {
	t.Helper()
	ik, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tm := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "Intermediate"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		MaxPathLen: 0, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		PermittedDNSDomainsCritical: true, ExcludedDNSDomains: []string{"example.net"},
		ExcludedIPRanges: []*net.IPNet{{IP: net.IPv4zero.To4(), Mask: net.CIDRMask(0, 32)}, {IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)}}}
	if mut != nil {
		mut(tm)
	}
	der, err := x509.CreateCertificate(rand.Reader, tm, a.cert, &ik.PublicKey, a.key)
	if err != nil {
		t.Fatal(err)
	}
	p8, _ := x509.MarshalPKCS8PrivateKey(ik)
	wrapped, err := zonekeys.Seal(sealTo, p8)
	if err != nil {
		t.Fatal(err)
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: a.cert.Raw})...)
	cb := &hubv1.CertBundle{Kind: signv1.Kind_KIND_CERTS, WrappedKey: wrapped, ChainPem: chain, NotAfter: tm.NotAfter.Unix(),
		Use: hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE, AccountHash: bkAccount, BlockRootEpoch: bkEpoch}
	return cb, keyCanaries(ik)
}

// keyCanaries are the private key as PKCS#8, as SEC 1 and as the bare scalar, each in
// the forms a leak takes (raw, hex, base64).
//
// forms() cuts a base64 form to its first 48 characters, which is 36 bytes. The PKCS#8
// DER of every P-256 key opens with the same 36-byte header (up to the scalar), so a
// needle cut from the front of the whole DER would match any P-256 PKCS#8 PEM on the
// node, this key or not. The PKCS#8 form therefore starts after that header (36 is a
// multiple of 3, so the base64 of the tail is the tail of the base64 and a PEM body
// still contains it). A PEM body wraps at 64 characters, so the 16 characters after the
// header (12 bytes of the scalar) are added as a needle that fits the first PEM line.
func keyCanaries(k *ecdsa.PrivateKey) [][]byte {
	p8, _ := x509.MarshalPKCS8PrivateKey(k)
	const p8Header = 36
	sec1, _ := x509.MarshalECPrivateKey(k)
	var out [][]byte
	for _, b := range [][]byte{p8[p8Header:], p8[p8Header : p8Header+12], sec1, k.D.FillBytes(make([]byte, 32))} {
		out = append(out, forms(b)...)
	}
	return out
}

// blockRig is the node's block side: the agent's part and the block process, joined
// by the socket the agent serves. A restart of the node makes a new rig.
type blockRig struct {
	t      testing.TB
	part   *blockside.Part
	srv    *blockpage.Server
	node   *ecdsa.PrivateKey
	cancel context.CancelFunc

	mu    sync.Mutex
	asked int // BlockKeyRequests that went to the hub
}

type bkFaults struct{}

func (bkFaults) Set(hubv1.NodeFault, bool) {}

func newBlockRig(t testing.TB, node *ecdsa.PrivateKey, now func() time.Time) *blockRig {
	t.Helper()
	srv, err := blockpage.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	r := &blockRig{t: t, node: node, srv: srv}
	r.part = blockside.New(blockside.Config{Faults: bkFaults{}, Now: now,
		// The part dials a fresh pair at each session, and the block process serves its end.
		Dial: func(context.Context) (net.Conn, error) {
			block, ag := sockfake.BlockPair()
			srv.ServeAgent(block.Conn)
			return ag.Conn, nil
		}})
	r.part.Attach(blockside.Host{
		Unseal:    func(w []byte) ([]byte, error) { return zonekeys.Unseal(node, w) },
		PageBlob:  func([32]byte) []byte { return nil },
		Outside:   func(m *hubv1.NodeMessage) bool { r.mu.Lock(); r.asked++; r.mu.Unlock(); return true },
		ControlUp: func() bool { return true },
		HubNow:    func() int64 { return time.Now().Unix() },
	})
	return r
}

func (r *blockRig) asks() int { r.mu.Lock(); defer r.mu.Unlock(); return r.asked }

func nodeConfigWithRoot() *hubv1.NodeConfig {
	nc := testNodeConfig(2)
	nc.Zones, nc.PanelHostnames, nc.BlockRootEpoch = []string{bkZone}, []string{bkPanel}, bkEpoch
	return nc
}

// handshake is a visitor of a blocked name: the proxy's serve frame, then TLS to the
// block process, which asks the agent for the account's key and mints a leaf under it.
func (r *blockRig) handshake(root *x509.Certificate) error {
	srvEnd, cli := net.Pipe()
	go r.srv.ServeConn(srvEnd)
	defer cli.Close()
	_ = cli.SetDeadline(time.Now().Add(10 * time.Second))
	f := &sock.ServeFrame{Name: "tenant.test", Port: 443, Endpoint: bkAccount, Account: bkAccount, Source: []byte{192, 0, 2, 7}}
	if err := sock.ServeCodec.Write(cli, f); err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	tc := tls.Client(cli, &tls.Config{ServerName: "tenant.test", RootCAs: pool, MinVersion: tls.VersionTLS12})
	return tc.Handshake()
}

// mustAskForTheKey is a node that restarted: no handshake may succeed, since no key is
// kept anywhere, and the part asks the hub for one as soon as the block process has the
// epoch and a visitor needs it.
func (r *blockRig) mustAskForTheKey(t testing.TB, root *x509.Certificate) {
	t.Helper()
	for deadline := time.Now().Add(15 * time.Second); r.asks() == 0; time.Sleep(20 * time.Millisecond) {
		if err := r.handshake(root); err == nil {
			t.Fatal("a restarted node served a key it could only have kept")
		}
		if time.Now().After(deadline) {
			t.Fatal("a restarted node did not ask the hub for its key")
		}
	}
}

// scanner checks every place the node can leave a secret for the canaries.
type scanner struct {
	t       *testing.T
	needles [][]byte
}

func (s *scanner) add(n ...[][]byte) {
	for _, x := range n {
		s.needles = append(s.needles, x...)
	}
}

func (s *scanner) check(what string, hay []byte) {
	s.t.Helper()
	for _, n := range s.needles {
		if strings.Contains(string(hay), string(n)) {
			s.t.Errorf("%s holds a canary key (%d bytes, starting %x)", what, len(n), n[:min(len(n), 4)])
		}
	}
}

func (s *scanner) dir(root string) (files int) {
	s.t.Helper()
	err := filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, rerr := os.ReadFile(p)
		if rerr != nil {
			return rerr
		}
		files++
		s.check("file "+strings.TrimPrefix(filepath.ToSlash(p), filepath.ToSlash(root)), b)
		return nil
	})
	if err != nil {
		s.t.Fatal(err)
	}
	return files
}

// The part and the block process alone, which runs on every platform: a good bundle
// reaches the block process and is used; a bundle that is refused, one that does not
// open and one for another epoch are refused with an error that holds no key; nothing
// reaches a log; and a restart of the node loses the keys, so the part asks the hub.
func TestBlockKeysReachOnlyTheBlockProcessAndLeaveNoTrace(t *testing.T) {
	sinks := testsink.Start(t)
	sinks.Control(t)
	node, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	auth := newBkAuthority(t)
	sc := &scanner{t: t}
	sc.add(keyCanaries(auth.key))

	rig := newBlockRig(t, node, time.Now)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go rig.part.Run(ctx)
	rig.part.Config(nodeConfigWithRoot())

	// Refused: the constraints leave the zone open; sealed to another node; another epoch.
	open, c1 := auth.bundle(t, &node.PublicKey, func(c *x509.Certificate) { c.ExcludedDNSDomains = []string{"unrelated.test"} })
	sealedElsewhere, c2 := auth.bundle(t, &other.PublicKey, nil)
	late, c3 := auth.bundle(t, &node.PublicKey, nil)
	late.BlockRootEpoch = []byte("EPOCH002")
	sc.add(c1, c2, c3)
	for label, cb := range map[string]*hubv1.CertBundle{"open constraints": open, "sealed to another key": sealedElsewhere, "another epoch": late} {
		err := rig.part.Bundle(cb)
		if err == nil {
			t.Fatalf("%s: the bundle was accepted", label)
		}
		sc.check("the error of "+label, []byte(err.Error()))
	}
	// Nothing was taken, so the block process has no key yet. The ask follows the epoch,
	// which reaches the block process in a session of its own, so the visitor retries until
	// the part has asked (mustAskForTheKey) instead of reading the count after one try.
	rig.mustAskForTheKey(t, auth.cert)

	// The good bundle: it reaches the block process, which signs a leaf with it.
	good, c4 := auth.bundle(t, &node.PublicKey, nil)
	sc.add(c4)
	if err := rig.part.Bundle(good); err != nil {
		t.Fatal(err)
	}
	var err error
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if err = rig.handshake(auth.cert); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("the key never reached the block process: %v", err)
	}

	// A restart of the node: new part, new block process, no key anywhere, the hub is asked.
	cancel()
	ctx2, cancel2 := context.WithCancel(context.Background())
	defer cancel2()
	rig2 := newBlockRig(t, node, time.Now)
	go rig2.part.Run(ctx2)
	rig2.part.Config(nodeConfigWithRoot())
	rig2.mustAskForTheKey(t, auth.cert)
	time.Sleep(200 * time.Millisecond)
	sinks.Stop()
	sc.check("the log output", sinks.Bytes())
}

// The whole node: a lab agent with the part, the CertBundles arriving from the hub as
// they do in production, and a restart. Afterwards the agent's whole directory, every
// log sink, every alert and every command the agent ran are scanned for the keys.
func TestAgentKeepsNoBlockKeyOnDiskOrInLogs(t *testing.T) {
	l := newLab(t) // skips on Windows
	sinks := testsink.Start(t)
	l.cfg.Alert = teeAlerts{mem: l.alerts, out: sinks}
	sinks.Control(t)
	auth := newBkAuthority(t)
	sc := &scanner{t: t}
	sc.add(keyCanaries(auth.key))

	rig := newBlockRig(t, l.idp.node, l.now)
	l.cfg.Parts = append(l.cfg.Parts, rig.part)
	l.start()
	s := l.session()
	_ = s.Send(serverTime())
	_ = s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_NodeConfig{NodeConfig: nodeConfigWithRoot()}})
	eventually(t, "the config", func() bool { return lastHB(s).NodeConfigVersion == 2 })
	keysBefore := map[string]bool{}
	for _, n := range keysDirEntries(l) {
		keysBefore[n] = true
	}

	// A bundle the node refuses raises an alert that holds no key.
	open, c1 := auth.bundle(t, &l.idp.node.PublicKey, func(c *x509.Certificate) { c.ExcludedDNSDomains = []string{"unrelated.test"} })
	sc.add(c1)
	_ = s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_CertBundle{CertBundle: open}})
	eventually(t, "the refusal", func() bool { return l.alerts.Count(alert.CertBundleRefused) > 0 })

	good, c2 := auth.bundle(t, &l.idp.node.PublicKey, nil)
	sc.add(c2)
	_ = s.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_CertBundle{CertBundle: good}})
	var err error
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if err = rig.handshake(auth.cert); err == nil {
			break
		}
	}
	if err != nil {
		t.Fatalf("the key never reached the block process: %v", err)
	}

	// Restart the node: a new agent over the same directory, a new block process. The
	// key is not on disk, so the new part has none and asks the hub.
	rig2 := newBlockRig(t, l.idp.node, l.now)
	for i, p := range l.cfg.Parts {
		if p == agent.Part(rig.part) {
			l.cfg.Parts[i] = rig2.part
		}
	}
	l.restart()
	l.attachDNS()
	s2 := l.session()
	_ = s2.Send(serverTime())
	eventually(t, "the config after the restart", func() bool { return lastHB(s2).NodeConfigVersion == 2 })
	// The hub sends its NodeConfig again on every connection, and that is what hands the
	// root's epoch to the new part: the stored one is not replayed to parts by the agent.
	_ = s2.Send(&hubv1.HubMessage{Body: &hubv1.HubMessage_NodeConfig{NodeConfig: nodeConfigWithRoot()}})
	rig2.mustAskForTheKey(t, auth.cert)
	time.Sleep(300 * time.Millisecond)
	l.stop()
	sinks.Stop()

	sc.check("the log output and alerts", sinks.Bytes())
	var calls strings.Builder
	for _, c := range l.runner.Calls() {
		calls.WriteString(c.String() + "\n")
		sc.check("the stdin of "+c.Name, c.Stdin)
	}
	sc.check("a command line", []byte(calls.String()))
	if n := sc.dir(l.dir); n == 0 {
		t.Fatal("no file was scanned")
	}
	if l.keyFiles() != 0 {
		t.Errorf("%d key files under keys/: a block intermediate must never be stored", l.keyFiles())
	}
	// Whatever the name, nothing new may sit under keys/: a key file the scan cannot
	// match by content (sealed, or re-wrapped) would still be a key kept on the node (G8).
	for _, n := range keysDirEntries(l) {
		if !keysBefore[n] {
			t.Errorf("keys/%s appeared while block bundles were handled", n)
		}
	}
	// The agent writes system paths (/etc/ctrlz, unbound, xray, conntrack) into an
	// in-memory fake, not into l.dir; a key written there would be on the node's disk.
	// The agent is stopped, so the map is read without its lock.
	for p, b := range l.files.M {
		sc.check("system file "+p, b)
	}
}

// keysDirEntries lists the names under the lab's keys/ directory.
func keysDirEntries(l *lab) []string {
	ents, _ := os.ReadDir(filepath.Join(l.cfg.Root, "keys"))
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// The needles of two different keys share nothing: the fixed DER header of every
// P-256 key must not be a needle, or any key file on the node would be a false leak.
func TestKeyCanariesIdentifyOneKey(t *testing.T) {
	a, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p8, _ := x509.MarshalPKCS8PrivateKey(b)
	pemB := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: p8})
	sc := &scanner{t: t}
	sc.add(keyCanaries(a))
	sc.check("another key's PKCS#8 PEM", pemB) // fails the test if any needle of a is in it
	sc2 := &scanner{t: t}
	sc2.add(keyCanaries(b))
	found := false
	for _, n := range sc2.needles {
		if strings.Contains(string(pemB), string(n)) {
			found = true
		}
	}
	if !found {
		t.Fatal("the key's own PKCS#8 PEM holds none of its canaries: the scan could not see a leak")
	}
}
