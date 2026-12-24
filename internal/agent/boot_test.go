package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/Kup1ng/CtrlZ-Shared/enrollproof"
	enrollv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/enroll/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/blockside"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/fakehub"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/hubconn"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sysx/fake"
	"github.com/Kup1ng/CtrlZ-Node/internal/enroll"
	"github.com/Kup1ng/CtrlZ-Node/internal/labroot"
	"github.com/Kup1ng/CtrlZ-Node/internal/peer"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

const bootToken = "tkn_BootTestTokenValue_0123456789abcdef"

// enrollHub is the hub's two services as the node meets them at install: the
// enrolment service behind TLS under a pin, which approves only when the test says
// so, and the Control service of the fake hub.
type enrollHub struct {
	enrollv1.UnimplementedEnrollmentServer
	caKey  *ecdsa.PrivateKey
	caCert *x509.Certificate
	caPEM  []byte
	pin    [32]byte
	lis    *bufconn.Listener
	srv    *grpc.Server

	approve atomic.Bool
	enrolls atomic.Int32
	// busy is how many Enroll calls the hub still answers with its limiter's code.
	busy   atomic.Int32
	mu     sync.Mutex
	id     []byte
	pub    *ecdsa.PublicKey
	issued []byte
}

func newEnrollHub(t *testing.T) *enrollHub {
	t.Helper()
	h := &enrollHub{}
	serial := func() *big.Int { n, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 100)); return n }
	h.caKey, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ctpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "node CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	cder, err := x509.CreateCertificate(rand.Reader, ctpl, ctpl, &h.caKey.PublicKey, h.caKey)
	if err != nil {
		t.Fatal(err)
	}
	h.caCert, _ = x509.ParseCertificate(cder)
	h.caPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cder})
	hk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	htpl := &x509.Certificate{SerialNumber: serial(), Subject: pkix.Name{CommonName: "hub"}, DNSNames: []string{"hub.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	hder, err := x509.CreateCertificate(rand.Reader, htpl, h.caCert, &hk.PublicKey, h.caKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(hder)
	h.pin = sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	h.lis = bufconn.Listen(1 << 20)
	h.srv = grpc.NewServer(grpc.Creds(credentials.NewTLS(&tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{hder}, PrivateKey: hk}}, MinVersion: tls.VersionTLS13})))
	enrollv1.RegisterEnrollmentServer(h.srv, h)
	go func() { _ = h.srv.Serve(h.lis) }()
	t.Cleanup(h.srv.Stop)
	return h
}

func (h *enrollHub) Enroll(_ context.Context, r *enrollv1.EnrollRequest) (*enrollv1.EnrollResponse, error) {
	h.enrolls.Add(1)
	if h.busy.Add(-1) >= 0 {
		return nil, status.Error(codes.ResourceExhausted, "limiter")
	}
	if r.Token != bootToken {
		return nil, status.Error(codes.PermissionDenied, "token")
	}
	csr, err := x509.ParseCertificateRequest(r.CsrDer)
	if err != nil || csr.CheckSignature() != nil {
		return nil, status.Error(codes.InvalidArgument, "csr")
	}
	pub := csr.PublicKey.(*ecdsa.PublicKey)
	spki, _ := x509.MarshalPKIXPublicKey(pub)
	sum := sha256.Sum256(spki)
	h.mu.Lock()
	defer h.mu.Unlock()
	h.id = make([]byte, 16)
	_, _ = rand.Read(h.id)
	h.pub = pub
	return &enrollv1.EnrollResponse{EnrollmentId: h.id, KeyFingerprint: hex.EncodeToString(sum[:])}, nil
}

func (h *enrollHub) Poll(_ context.Context, r *enrollv1.PollRequest) (*enrollv1.PollResponse, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if string(r.EnrollmentId) != string(h.id) || !enrollproof.Verify(h.pub, h.id, r.ProofSig) {
		return nil, status.Error(codes.PermissionDenied, "proof")
	}
	if !h.approve.Load() {
		return &enrollv1.PollResponse{State: enrollv1.EnrollState_ENROLL_STATE_PENDING}, nil
	}
	if h.issued == nil {
		tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0"},
			NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(30 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
		der, err := x509.CreateCertificate(rand.Reader, tpl, h.caCert, h.pub, h.caKey)
		if err != nil {
			return nil, err
		}
		h.issued = der
	}
	return &enrollv1.PollResponse{State: enrollv1.EnrollState_ENROLL_STATE_APPROVED, NodeId: bytes.Repeat([]byte{0xa0}, 16),
		ClientCertDer: h.issued, CaChainDer: [][]byte{h.caCert.Raw}}, nil
}

// bootRig is a node directory as the install leaves it before the first start: the
// config, the hub's pin and CA, root.json and the enrolment token, and no identity.
type bootRig struct {
	env  bootEnv
	keys string
	out  *bytes.Buffer
}

func newBootRig(t *testing.T, caPEM []byte, pin [32]byte, rootJSON []byte) *bootRig {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the image swap is a symlink rename, which is Linux")
	}
	dir := t.TempDir()
	root := filepath.Join(dir, "ctrlz")
	keys := filepath.Join(root, "keys")
	if err := os.MkdirAll(keys, 0o700); err != nil {
		t.Fatal(err)
	}
	write := func(p, s string) {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	confPath := filepath.Join(dir, "agent.conf")
	write(confPath, "hub=hub.test\ndns_bind_ip=10.0.0.5\ndns_advertised_ip=203.0.113.5\nproxy_bind_ip=10.0.0.6\nproxy_advertised_ip=203.0.113.6\n")
	write(filepath.Join(keys, hubconn.HubPinFile), "sha256//"+base64.StdEncoding.EncodeToString(pin[:])+"\n")
	write(filepath.Join(keys, hubconn.NodeCAFile), string(caPEM))
	write(filepath.Join(keys, hubconn.RootFile), string(rootJSON))
	write(filepath.Join(keys, enroll.TokenFile), bootToken+"\n")
	osrel := filepath.Join(dir, "os-release")
	write(osrel, "PRETTY_NAME=\"Ubuntu 24.04 LTS\"\n")
	out := &bytes.Buffer{}
	return &bootRig{keys: keys, out: out, env: bootEnv{
		Version: "vtest", Root: root, ConfPath: confPath, SockPath: filepath.Join(dir, "a.sock"),
		OSReleasePath: osrel, Out: out,
		Hostname:  func() (string, error) { return "node-1.example", nil },
		LookupUID: func(string) (uint32, error) { return 0, nil },
	}}
}

// The first start of a node that holds no certificate: the agent enrols, waits for the
// admin's approval without opening Control (nothing but the enrolment service is
// spoken to, R19), stores the certificate, and then opens Control.
func TestBootEnrolsThenOpensControl(t *testing.T) {
	eh := newEnrollHub(t)
	keysFix := storetest.NewKeys(t)
	rootJSON, err := protojson.Marshal(keysFix.Root)
	if err != nil {
		t.Fatal(err)
	}
	rig := newBootRig(t, eh.caPEM, eh.pin, rootJSON)
	hub := fakehub.New()
	hub.Start()
	t.Cleanup(hub.Stop)

	rig.env.TuneEnroll = func(c *enroll.Config) {
		c.PollEvery = 20 * time.Millisecond
		c.CallTimeout = 5 * time.Second
		c.Dial = func(ctx context.Context, _ string) (net.Conn, error) { return eh.lis.DialContext(ctx) }
	}
	rig.env.Tune = func(c *Config) {
		c.SockGroup = ""
		c.PeerCheck = func(net.Conn) error { return nil }
		c.Dial = func(hubconn.Role) (*grpc.ClientConn, error) { return hub.Dial() }
		c.Runner, c.Files = &fake.Runner{}, fake.NewFiles(nil)
		c.NoSystem, c.SkipHostChecks = true, true
		c.HeartbeatEvery = 50 * time.Millisecond
		c.RetryEvery, c.LogPoll, c.ProbeEvery = time.Hour, time.Hour, time.Hour
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- boot(ctx, rig.env) }()
	t.Cleanup(func() { cancel(); <-done })

	// While the admin has not approved, the node has enrolled once and opened no Control.
	deadline := time.Now().Add(10 * time.Second)
	for eh.enrolls.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if eh.enrolls.Load() != 1 {
		t.Fatalf("Enroll called %d times", eh.enrolls.Load())
	}
	if s, err := hub.NextSession(400 * time.Millisecond); err == nil {
		t.Fatalf("Control opened before approval: %v", s)
	}
	if _, err := os.Stat(filepath.Join(rig.keys, hubconn.NodeCertFile)); err == nil {
		t.Fatal("a certificate before approval")
	}
	if _, err := os.Stat(filepath.Join(rig.keys, enroll.TokenFile)); err == nil {
		t.Error("the token is still on disk after the hub answered")
	}
	if !strings.Contains(rig.out.String(), "key fingerprint") || strings.Contains(rig.out.String(), bootToken) {
		t.Errorf("console: %q", rig.out.String())
	}

	eh.approve.Store(true)
	s, err := hub.NextSession(10 * time.Second)
	if err != nil {
		t.Fatalf("no Control stream after approval: %v", err)
	}
	m, err := s.Wait(5*time.Second, func(m *hubv1.NodeMessage) bool { return m.GetHeartbeat() != nil })
	if err != nil {
		t.Fatal(err)
	}
	if m.GetHeartbeat().NodeVersion != "vtest" {
		t.Errorf("heartbeat version %q", m.GetHeartbeat().NodeVersion)
	}
	// The files are what the hub issued, and the pending record is gone.
	crt, err := os.ReadFile(filepath.Join(rig.keys, hubconn.NodeCertFile))
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(crt)
	if blk == nil || !bytes.Equal(blk.Bytes, eh.issued) {
		t.Error("node.crt is not the certificate the hub issued")
	}
	if fi, err := os.Stat(filepath.Join(rig.keys, hubconn.NodeKeyFile)); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("node.key: %v %v", fi, err)
	}
	if _, err := os.Stat(filepath.Join(rig.keys, enroll.PendingFile)); err == nil {
		t.Error("the pending record outlived the enrolment")
	}
}

// A node that already holds its identity does not enrol: the hub's enrolment service
// is never called, even with a token file lying around.
func TestBootWithAnIdentityDoesNotEnrol(t *testing.T) {
	eh := newEnrollHub(t)
	rootJSON, _ := protojson.Marshal(storetest.NewKeys(t).Root)
	rig := newBootRig(t, eh.caPEM, eh.pin, rootJSON)
	// enrol once to get a real identity on disk, then start again
	eh.approve.Store(true)
	hub := fakehub.New()
	hub.Start()
	t.Cleanup(hub.Stop)
	rig.env.TuneEnroll = func(c *enroll.Config) {
		c.PollEvery = 10 * time.Millisecond
		c.Dial = func(ctx context.Context, _ string) (net.Conn, error) { return eh.lis.DialContext(ctx) }
	}
	rig.env.Tune = func(c *Config) {
		c.SockGroup = ""
		c.PeerCheck = func(net.Conn) error { return nil }
		c.Dial = func(hubconn.Role) (*grpc.ClientConn, error) { return hub.Dial() }
		c.Runner, c.Files = &fake.Runner{}, fake.NewFiles(nil)
		c.NoSystem, c.SkipHostChecks = true, true
		c.RetryEvery, c.LogPoll, c.ProbeEvery = time.Hour, time.Hour, time.Hour
	}
	run := func() (context.CancelFunc, chan error) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- boot(ctx, rig.env) }()
		return cancel, done
	}
	cancel, done := run()
	if _, err := hub.NextSession(10 * time.Second); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
	if eh.enrolls.Load() != 1 {
		t.Fatalf("first start: %d Enroll calls", eh.enrolls.Load())
	}
	if err := os.WriteFile(filepath.Join(rig.keys, enroll.TokenFile), []byte(bootToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cancel, done = run()
	defer func() { cancel(); <-done }()
	if _, err := hub.NextSession(10 * time.Second); err != nil {
		t.Fatalf("second start: %v", err)
	}
	if eh.enrolls.Load() != 1 {
		t.Errorf("a node with an identity enrolled again (%d calls)", eh.enrolls.Load())
	}
}

// A release build refuses the lab test root at load: before it has made a key or
// spent the token, and the root cache never serves it later either.
func TestBootRefusesTheLabRootInAReleaseBuild(t *testing.T) {
	if labroot.Lab {
		t.Skip("a lab build accepts the lab root")
	}
	labJSON, err := os.ReadFile(filepath.Join("..", "labroot", "testdata", "root.json"))
	if err != nil {
		t.Fatal(err)
	}
	eh := newEnrollHub(t)
	rig := newBootRig(t, eh.caPEM, eh.pin, labJSON)
	rig.env.TuneEnroll = func(c *enroll.Config) {
		c.Dial = func(ctx context.Context, _ string) (net.Conn, error) { return eh.lis.DialContext(ctx) }
	}
	err = boot(context.Background(), rig.env)
	if !errors.Is(err, labroot.ErrLabRoot) {
		t.Fatalf("boot with the lab root: %v", err)
	}
	if eh.enrolls.Load() != 0 {
		t.Error("the node spoke to a hub whose root is the lab root")
	}
	if _, err := os.Stat(filepath.Join(rig.keys, enroll.TokenFile)); err != nil {
		t.Errorf("the token was spent or removed: %v", err)
	}
	for _, f := range []string{hubconn.NodeKeyFile, hubconn.NodeCertFile, enroll.PendingFile} {
		if _, err := os.Stat(filepath.Join(rig.keys, f)); err == nil {
			t.Errorf("%s exists", f)
		}
	}

	// Later: a good root is in force, then the file becomes the lab root. The cache keeps the good one.
	good, _ := protojson.Marshal(storetest.NewKeys(t).Root)
	p := filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(p, good, 0o600); err != nil {
		t.Fatal(err)
	}
	c := &rootCache{path: p}
	r1, err := c.get()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, labJSON, 0o600); err != nil {
		t.Fatal(err)
	}
	c.at = time.Time{} // the minute is over
	r2, err := c.get()
	if err != nil || r2 != r1 {
		t.Errorf("a lab root replaced the good one: %v", err)
	}
	// With no good root yet, the lab root is an error, not a root.
	c2 := &rootCache{path: p}
	if r, err := c2.get(); err == nil || r != nil || !errors.Is(err, labroot.ErrLabRoot) {
		t.Errorf("the cache served the lab root: %v %v", r, err)
	}
}

// lockedBuffer is a console a test may read while boot still writes to it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// sleeps records the waits boot asks for and makes them instant.
type sleeps struct {
	mu sync.Mutex
	ds []time.Duration
}

func (s *sleeps) sleep(_ context.Context, d time.Duration) error {
	s.mu.Lock()
	s.ds = append(s.ds, d)
	s.mu.Unlock()
	return nil
}

func (s *sleeps) all() []time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]time.Duration(nil), s.ds...)
}

// p4n-MC-r1-4: a hub that is busy (the limiter's ResourceExhausted), down or garbled
// is waited out inside boot with a back-off. Leaving it to systemd's two-second restart
// would call Enroll thirty times a minute, the whole limit of the node's /24.
func TestBootRetriesATransientEnrolmentFailureWithABackoff(t *testing.T) {
	eh := newEnrollHub(t)
	eh.busy.Store(3) // the first three Enroll calls are refused by the limiter
	rootJSON, _ := protojson.Marshal(storetest.NewKeys(t).Root)
	rig := newBootRig(t, eh.caPEM, eh.pin, rootJSON)
	hub := fakehub.New()
	hub.Start()
	t.Cleanup(hub.Stop)
	sl := &sleeps{}
	rig.env.Sleep = sl.sleep
	rig.env.TuneEnroll = func(c *enroll.Config) {
		c.PollEvery = 10 * time.Millisecond
		c.Dial = func(ctx context.Context, _ string) (net.Conn, error) { return eh.lis.DialContext(ctx) }
	}
	rig.env.Tune = func(c *Config) {
		c.SockGroup = ""
		c.PeerCheck = func(net.Conn) error { return nil }
		c.Dial = func(hubconn.Role) (*grpc.ClientConn, error) { return hub.Dial() }
		c.Runner, c.Files = &fake.Runner{}, fake.NewFiles(nil)
		c.NoSystem, c.SkipHostChecks = true, true
		c.RetryEvery, c.LogPoll, c.ProbeEvery = time.Hour, time.Hour, time.Hour
	}
	eh.approve.Store(true)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- boot(ctx, rig.env) }()
	t.Cleanup(func() { cancel(); <-done })
	if _, err := hub.NextSession(10 * time.Second); err != nil {
		t.Fatalf("the node did not get past a busy hub: %v", err)
	}
	if got := eh.enrolls.Load(); got != 4 {
		t.Errorf("Enroll calls = %d, want 4 (three refused by the limiter, one accepted)", got)
	}
	want := []time.Duration{time.Second, 2 * time.Second, 4 * time.Second}
	got := sl.all()
	if len(got) != len(want) {
		t.Fatalf("waits %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("wait %d = %v, want %v", i, got[i], want[i])
		}
	}
	if strings.Contains(rig.out.String(), bootToken) {
		t.Error("the token reached the console")
	}
}

func TestEnrolBackoffGrowsAndStops(t *testing.T) {
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30, 30}
	for i, w := range want {
		if got := enrolBackoff(i); got != w*time.Second {
			t.Errorf("enrolBackoff(%d) = %v, want %v", i, got, w*time.Second)
		}
	}
	if enrolBackoff(1000) != 30*time.Second {
		t.Error("the back-off grows without a bound")
	}
}

// A dead enrolment (no token, no pending record) ends the process, and systemd starts
// it again two seconds later: boot holds a minute first, so it is one line a minute.
func TestBootHoldsADeadEnrolmentBeforeItExits(t *testing.T) {
	eh := newEnrollHub(t)
	rootJSON, _ := protojson.Marshal(storetest.NewKeys(t).Root)
	rig := newBootRig(t, eh.caPEM, eh.pin, rootJSON)
	if err := os.Remove(filepath.Join(rig.keys, enroll.TokenFile)); err != nil {
		t.Fatal(err)
	}
	sl := &sleeps{}
	rig.env.Sleep = sl.sleep
	rig.env.TuneEnroll = func(c *enroll.Config) {
		c.Dial = func(ctx context.Context, _ string) (net.Conn, error) { return eh.lis.DialContext(ctx) }
	}
	// Nothing to supervise, so the process ends (a node with the units supervised stays up).
	rig.env.Tune = func(c *Config) { c.NoSystem, c.SkipHostChecks = true, true }
	err := boot(context.Background(), rig.env)
	if !errors.Is(err, enroll.ErrNoToken) {
		t.Fatalf("boot with no token: %v", err)
	}
	if got := sl.all(); len(got) != 1 || got[0] != deadEnrolmentHold {
		t.Errorf("waits %v, want one of %v", got, deadEnrolmentHold)
	}
	if eh.enrolls.Load() != 0 {
		t.Error("a node with no token spoke to the hub")
	}
}

// p4n-MC-r2-3: while the admin has not approved the enrolment, the node already has
// both Unbound processes running (install removed their files and stopped them, and
// the dns role forwards every identified miss to the identified one). Control stays
// closed until the certificate is stored.
func TestBootStartsUnboundBeforeTheEnrolmentIsApproved(t *testing.T) {
	eh := newEnrollHub(t)
	rootJSON, _ := protojson.Marshal(storetest.NewKeys(t).Root)
	rig := newBootRig(t, eh.caPEM, eh.pin, rootJSON)
	hub := fakehub.New()
	hub.Start()
	t.Cleanup(hub.Stop)
	runner, files := unboundHost()
	rig.env.TuneEnroll = func(c *enroll.Config) {
		c.PollEvery = 20 * time.Millisecond
		c.Dial = func(ctx context.Context, _ string) (net.Conn, error) { return eh.lis.DialContext(ctx) }
	}
	rig.env.Tune = func(c *Config) {
		c.SockGroup = ""
		c.PeerCheck = func(net.Conn) error { return nil }
		c.Dial = func(hubconn.Role) (*grpc.ClientConn, error) { return hub.Dial() }
		c.Runner, c.Files = runner, files
		c.SkipHostChecks = true
		c.UnboundEvery = 20 * time.Millisecond
		c.HeartbeatEvery = 50 * time.Millisecond
		c.RetryEvery, c.LogPoll, c.ProbeEvery = time.Hour, time.Hour, time.Hour
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- boot(ctx, rig.env) }()
	t.Cleanup(func() { cancel(); <-done })

	started := func() bool {
		s := strings.Join(runner.Lines(), "\n")
		return strings.Contains(s, "systemctl start ctrlz-unbound.service") && strings.Contains(s, "systemctl start ctrlz-unbound-free.service")
	}
	deadline := time.Now().Add(10 * time.Second)
	for !started() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !started() {
		t.Fatalf("no Unbound started while the enrolment is pending: %v", runner.Lines())
	}
	if files.Get("/etc/ctrlz/unbound/identified.conf") == "" {
		t.Error("identified.conf not written")
	}
	if s, err := hub.NextSession(300 * time.Millisecond); err == nil {
		t.Fatalf("Control opened before approval: %v", s)
	}
	eh.approve.Store(true)
	if _, err := hub.NextSession(10 * time.Second); err != nil {
		t.Fatalf("no Control stream after approval: %v", err)
	}
}

// p4n-MC-r3-4: a dead enrolment on a node that supervises its Unbounds does not end the
// process. Ending it would have systemd start it every minute, and every start takes the
// units over with a reload that drops the requests in flight.
func TestBootKeepsTheResolversWhenTheEnrolmentIsDead(t *testing.T) {
	eh := newEnrollHub(t)
	rootJSON, _ := protojson.Marshal(storetest.NewKeys(t).Root)
	rig := newBootRig(t, eh.caPEM, eh.pin, rootJSON)
	if err := os.Remove(filepath.Join(rig.keys, enroll.TokenFile)); err != nil {
		t.Fatal(err)
	}
	runner, files := unboundHost()
	sl := &sleeps{}
	console := &lockedBuffer{}
	rig.env.Out = console
	rig.env.Sleep = sl.sleep
	rig.env.TuneEnroll = func(c *enroll.Config) {
		c.Dial = func(ctx context.Context, _ string) (net.Conn, error) { return eh.lis.DialContext(ctx) }
	}
	rig.env.Tune = func(c *Config) {
		c.Runner, c.Files = runner, files
		c.SkipHostChecks = true
		c.UnboundEvery = 10 * time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- boot(ctx, rig.env) }()
	t.Cleanup(func() { cancel() })
	for end := time.Now().Add(10 * time.Second); !strings.Contains(console.String(), "the enrolment is over"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("no word of the dead enrolment on the console: %q", console.String())
		}
	}
	select {
	case err := <-done:
		t.Fatalf("boot returned (%v) with the resolvers under its supervision", err)
	case <-time.After(300 * time.Millisecond):
	}
	if len(sl.all()) != 0 {
		t.Errorf("waits %v: the dead enrolment is not held a minute and then ended", sl.all())
	}
	if !strings.Contains(strings.Join(runner.Lines(), "\n"), "systemctl start ctrlz-unbound.service") {
		t.Error("the units were not started")
	}
	cancel()
	if err := <-done; !errors.Is(err, context.Canceled) {
		t.Errorf("boot ended with %v, want the cancellation", err)
	}
}

// p4n-MC-r4-1: an enrolment that failed on this host (the certificate cannot be written)
// while the hub's answer is still good is not held as dead. The admin mends the host,
// and the node finishes the enrolment in the same process, with one Enroll call.
func TestBootFinishesAResumableEnrolmentOnceTheHostIsMended(t *testing.T) {
	eh := newEnrollHub(t)
	eh.approve.Store(true)
	rootJSON, _ := protojson.Marshal(storetest.NewKeys(t).Root)
	rig := newBootRig(t, eh.caPEM, eh.pin, rootJSON)
	hub := fakehub.New()
	hub.Start()
	t.Cleanup(hub.Stop)
	runner, files := unboundHost()
	// The obstacle: node.crt is a directory, so the certificate cannot be written.
	obstacle := filepath.Join(rig.keys, hubconn.NodeCertFile)
	if err := os.Mkdir(obstacle, 0o700); err != nil {
		t.Fatal(err)
	}
	var holds atomic.Int32
	console := &lockedBuffer{}
	rig.env.Out = console
	rig.env.Sleep = func(ctx context.Context, d time.Duration) error {
		if d == deadEnrolmentHold {
			holds.Add(1)
			if err := os.Remove(obstacle); err != nil { // the admin mends the host while the hold runs
				t.Errorf("remove the obstacle: %v", err)
			}
			return nil
		}
		return ctxSleep(ctx, d)
	}
	rig.env.TuneEnroll = func(c *enroll.Config) {
		c.PollEvery = 5 * time.Millisecond
		c.Dial = func(ctx context.Context, _ string) (net.Conn, error) { return eh.lis.DialContext(ctx) }
	}
	rig.env.Tune = func(c *Config) {
		c.SockGroup = ""
		c.PeerCheck = func(net.Conn) error { return nil }
		c.Dial = func(hubconn.Role) (*grpc.ClientConn, error) { return hub.Dial() }
		c.Runner, c.Files = runner, files
		c.SkipHostChecks = true
		c.UnboundEvery = 20 * time.Millisecond
		c.HeartbeatEvery = 50 * time.Millisecond
		c.RetryEvery, c.LogPoll, c.ProbeEvery = time.Hour, time.Hour, time.Hour
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- boot(ctx, rig.env) }()
	t.Cleanup(func() { cancel(); <-done })
	if _, err := hub.NextSession(15 * time.Second); err != nil {
		t.Fatalf("the enrolment did not finish after the host was mended: %v\n%s", err, console.String())
	}
	if got := eh.enrolls.Load(); got != 1 {
		t.Errorf("Enroll called %d times, want 1 (the pending record resumes the enrolment)", got)
	}
	if holds.Load() != 1 {
		t.Errorf("holds = %d, want 1", holds.Load())
	}
	if strings.Contains(console.String(), "the enrolment is over") {
		t.Errorf("a resumable enrolment was announced as over: %q", console.String())
	}
	if _, err := os.Stat(filepath.Join(rig.keys, enroll.PendingFile)); err == nil {
		t.Error("the pending record outlived the enrolment")
	}
}

// The block part and the peer part are made before the agent and bound to it after,
// in boot and nowhere else. A merge that drops either line builds and passes every
// test of the parts alone, yet leaves the block part dropping every ask and the peer
// part opening no listener; this test starts boot and asks both parts.
func TestBootBindsTheBlockPartAndThePeerPart(t *testing.T) {
	eh := newEnrollHub(t)
	rootJSON, _ := protojson.Marshal(storetest.NewKeys(t).Root)
	rig := newBootRig(t, eh.caPEM, eh.pin, rootJSON)
	eh.approve.Store(true)
	hub := fakehub.New()
	hub.Start()
	t.Cleanup(hub.Stop)
	rig.env.TuneEnroll = func(c *enroll.Config) {
		c.PollEvery = 10 * time.Millisecond
		c.Dial = func(ctx context.Context, _ string) (net.Conn, error) { return eh.lis.DialContext(ctx) }
	}
	var tuned *Faults
	outside := &fakePart{}
	rig.env.Tune = func(c *Config) {
		c.SockGroup = ""
		c.PeerCheck = func(net.Conn) error { return nil }
		c.Dial = func(hubconn.Role) (*grpc.ClientConn, error) { return hub.Dial() }
		c.Runner, c.Files = &fake.Runner{}, fake.NewFiles(nil)
		c.NoSystem, c.SkipHostChecks = true, true
		c.RetryEvery, c.LogPoll, c.ProbeEvery = time.Hour, time.Hour, time.Hour
		// The parts that live outside this package (the Xray manager, wired by cmd/ctrlz-node
		// through the tune hook) arrive here, before boot adds its own. Boot must keep them
		// and build on the Faults and the DNS they made, not replace either.
		c.Faults, c.DNS = NewFaults(), &DNS{}
		tuned = c.Faults
		c.Parts = append(c.Parts, outside)
	}
	built := make(chan *Agent, 1)
	rig.env.Built = func(a *Agent) { built <- a }
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- boot(ctx, rig.env) }()
	t.Cleanup(func() { cancel(); <-done })

	var a *Agent
	select {
	case a = <-built:
	case <-time.After(10 * time.Second):
		t.Fatal("boot did not reach the end of its wiring")
	}
	var blk *blockside.Part
	var pp *peer.Peer
	var px *proxyPart
	var sawOutside bool
	for _, p := range a.cfg.Parts {
		if p == Part(outside) {
			sawOutside = true
		}
		switch p := p.(type) {
		case *blockside.Part:
			blk = p
		case *peer.Peer:
			pp = p
		case *proxyPart:
			px = p
		}
	}
	if blk == nil || pp == nil || px == nil {
		t.Fatalf("the agent's parts miss one: block %v, peer %v, proxy %v", blk != nil, pp != nil, px != nil)
	}
	// The proxy part listens to dns through the shared DNS: a proxy_state with a full
	// node must reach the Faults the tune hook made, or grants_full never reaches the hub.
	a.cfg.DNS.dispatch(&sock.Msg{Type: sock.TypeProxyState, ProxyState: &sock.ProxyState{Listening: true, Open: 3, Full: true}})
	if !tuned.Has(hubv1.NodeFault_NODE_FAULT_GRANTS_FULL) {
		t.Error("the proxy part did not set grants_full from proxy_state")
	}
	var hb hubv1.Heartbeat
	px.Heartbeat(&hb)
	if hb.Proxy == nil || !hb.Proxy.Listening || hb.Proxy.OpenConnections != 3 {
		t.Errorf("heartbeat proxy state: %v", hb.Proxy)
	}
	if !sawOutside {
		t.Error("a part the tune hook added is gone from the agent's parts")
	}
	if a.cfg.Faults != tuned {
		t.Error("boot replaced the Faults the tune hook made: the parts would not share one set")
	}
	if !blk.Attached() {
		t.Error("the block part has no Host: it would drop every ask")
	}
	// Mutation caught: the production wiring leaving /run unwatched (freeHeldSpace).
	if a.cfg.RunRoom == nil {
		t.Error("boot set no RunRoom: a /run that dns filled would go unseen")
	}
	if !pp.Bound() {
		t.Error("the peer part has no Env: it would open no listener")
	}
}

// p4n-MC-r3-3: an unfinished enrolment with a host name that is not valid cannot finish in
// this process, which read the name once. Mutation caught: ErrBadConfig missing from the
// final errors of resumableEnrolment, so it is tried again every minute.
func TestBootDoesNotRetryAnUnfinishedEnrolmentWithABadHostName(t *testing.T) {
	eh := newEnrollHub(t)
	rootJSON, _ := protojson.Marshal(storetest.NewKeys(t).Root)
	rig := newBootRig(t, eh.caPEM, eh.pin, rootJSON)
	if err := os.WriteFile(filepath.Join(rig.keys, enroll.PendingFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner, files := unboundHost()
	console := &lockedBuffer{}
	sl := &sleeps{}
	rig.env.Out = console
	rig.env.Sleep = sl.sleep
	rig.env.Hostname = func() (string, error) { return "bad_name", nil }
	rig.env.Tune = func(c *Config) {
		c.Runner, c.Files = runner, files
		c.SkipHostChecks = true
		c.UnboundEvery = 10 * time.Millisecond
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- boot(ctx, rig.env) }()
	t.Cleanup(func() { cancel(); <-done })
	for end := time.Now().Add(10 * time.Second); !strings.Contains(console.String(), "the enrolment is over"); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatalf("the enrolment was not given up: %q", console.String())
		}
	}
	if got := sl.all(); len(got) != 0 {
		t.Errorf("waits %v: the bad host name is tried again", got)
	}
}

// The other side of the test above: a failure that the host can mend keeps the pending
// enrolment, a wrong configuration does not. Mutations caught: ErrBadConfig dropped from
// the list, and every error treated as final.
func TestOnlyAMendableFailureKeepsTheEnrolment(t *testing.T) {
	keys := t.TempDir()
	if err := os.WriteFile(filepath.Join(keys, enroll.PendingFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !resumableEnrolment(keys, errors.New("enroll: write the key: read-only file system")) {
		t.Error("a full or read-only disk gave the enrolment up")
	}
	if resumableEnrolment(keys, fmt.Errorf("%w: host name", enroll.ErrBadConfig)) {
		t.Error("a wrong configuration is retried")
	}
}
