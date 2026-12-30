package hubconn

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/backoff"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/protobuf/encoding/protojson"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
)

const (
	NodeKeyFile  = "node.key"
	NodeCertFile = "node.crt"
	NodeCAFile   = "node_ca.pem"
	HubPinFile   = "hub.pin"
	RootFile     = "root.json"
)

type Role uint8

const (
	RoleControl Role = iota + 1

	RoleTransfer

	RoleUpload
)

func (r Role) String() string {
	switch r {
	case RoleControl:
		return "control"
	case RoleTransfer:
		return "transfer"
	case RoleUpload:
		return "upload"
	}
	return "role?"
}

type Identity struct {
	mu    sync.RWMutex
	cert  tls.Certificate
	leaf  *x509.Certificate
	ca    *x509.CertPool
	pin   [32]byte
	host  string
	nowFn func() time.Time
}

func ParsePin(s string) ([32]byte, error) {
	var out [32]byte
	s = strings.TrimSpace(s)
	if b64, ok := strings.CutPrefix(s, "sha256//"); ok {
		b, err := base64.StdEncoding.DecodeString(b64)
		if err != nil || len(b) != 32 {
			return out, errors.New("hubconn: bad pin")
		}
		copy(out[:], b)
		return out, nil
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		return out, errors.New("hubconn: bad pin")
	}
	copy(out[:], b)
	return out, nil
}

func LoadIdentity(keysDir, host string) (*Identity, error) {
	read := func(name string) ([]byte, error) {
		b, err := os.ReadFile(keysDir + "/" + name)
		if err != nil {
			return nil, fmt.Errorf("hubconn: %s: %w", name, err)
		}
		return b, nil
	}
	keyPEM, err := read(NodeKeyFile)
	if err != nil {
		return nil, err
	}
	certPEM, err := read(NodeCertFile)
	if err != nil {
		return nil, err
	}
	caPEM, err := read(NodeCAFile)
	if err != nil {
		return nil, err
	}
	pinTxt, err := read(HubPinFile)
	if err != nil {
		return nil, err
	}
	pin, err := ParsePin(string(pinTxt))
	if err != nil {
		return nil, err
	}
	return NewIdentity(certPEM, keyPEM, caPEM, pin, host)
}

func NewIdentity(certPEM, keyPEM, caPEM []byte, pin [32]byte, host string) (*Identity, error) {
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, errors.New("hubconn: the node certificate and key do not form a pair")
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return nil, err
	}
	cert.Leaf = leaf
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("hubconn: no certificate in the node CA file")
	}
	if host == "" {
		return nil, errors.New("hubconn: no hub host")
	}
	return &Identity{cert: cert, leaf: leaf, ca: pool, pin: pin, host: host, nowFn: time.Now}, nil
}

func (id *Identity) NodeID() string {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.leaf.Subject.CommonName
}

func (id *Identity) Leaf() *x509.Certificate {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.leaf
}

func (id *Identity) Key() tls.Certificate {
	id.mu.RLock()
	defer id.mu.RUnlock()
	return id.cert
}

func (id *Identity) CA() *x509.CertPool { return id.ca }

func (id *Identity) SetCertificate(certPEM []byte) error {
	id.mu.Lock()
	defer id.mu.Unlock()
	blk, _ := pem.Decode(certPEM)
	if blk == nil {
		return errors.New("hubconn: no certificate")
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return err
	}

	if _, err := tls.X509KeyPair(certPEM, mustKeyPEM(id.cert)); err != nil {
		return errors.New("hubconn: the renewed certificate is not for the node's key")
	}
	id.cert.Certificate = [][]byte{blk.Bytes}
	id.cert.Leaf = leaf
	id.leaf = leaf
	return nil
}

func SPKIHash(c *x509.Certificate) [32]byte { return sha256.Sum256(c.RawSubjectPublicKeyInfo) }

func (id *Identity) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		NextProtos:         []string{"h2"},
		ServerName:         id.host,
		InsecureSkipVerify: true,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
			id.mu.RLock()
			defer id.mu.RUnlock()
			c := id.cert
			return &c, nil
		},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("hubconn: the hub sent no certificate")
			}
			leaf := cs.PeerCertificates[0]
			if SPKIHash(leaf) != id.pin {
				return errors.New("hubconn: the hub's key is not the pinned one")
			}
			inter := x509.NewCertPool()
			for _, c := range cs.PeerCertificates[1:] {
				inter.AddCert(c)
			}
			_, err := leaf.Verify(x509.VerifyOptions{
				DNSName: id.host, Roots: id.ca, Intermediates: inter, CurrentTime: id.nowFn(),
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			if err != nil {
				return errors.New("hubconn: the hub's certificate does not verify against the node CA")
			}
			return nil
		},
	}
}

func Options(role Role, creds credentials.TransportCredentials) []grpc.DialOption {
	recv := 4 << 20
	switch role {
	case RoleTransfer:
		recv = 20 << 20
	case RoleUpload:
		recv = 1 << 20
	}
	return []grpc.DialOption{
		grpc.WithTransportCredentials(creds),

		grpc.WithDisableServiceConfig(),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{Time: 10 * time.Second, Timeout: 10 * time.Second, PermitWithoutStream: true}),
		grpc.WithDefaultCallOptions(grpc.MaxCallRecvMsgSize(recv)),
		grpc.WithConnectParams(grpc.ConnectParams{
			Backoff:           backoffCfg(),
			MinConnectTimeout: 5 * time.Second,
		}),
	}
}

type Pool struct {
	dial func() (*grpc.ClientConn, error)

	mu sync.Mutex
	cc *grpc.ClientConn
}

func NewPool(dial func() (*grpc.ClientConn, error)) *Pool { return &Pool{dial: dial} }

func (p *Pool) Client() hubv1.NodeHubClient {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cc == nil {
		cc, err := p.dial()
		if err != nil {
			return failed{err}
		}
		p.cc = cc
	}
	return hubv1.NewNodeHubClient(p.cc)
}

func (p *Pool) Reset() {
	p.mu.Lock()
	cc := p.cc
	p.cc = nil
	p.mu.Unlock()
	if cc != nil {
		go cc.Close()
	}
}

func (p *Pool) Close() { p.Reset() }

type failed struct{ err error }

func (f failed) Control(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[hubv1.NodeMessage, hubv1.HubMessage], error) {
	return nil, f.err
}
func (f failed) FetchEntries(context.Context, *hubv1.FetchEntriesRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[hubv1.StoredEntry], error) {
	return nil, f.err
}
func (f failed) GetHead(context.Context, *hubv1.GetHeadRequest, ...grpc.CallOption) (*signv1.Envelope, error) {
	return nil, f.err
}
func (f failed) FetchBlob(context.Context, *hubv1.FetchBlobRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[hubv1.BlobChunk], error) {
	return nil, f.err
}
func (f failed) GetSnapshot(context.Context, *hubv1.GetSnapshotRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[hubv1.BlobChunk], error) {
	return nil, f.err
}
func (f failed) FetchBundle(context.Context, *hubv1.FetchBundleRequest, ...grpc.CallOption) (grpc.ServerStreamingClient[hubv1.BlobChunk], error) {
	return nil, f.err
}
func (f failed) RenewCert(context.Context, *hubv1.RenewCertRequest, ...grpc.CallOption) (*hubv1.RenewCertResponse, error) {
	return nil, f.err
}

func LoadRoot(path string) (*signv1.Root, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("hubconn: root: %w", err)
	}
	if len(b) > 1<<20 {
		return nil, errors.New("hubconn: root over the cap")
	}
	r := &signv1.Root{}
	if err := (protojson.UnmarshalOptions{DiscardUnknown: false}).Unmarshal(b, r); err != nil {
		return nil, errors.New("hubconn: root.json does not decode")
	}
	return r, nil
}

func mustKeyPEM(c tls.Certificate) []byte {

	der, err := x509.MarshalPKCS8PrivateKey(c.PrivateKey)
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func backoffCfg() backoff.Config {
	return backoff.Config{BaseDelay: time.Second, Multiplier: 1.6, Jitter: 0.2, MaxDelay: 30 * time.Second}
}

func (id *Identity) Dial(addr string, role Role) (*grpc.ClientConn, error) {
	return grpc.NewClient(addr, Options(role, credentials.NewTLS(id.TLSConfig()))...)
}

func (f failed) UploadLogs(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[telemetryv1.LogBatch, telemetryv1.Ack], error) {
	return nil, f.err
}
func (f failed) UploadCounters(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[telemetryv1.CountersBatch, telemetryv1.Ack], error) {
	return nil, f.err
}
func (f failed) ReportActivity(context.Context, ...grpc.CallOption) (grpc.BidiStreamingClient[telemetryv1.ActivityBatch, telemetryv1.Ack], error) {
	return nil, f.err
}
