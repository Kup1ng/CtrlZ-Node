package querypath_test

// An upstream reached through a location (p4b-proxy 8.3; T-030) in the whole wired node, without an Xray: the
// row arrives in a NodeConfig from the hub, the locations list arrives from a part of the agent over the agent
// socket, and a client's query is answered through the SOCKS address that list names. internal/resolve has the
// same path over a real Xray (build tag ctrlz_xraylab); what only this test covers is that the query path
// hands the router its dialer and hands the dialer the list.
//
// Linux only, as the other end-to-end tests. Host ports 5480 to 5482.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
)

const (
	viaHost = "doh.via.test"
	viaIP   = "93.184.216.99" // what the upstream behind the location says
)

// viaSocks stands for the SOCKS inbound of a location's config: it records each target it is asked for and
// joins the connection to the DoH server, whatever the (documentation) target says.
type viaSocks struct {
	addr    string
	mu      sync.Mutex
	targets []string
}

func newViaSocks(t *testing.T, server string) *viaSocks {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s := &viaSocks{addr: ln.Addr().String()}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.serve(c, server)
		}
	}()
	return s
}

func (s *viaSocks) serve(c net.Conn, server string) {
	defer c.Close()
	// The greeting and a CONNECT to an IPv4 address, which the dialer sends in one write. A name here
	// would be a defect, so it is not understood.
	var req [13]byte
	if _, err := io.ReadFull(c, req[:]); err != nil || !bytes.Equal(req[:7], []byte{5, 1, 0, 5, 1, 0, 1}) {
		return
	}
	target := net.JoinHostPort(net.IP(req[7:11]).String(), strconv.Itoa(int(binary.BigEndian.Uint16(req[11:]))))
	s.mu.Lock()
	s.targets = append(s.targets, target)
	s.mu.Unlock()
	up, err := net.Dial("tcp", server)
	if err != nil {
		return
	}
	defer up.Close()
	if _, err := c.Write([]byte{5, 0, 5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	go func() { _, _ = io.Copy(up, c); _ = up.Close() }()
	_, _ = io.Copy(c, up)
}

func (s *viaSocks) asked() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.targets)
}

// viaDoH is a DoH server with a certificate for viaHost, and the certificate.
func viaDoH(t *testing.T) (string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: viaHost}, DNSNames: []string{viaHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}, MinVersion: tls.VersionTLS12},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			raw, _ := io.ReadAll(io.LimitReader(r.Body, 65535))
			req := new(dns.Msg)
			if req.Unpack(raw) != nil {
				http.Error(w, "bad", http.StatusBadRequest)
				return
			}
			m := new(dns.Msg)
			m.SetReply(req)
			if len(req.Question) == 1 && req.Question[0].Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA,
					Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP(viaIP).To4()})
			}
			out, _ := m.Pack()
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write(out)
		}),
	}
	t.Cleanup(func() { _ = srv.Close() })
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	return ln.Addr().String(), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// viaChildEnv marks the process that runs the test alone. The hub's row carries no root pool, so the server's
// certificate is trusted through SSL_CERT_FILE, and Go reads the system roots once a process: the variable
// must be set before anything else in the process has verified a certificate.
const viaChildEnv = "CTRLZ_VIA_CHILD"

// Catches: the query path building its router without the location dialer (the row is then refused and every
// query fails); the `locations` message not reaching that dialer; a node that answers from its own Unbound
// while the location is missing.
func TestAnUpstreamThroughALocationAnswersQueries(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the image swap is a symlink rename, which is Linux")
	}
	if os.Getenv(viaChildEnv) == "" {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^"+t.Name()+"$", "-test.count=1", "-test.v", "-test.timeout=4m")
		cmd.Env = append(os.Environ(), viaChildEnv+"=1")
		cmd.WaitDelay = 10 * time.Second
		out, err := cmd.CombinedOutput()
		if err != nil || !bytes.Contains(out, []byte("--- PASS: "+t.Name())) {
			t.Fatalf("the test failed in its own process: %v\n%s", err, out)
		}
		return
	}

	server, cert := viaDoH(t)
	roots := filepath.Join(t.TempDir(), "roots.pem")
	if err := os.WriteFile(roots, cert, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSL_CERT_FILE", roots)
	socks := newViaSocks(t, server)

	n := newNodeAt(t, 0)
	n.portBase = 5480
	locations := &agent.DNS{} // how a part of the agent (the Xray manager) talks to dns
	n.cfg.DNS = locations
	fu := newFakeUnbound(t, "127.0.0.1", 0, ipV1)
	blobs, ent := twoTenantEntry(t)
	n.addEntry(blobs, ent)
	n.startAgent()
	s, err := n.hub.NextSession(15 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	const loc = 7
	row := &hubv1.Upstream{Id: bytes.Repeat([]byte{0x77}, 16), Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOH,
		Address: viaHost + ":8443", TlsName: viaHost, BootstrapIp: []byte{192, 0, 2, 9}, TimeoutMs: 5000,
		HealthIntervalS: 1, ViaLocation: loc}
	_ = s.Send(serverTime())
	_ = s.Send(nodeConfigMsg(nodeConfig(1, commonv1.ResolveMode_RESOLVE_MODE_UPSTREAM, row)))
	_ = s.Send(headNotice(1))
	if _, err := s.Wait(90*time.Second, func(m *hubv1.NodeMessage) bool { return m.GetApplyResult().GetSeq() == 1 && m.GetApplyResult().Ok }); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "the NodeConfig", func() bool { return lastNodeVersion(s) == 1 })
	_ = s.Send(n.certBundleMsg())
	eventually(t, 30*time.Second, "the zone key", func() bool { return n.keyFiles() >= 1 })
	n.startDNSWith(fu.addr, nil)

	c := &clients{n: n}
	asked := 0
	// ask puts a name nobody has asked before, so that no cache can answer it.
	ask := func(src string) (*dns.Msg, string, error) {
		asked++
		name := "via" + strconv.Itoa(asked) + ".example.org"
		r, err := c.tcp(src, q(name, dns.TypeA))
		return r, name, err
	}
	// A Block of tenant 1 is answered from the image alone, so dns holds it.
	eventually(t, 90*time.Second, "tenant 1's Block", func() bool {
		r, err := c.tcp("127.0.0.1", q(blockedByOne, dns.TypeA))
		return err == nil && hasA(r, proxyIPText)
	})

	// No list yet: the location cannot be reached, and nothing stands in for the upstream.
	r, name, err := ask("127.0.0.1")
	if err != nil || r.Rcode != dns.RcodeServerFailure {
		t.Fatalf("with no locations list: %v %v", r, err)
	}
	if got := socks.asked(); len(got) != 0 || fu.asked(name) != 0 {
		t.Fatalf("with no locations list: the SOCKS inbound saw %v, Unbound was asked %d times", got, fu.asked(name))
	}

	list := &sock.Locations{Guard: true, Configs: []sock.LocationConfig{{ID: bytes.Repeat([]byte{1}, 16), Location: loc,
		Socks: netip.MustParseAddrPort(socks.addr).String(), Exit: bytes.Repeat([]byte{2}, 8), Priority: 1, Healthy: true}}}
	if err := locations.Publish(&sock.Msg{Type: sock.TypeLocations, Locations: list}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "an answer through the location", func() bool {
		r, _, err := ask("127.0.0.1")
		return err == nil && hasA(r, viaIP)
	})
	// Both tenants use the node's upstream; a name one of them blocks still resolves through it for the other.
	if r, err := c.tcp("127.0.0.2", q(blockedByOne, dns.TypeA)); err != nil || !hasA(r, viaIP) {
		t.Fatalf("tenant 2 through the location: %v %v", r, err)
	}
	if r, err := c.tcp("127.0.0.1", q(blockedByOne, dns.TypeA)); err != nil || !hasA(r, proxyIPText) {
		t.Fatalf("tenant 1's Block after the upstream answered: %v %v", r, err)
	}
	for _, target := range socks.asked() {
		if target != "192.0.2.9:8443" {
			t.Fatalf("the location was asked for %s, want the bootstrap address and the upstream's port", target)
		}
	}

	// The location goes: the next new name fails again.
	if err := locations.Publish(&sock.Msg{Type: sock.TypeLocations, Locations: &sock.Locations{Guard: true, Configs: []sock.LocationConfig{}}}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 30*time.Second, "SERVFAIL with the location removed", func() bool {
		r, _, err := ask("127.0.0.1")
		return err == nil && r.Rcode == dns.RcodeServerFailure
	})
}
