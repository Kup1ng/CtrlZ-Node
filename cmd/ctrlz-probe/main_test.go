package main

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
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
)

const (
	testSNI    = "zone.lab.test"
	testName   = "ns1.zone.lab.test"
	testAnswer = "10.77.0.1"
)

// cert makes a self-signed certificate for the SNI and writes it as a PEM file, the shape of the
// zone CA file the lab hands the client.
func cert(t *testing.T, dir, file string) (tls.Certificate, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "probe test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true, DNSNames: []string{testSNI},
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, file)
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}, p
}

// answer is what the fake node says: rcode 0 carries one A record.
func answer(m *dns.Msg, rcode int) *dns.Msg {
	r := new(dns.Msg)
	r.SetReply(m)
	r.Rcode = rcode
	if rcode == dns.RcodeSuccess {
		r.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: m.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: net.ParseIP(testAnswer)}}
	}
	return r
}

// startDoQ serves DoQ (RFC 9250) on a loopback UDP port and returns the port.
func startDoQ(t *testing.T, c tls.Certificate, rcode int) int {
	t.Helper()
	l, err := quic.ListenAddr("127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{c}, NextProtos: []string{"doq"}}, &quic.Config{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = l.Close() })
	go func() {
		for {
			conn, err := l.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					s, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						b, err := io.ReadAll(s)
						if err != nil || len(b) < 2 {
							return
						}
						m := new(dns.Msg)
						if m.Unpack(b[2:]) != nil || len(m.Question) != 1 {
							return
						}
						out, _ := answer(m, rcode).Pack()
						_, _ = s.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(out))), out...))
						_ = s.Close()
					}()
				}
			}()
		}
	}()
	return l.Addr().(*net.UDPAddr).Port
}

// startDoH3 serves DoH over HTTP/3 and answers only on /dns-query, like the node's /dns-query.
func startDoH3(t *testing.T, c tls.Certificate, rcode int) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/dns-query", func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		m := new(dns.Msg)
		if m.Unpack(b) != nil || len(m.Question) != 1 {
			http.Error(w, "bad", http.StatusBadRequest)
			return
		}
		out, _ := answer(m, rcode).Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	})
	srv := &http3.Server{Handler: mux, TLSConfig: http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{c}})}
	go srv.Serve(pc)
	t.Cleanup(func() { _ = srv.Close(); _ = pc.Close() })
	return pc.LocalAddr().(*net.UDPAddr).Port
}

type rig struct {
	ca    string
	ports map[string]int
}

func newRig(t *testing.T, rcode int) rig {
	t.Helper()
	dir := t.TempDir()
	c, ca := cert(t, dir, "zone-ca.pem")
	return rig{ca: ca, ports: map[string]int{"doq": startDoQ(t, c, rcode), "doh3": startDoH3(t, c, rcode)}}
}

func probe(args ...string) (code int, out, errOut string) {
	var o, e bytes.Buffer
	code = run(args, &o, &e)
	return code, o.String(), e.String()
}

func (r rig) args(proto string, extra ...string) []string {
	return append([]string{"--proto", proto, "--server", "127.0.0.1", "--sni", testSNI, "--ca", r.ca, "--name", testName,
		"--port", strconv.Itoa(r.ports[proto]), "--timeout", "3s"}, extra...)
}

// TestProbeAnswersOneLine is the guarantee the lab judge reads: an answered question is one
// line "RCODE<TAB>FIRST_A" and exit 0, over both QUIC protocols, and an NXDOMAIN is an answer too.
func TestProbeAnswersOneLine(t *testing.T) {
	for _, p := range []string{"doq", "doh3"} {
		t.Run(p+"/noerror", func(t *testing.T) {
			r := newRig(t, dns.RcodeSuccess)
			code, out, errOut := probe(r.args(p)...)
			if code != 0 || out != "NOERROR\t"+testAnswer+"\n" {
				t.Fatalf("code %d stdout %q stderr %q", code, out, errOut)
			}
		})
		t.Run(p+"/nxdomain", func(t *testing.T) {
			r := newRig(t, dns.RcodeNameError)
			code, out, _ := probe(r.args(p)...)
			if code != 0 || out != "NXDOMAIN\t-\n" {
				t.Fatalf("an NXDOMAIN is an answer: code %d stdout %q", code, out)
			}
		})
	}
}

// TestProbeNoAnswerFails covers every way a question goes unanswered: the row says FAIL, the
// exit is 1, and stderr names only the kind, never the address or the names.
func TestProbeNoAnswerFails(t *testing.T) {
	for _, p := range []string{"doq", "doh3"} {
		r := newRig(t, dns.RcodeSuccess)
		_, otherCA := cert(t, t.TempDir(), "other.pem")
		dead, err := net.ListenPacket("udp", "127.0.0.1:0") // a port nobody serves
		if err != nil {
			t.Fatal(err)
		}
		deadPort := dead.LocalAddr().(*net.UDPAddr).Port
		dead.Close()
		cases := map[string][]string{
			"a CA that did not sign the certificate": r.args(p, "--ca", otherCA),
			"a wrong SNI":                            r.args(p, "--sni", "other.lab.test"),
			"no server on the port":                  r.args(p, "--port", strconv.Itoa(deadPort), "--timeout", "400ms"),
		}
		if p == "doh3" {
			cases["a path the node does not serve"] = r.args(p, "--path", "/nowhere")
		}
		for name, args := range cases {
			t.Run(p+"/"+name, func(t *testing.T) {
				code, out, errOut := probe(args...)
				if code != 1 || out != "FAIL\t-\n" {
					t.Fatalf("code %d stdout %q stderr %q", code, out, errOut)
				}
				if strings.HasPrefix(name, "a CA") && !strings.Contains(errOut, "(cert)") {
					t.Fatalf("a rejected certificate must say cert, not another kind: %q", errOut)
				}
				for _, secret := range []string{"127.0.0.1", testSNI, testName, "other.lab.test", r.ca} {
					if strings.Contains(errOut, secret) || strings.Contains(out, secret) {
						t.Fatalf("output names %q: %q %q", secret, out, errOut)
					}
				}
			})
		}
	}
}

// TestProbeUsage: a bad command line is exit 2 and prints nothing on stdout, so the lab row
// is never mistaken for an answer.
func TestProbeUsage(t *testing.T) {
	r := newRig(t, dns.RcodeSuccess)
	good := r.args("doq")
	without := func(flag string) []string {
		var out []string
		for i := 0; i < len(good); i++ {
			if good[i] == flag {
				i++
				continue
			}
			out = append(out, good[i])
		}
		return out
	}
	cases := map[string][]string{
		"no proto":      without("--proto"),
		"no server":     without("--server"),
		"no sni":        without("--sni"),
		"no name":       without("--name"),
		"plain proto":   r.args("plain"),
		"server a name": r.args("doq", "--server", "localhost"),
		"bad port":      r.args("doq", "--port", "70000"),
		"bad timeout":   r.args("doq", "--timeout", "0s"),
		"bad path":      r.args("doh3", "--path", "dns-query"),
		"unknown flag":  r.args("doq", "--insecure"),
		"stray arg":     append(r.args("doq"), "extra"),
		"ca missing":    r.args("doq", "--ca", filepath.Join(t.TempDir(), "none.pem")),
		"ca not pem":    r.args("doq", "--ca", writeFile(t, "junk.pem", "not a certificate")),
	}
	for name, args := range cases {
		t.Run(name, func(t *testing.T) {
			code, out, errOut := probe(args...)
			if code != 2 || out != "" {
				t.Fatalf("code %d stdout %q stderr %q", code, out, errOut)
			}
			if strings.Contains(errOut, "127.0.0.1") {
				t.Fatalf("stderr names the address: %q", errOut)
			}
		})
	}
}

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestRcodeNames pins the words the judge compares with: they are the table of client-tools.py.
func TestRcodeNames(t *testing.T) {
	want := map[int]string{0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED", 9: "RCODE9"}
	for rc, w := range want {
		if got := rcodeName(rc); got != w {
			t.Errorf("rcode %d: %q, want %q", rc, got, w)
		}
	}
}
