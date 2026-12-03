package field

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/netip"
	"strconv"
	"time"
)

// ms is a duration in milliseconds with one decimal, the unit of every time in the
// report.
func ms(d time.Duration) float64 {
	return float64(d.Microseconds()/100) / 10
}

// Probe is one TCP connection to PROXY_IP with a TLS ClientHello for a name. A reset
// shows as Outcome "reset" and its time in FailMs, counted from the connect.
type Probe struct {
	Outcome     string  `json:"outcome"`
	ConnectMs   float64 `json:"connect_ms,omitempty"`
	HandshakeMs float64 `json:"handshake_ms,omitempty"`
	FailMs      float64 `json:"fail_ms,omitempty"`
	TLSOK       bool    `json:"tls_ok"`
	CertOK      bool    `json:"cert_ok,omitempty"`
}

// byteConn counts what comes back and keeps its first bytes, so a probe can tell no
// byte from a byte of an alert, of a handshake or of an HTTP answer.
type byteConn struct {
	net.Conn
	n     int
	first [8]byte
}

func (c *byteConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		if c.n < len(c.first) {
			copy(c.first[c.n:], p[:n])
		}
		c.n += n
	}
	return n, err
}

// splitConn writes the first Write, the ClientHello, in two segments cut inside the
// server name. A DPI that looks for the name in one segment misses it; one that
// reassembles does not (15.8, "with and without a split ClientHello").
type splitConn struct {
	net.Conn
	name  string
	pause time.Duration
	done  bool
}

func (c *splitConn) Write(p []byte) (int, error) {
	if c.done {
		return c.Conn.Write(p)
	}
	c.done = true
	at := splitPoint(p, c.name)
	if at <= 0 || at >= len(p) {
		return c.Conn.Write(p)
	}
	n, err := c.Conn.Write(p[:at])
	if err != nil {
		return n, err
	}
	time.Sleep(c.pause)
	m, err := c.Conn.Write(p[at:])
	return n + m, err
}

// splitPoint is the middle of the name inside the record, or the middle of the record
// when the name is not in it (an encrypted hello).
func splitPoint(p []byte, name string) int {
	if i := bytes.Index(p, []byte(name)); i >= 0 {
		return i + len(name)/2
	}
	return len(p) / 2
}

func (c *Config) proxyAddr(port int) string {
	return netip.AddrPortFrom(c.ProxyIP, uint16(port)).String()
}

// verifyChain says whether the certificate the peer sent is good for name. It runs
// whatever --insecure says: the report tells a good certificate from a bad one, and
// --insecure only lets the handshake finish.
func verifyChain(cs tls.ConnectionState, name string, roots *x509.CertPool) bool {
	if len(cs.PeerCertificates) == 0 {
		return false
	}
	inter := x509.NewCertPool()
	for _, ic := range cs.PeerCertificates[1:] {
		inter.AddCert(ic)
	}
	_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: name, Roots: roots, Intermediates: inter})
	return err == nil
}

// ProbeTLS connects to PROXY_IP:443 and starts a TLS handshake with the name as SNI.
// It returns what the node did, and the bytes that came back.
func (c *Config) ProbeTLS(ctx context.Context, name string, split bool) (Probe, *byteConn) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	start := time.Now()
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", c.proxyAddr(c.Ports.ProxyTLS))
	if err != nil {
		return Probe{Outcome: classify(err), FailMs: ms(time.Since(start))}, nil
	}
	defer raw.Close()
	connect := time.Since(start)
	bc := &byteConn{Conn: raw}
	var wire net.Conn = bc
	if split {
		wire = &splitConn{Conn: bc, name: name, pause: 15 * time.Millisecond}
	}
	_ = raw.SetDeadline(deadlineOf(ctx))
	tc := tls.Client(wire, &tls.Config{
		ServerName:         name,
		RootCAs:            c.RootCAs,
		InsecureSkipVerify: true, //nolint:gosec // the handshake is measured; verifyChain judges the certificate
		MinVersion:         tls.VersionTLS12,
	})
	hs := time.Now()
	if err := tc.HandshakeContext(ctx); err != nil {
		return Probe{Outcome: classify(err), ConnectMs: ms(connect), FailMs: ms(time.Since(hs))}, bc
	}
	p := Probe{Outcome: KindOK, ConnectMs: ms(connect), HandshakeMs: ms(time.Since(hs)), TLSOK: true}
	p.CertOK = verifyChain(tc.ConnectionState(), name, c.RootCAs)
	return p, bc
}

// firstKind names what the first bytes of an answer are.
func firstKind(b *byteConn) string {
	if b == nil || b.n == 0 {
		return "none"
	}
	switch {
	case b.first[0] == 0x16:
		return "tls_handshake"
	case b.first[0] == 0x15:
		return "tls_alert"
	case b.n >= 5 && string(b.first[:5]) == "HTTP/":
		return "http"
	}
	return "other"
}

// ProbeHTTP connects to PROXY_IP:80, sends a GET for the name and reads at most 512
// bytes of the answer. It returns the bytes that came back, as a counter.
func (c *Config) ProbeHTTP(ctx context.Context, name string) (string, *byteConn) {
	ctx, cancel := context.WithTimeout(ctx, c.Timeout)
	defer cancel()
	var d net.Dialer
	raw, err := d.DialContext(ctx, "tcp", c.proxyAddr(c.Ports.ProxyHTTP))
	if err != nil {
		return classify(err), nil
	}
	defer raw.Close()
	bc := &byteConn{Conn: raw}
	_ = raw.SetDeadline(deadlineOf(ctx))
	if _, err := bc.Write([]byte("GET / HTTP/1.1\r\nHost: " + name + "\r\nConnection: close\r\nUser-Agent: ctrlz-field/" + toolVersion + "\r\n\r\n")); err != nil {
		return classify(err), bc
	}
	buf := make([]byte, 512)
	var last error
	for got := 0; got < len(buf); {
		n, err := bc.Read(buf[got:])
		got += n
		if err != nil {
			last = err
			break
		}
	}
	if bc.n > 0 {
		return KindOK, bc
	}
	return classify(last), bc
}

// itoa keeps strconv out of every call site.
func itoa(n int) string { return strconv.Itoa(n) }
