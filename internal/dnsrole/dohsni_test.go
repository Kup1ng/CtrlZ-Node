package dnsrole

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"

	"github.com/Kup1ng/CtrlZ-Shared/identity"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/store"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
)

// NODE-PROXY-1, the DoH half: a DoH or DoH3 request whose SNI is present and in no live zone is
// answered 421 and reaches nothing. ctrlz-proxy routes 443 by the SNI, so a request that an exit
// dials back to DNS_IP arrives under the redirected name; served, it would store a Grant for the
// exit's address. These tests run the product listeners with the product certificate provider and
// zone check on loopback, and every zone's CA is a private one of its own.

// verifyHost is a name of the verify page under z.
func verifyHost(z string) string { return strings.Repeat("q", 26) + ".verify." + z }

// dohKinds are the three ways a request reaches the one DoH handler.
var dohKinds = []string{"h1", "h2", "h3"}

// sniNode is the DoH and DoH3 listeners of e, with what reached the query path and the verify hook.
type sniNode struct {
	e    *Env
	addr string

	mu       sync.Mutex
	handled  []string // the SNI of each request the query path got
	verified []string // the SNI of each request the verify hook got
}

func (n *sniNode) seen() (handled, verified []string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([]string(nil), n.handled...), append([]string(nil), n.verified...)
}

// sniVerify stands for the query path's verify hook, which picks its hosts the same way.
type sniVerify struct{ n *sniNode }

func (v sniVerify) VerifyHost(sni string) bool {
	return identity.ParseHost(sni, v.n.e.Zones()).Kind == identity.HostVerify
}

func (v sniVerify) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	v.n.mu.Lock()
	v.n.verified = append(v.n.verified, r.TLS.ServerName)
	v.n.mu.Unlock()
	w.WriteHeader(http.StatusOK)
}

func startSNINode(t *testing.T, e *Env) *sniNode {
	t.Helper()
	// Every name of the matrix is its own connection from one address, far above the
	// per-source rates of a real client; the limits are not what is under test.
	reg := limits.Default()
	for i := range reg {
		reg[i].Rate *= 1000
		reg[i].Burst *= 1000
	}
	set, err := limits.NewSet(reg)
	if err != nil {
		t.Fatal(err)
	}
	n := &sniNode{e: e}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	var srv *listen.Server
	var lastErr error
	for attempt := 0; attempt < 5 && srv == nil; attempt++ {
		a, b, c := freePorts(t)
		cfg := listen.Config{
			Ports:      listen.Ports{DNS: uint16(a), TLS: uint16(b), HTTPS: uint16(c)},
			Bind:       netip.MustParseAddr("127.0.0.1"),
			Transports: []listen.Transport{listen.DoH, listen.DoH3},
			Handler: listen.HandlerFunc(func(_ context.Context, r *listen.Request) listen.Reply {
				n.mu.Lock()
				n.handled = append(n.handled, r.SNI)
				n.mu.Unlock()
				return listen.Reply{Msg: new(dns.Msg).SetReply(r.Msg)}
			}),
			Verify:         sniVerify{n},
			Limits:         set,
			GetCertificate: e.GetCertificate,
			ServesName:     e.ServesName,
		}
		n.addr = "127.0.0.1:" + strconv.Itoa(c)
		srv, lastErr = listen.Start(ctx, cfg)
	}
	if srv == nil {
		t.Fatalf("the real listeners did not start after 5 attempts: %v", lastErr)
	}
	t.Cleanup(srv.Close)
	return n
}

// sniClient is one client with one connection, kept open between requests.
type sniClient struct {
	n     *sniNode
	name  string // kind and SNI, for messages
	cl    *http.Client
	dials atomic.Int32
}

// client makes a client that sends sni (none when empty: Go puts no IP address in the SNI). With a
// pool it verifies the node's leaf against that zone's private CA; without one it takes any leaf,
// which is what a name outside the zones needs to get as far as a request.
func (n *sniNode) client(t *testing.T, kind, sni string, pool *x509.CertPool) *sniClient {
	t.Helper()
	c := &sniClient{n: n, name: kind + " " + strconv.Quote(sni)}
	conf := &tls.Config{ServerName: sni, RootCAs: pool, InsecureSkipVerify: pool == nil, MinVersion: tls.VersionTLS12}
	var rt http.RoundTripper
	switch kind {
	case "h3":
		conf.NextProtos = []string{"h3"}
		tr := &http3.Transport{TLSClientConfig: conf, Dial: func(ctx context.Context, addr string, tc *tls.Config, qc *quic.Config) (*quic.Conn, error) {
			c.dials.Add(1)
			return quic.DialAddr(ctx, addr, tc, qc)
		}}
		t.Cleanup(func() { _ = tr.Close() })
		rt = tr
	default:
		tr := &http.Transport{TLSClientConfig: conf, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c.dials.Add(1)
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}}
		if kind == "h2" {
			conf.NextProtos, tr.ForceAttemptHTTP2 = []string{"h2"}, true
		} else {
			conf.NextProtos, tr.TLSNextProto = []string{"http/1.1"}, map[string]func(string, *tls.Conn) http.RoundTripper{}
		}
		t.Cleanup(tr.CloseIdleConnections)
		rt = tr
	}
	c.cl = &http.Client{Transport: rt, Timeout: 5 * time.Second}
	return c
}

// do sends one request with authority as Host or :authority and gives its status. The protocol is
// checked so that no case passes over another one than it names.
func (c *sniClient) do(t *testing.T, method, pathAndQuery, authority string, body []byte) int {
	t.Helper()
	req, err := http.NewRequest(method, "https://"+c.n.addr+pathAndQuery, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Host = authority
	req.Header.Set("Content-Type", "application/dns-message")
	resp, err := c.cl.Do(req)
	if err != nil {
		t.Fatalf("%s: %s %s: %v", c.name, method, pathAndQuery, err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	if want := map[string]string{"h1": "HTTP/1.1", "h2": "HTTP/2.0", "h3": "HTTP/3.0"}[c.name[:2]]; resp.Proto != want {
		t.Fatalf("%s: answered over %s", c.name, resp.Proto)
	}
	return resp.StatusCode
}

// post is an ordinary DoH query, under an authority of zone and a path that would identify rid(0).
func (c *sniClient) post(t *testing.T, zone string) int {
	t.Helper()
	wire, err := new(dns.Msg).SetQuestion("x.example.com.", dns.TypeA).Pack()
	if err != nil {
		t.Fatal(err)
	}
	return c.do(t, http.MethodPost, "/sometoken", rid(0)+"."+zone, wire)
}

func oneZoneEnv(t *testing.T, z string) (*Env, map[string]*x509.CertPool) {
	t.Helper()
	root := t.TempDir()
	name := buildImage(t, root, 5, 2)
	e := newEnv()
	c := nodeConfig(t, "10.0.0.5")
	c.Zones = []string{z}
	e.setConfig(mustMarshal(c))
	im, err := image.Open(filepath.Join(root, store.DirImage, name))
	if err != nil {
		t.Fatal(err)
	}
	e.image.Store(im)
	k, pool := zoneKeyCA(t, z, "*."+z, "*.verify."+z)
	e.apply(&sock.Msg{Type: sock.TypeZoneKey, ZoneKey: k}, "", nil, nil)
	return e, map[string]*x509.CertPool{z: pool}
}

func TestDoHRefusesAnSNIOutsideTheZonesAndServesEveryNameOfThem(t *testing.T) {
	const one, newZ = "dns.example.net", "dns.new.example"
	// Parent of the zone, a name ending in the zone's text with no label boundary, the
	// zone as a prefix of a foreign name, and a plain foreign name.
	foreign := []string{"loop.evil.example", "example.net", "evildns.example.net", "dns.example.net.evil.example"}
	for _, tc := range []struct {
		name    string
		env     func(t *testing.T) (*Env, map[string]*x509.CertPool)
		zones   []string
		refused []string
	}{
		{"one zone", func(t *testing.T) (*Env, map[string]*x509.CertPool) { return oneZoneEnv(t, one) }, []string{one}, foreign},
		{"nested, outer first", func(t *testing.T) (*Env, map[string]*x509.CertPool) { return nestedEnvPools(t, false, false) }, []string{outerZone, innerZone}, foreign},
		{"nested, inner first", func(t *testing.T) (*Env, map[string]*x509.CertPool) { return nestedEnvPools(t, true, false) }, []string{outerZone, innerZone}, foreign},
		{"transition, old zone first", func(t *testing.T) (*Env, map[string]*x509.CertPool) { return twoZoneEnv(t, one, newZ, false) }, []string{one, newZ},
			append([]string{"new.example", "evildns.new.example"}, foreign...)},
		{"transition, new zone first", func(t *testing.T) (*Env, map[string]*x509.CertPool) { return twoZoneEnv(t, one, newZ, true) }, []string{one, newZ},
			append([]string{"new.example", "evildns.new.example"}, foreign...)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, pools := tc.env(t)
			n := startSNINode(t, e)

			type served struct {
				sni, zone string
				pool      *x509.CertPool
				verify    bool
			}
			// No SNI first: a client that asks by address is served as before.
			names := []served{{sni: "", zone: tc.zones[0]}}
			for _, z := range tc.zones {
				p := pools[z]
				names = append(names,
					served{sni: z, zone: z, pool: p},
					served{sni: rid(0) + "." + z, zone: z, pool: p},
					served{sni: rid(1) + "-laptop." + z, zone: z, pool: p},
					served{sni: verifyHost(z), zone: z, pool: p, verify: true},
					served{sni: strings.ToUpper(rid(0) + "." + z), zone: z, pool: p},
					// Malformed, two labels down: no wildcard covers it, and it is still ours.
					served{sni: "a.b." + z, zone: z},
				)
			}
			for _, kind := range dohKinds {
				for _, s := range names {
					c := n.client(t, kind, s.sni, s.pool)
					before, verifiedBefore := n.seen()
					if st := c.post(t, s.zone); st != http.StatusOK {
						t.Errorf("%s: HTTP %d, want 200", c.name, st)
						continue
					}
					after, _ := n.seen()
					// What the server saw is compared too, so that the no-SNI case cannot
					// pass with a client that sent one.
					if len(after) != len(before)+1 || after[len(after)-1] != s.sni {
						t.Errorf("%s: the query path saw %q", c.name, after[len(before):])
					}
					if !s.verify {
						continue
					}
					if st := c.do(t, http.MethodGet, "/v", s.sni, nil); st != http.StatusOK {
						t.Errorf("%s: GET /v: HTTP %d, want 200", c.name, st)
					}
					if _, v := n.seen(); len(v) != len(verifiedBefore)+1 {
						t.Errorf("%s: GET /v did not reach the verify hook", c.name)
					}
				}

				for _, sni := range tc.refused {
					c := n.client(t, kind, sni, nil)
					before, verifiedBefore := n.seen()
					z := tc.zones[0]
					// A query under a valid authority of a zone of ours; GET /v under a
					// verify host's authority; and requests that would get 400 and 405
					// if the check came after the method and the message.
					for _, r := range []struct {
						what string
						got  int
					}{
						{"POST", c.post(t, z)},
						{"GET /v", c.do(t, http.MethodGet, "/v", verifyHost(z), nil)},
						{"GET of a broken message", c.do(t, http.MethodGet, "/sometoken?dns=%21", rid(0)+"."+z, nil)},
						{"PUT", c.do(t, http.MethodPut, "/sometoken", rid(0)+"."+z, nil)},
					} {
						if r.got != http.StatusMisdirectedRequest {
							t.Errorf("%s: %s: HTTP %d, want 421", c.name, r.what, r.got)
						}
					}
					if after, v := n.seen(); len(after) != len(before) || len(v) != len(verifiedBefore) {
						t.Errorf("%s: a refused request reached the query path or the verify hook", c.name)
					}
				}
			}
		})
	}
}

// Go's client sends no IP address as SNI, though another client can, so IP text and a name with a
// port go to the check itself.
func TestServesNameIsNotFooledByTextThatIsNoName(t *testing.T) {
	e, _ := oneZoneEnv(t, "dns.example.net")
	for _, s := range []string{"127.0.0.1", "::1", "[2001:db8::1]:443", "evil.example:443", ":443"} {
		if e.ServesName(s) {
			t.Errorf("%q is served", s)
		}
	}
}

// A zone that leaves the NodeConfig at the end of a transition is refused on a connection that is
// already open, not only on the next one. Mutation: the answer is kept from the handshake.
func TestDoHRefusesARetiredZoneOnOpenAndNewConnections(t *testing.T) {
	const oldZ, newZ = "dns.example.net", "dns.new.example"
	e, pools := twoZoneEnv(t, oldZ, newZ, false)
	n := startSNINode(t, e)
	var retired, live []*sniClient
	for _, kind := range dohKinds {
		o := n.client(t, kind, rid(0)+"."+oldZ, pools[oldZ])
		l := n.client(t, kind, rid(0)+"."+newZ, pools[newZ])
		for c, z := range map[*sniClient]string{o: oldZ, l: newZ} {
			if st := c.post(t, z); st != http.StatusOK {
				t.Fatalf("%s during the transition: HTTP %d", c.name, st)
			}
		}
		retired, live = append(retired, o), append(live, l)
	}
	handled, _ := n.seen()

	one := nodeConfig(t, "10.0.0.5")
	one.Version = 2
	one.Zones = []string{newZ}
	e.setConfig(mustMarshal(one))

	for i, kind := range dohKinds {
		// Under an authority of the zone that stays: it is the SNI that refuses.
		if st := retired[i].post(t, newZ); st != http.StatusMisdirectedRequest {
			t.Errorf("%s on the open connection: HTTP %d, want 421", retired[i].name, st)
		}
		if d := retired[i].dials.Load(); d != 1 {
			t.Errorf("%s: %d dials, so the open connection was not the one asked", retired[i].name, d)
		}
		fresh := n.client(t, kind, rid(0)+"."+oldZ, nil)
		if st := fresh.post(t, newZ); st != http.StatusMisdirectedRequest {
			t.Errorf("%s on a new connection: HTTP %d, want 421", fresh.name, st)
		}
	}
	if after, _ := n.seen(); len(after) != len(handled) {
		t.Errorf("the query path got %d requests under the retired zone", len(after)-len(handled))
	}
	for _, c := range live {
		if st := c.post(t, newZ); st != http.StatusOK || c.dials.Load() != 1 {
			t.Errorf("%s after the retirement: HTTP %d, %d dials", c.name, st, c.dials.Load())
		}
	}
}
