package dns

// T-404-proxy-grant-1 across the pieces (p4b-proxy 5.7, 15.12): a client that reuses an HTTP/2
// connection as a browser does, the real proxy, the real Grants behind the real link server, and a
// site with one wildcard certificate reached through a SOCKS exit. The client resolves every name
// with the node's own handler, so what keeps it off a blocked name or an unsafe search host is what
// keeps a browser off it.

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	peerv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	sharedpolicy "github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/rules"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/dns/listen"
	"github.com/Kup1ng/CtrlZ-Node/internal/grant"
	"github.com/Kup1ng/CtrlZ-Node/internal/policy"
	"github.com/Kup1ng/CtrlZ-Node/internal/proxy"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/image"
	"github.com/Kup1ng/CtrlZ-Node/internal/store/storetest"
)

// Two tenants with the same profile: everything under example.com and example.net is Redirected to
// location 5 (one name to location 6), blocked.example.com shows the Branded page, and Safe Search
// rewrites two search names to one safe host. The client of both is 127.0.0.1.
const (
	epS1 byte = 3 // ids the proxy world leaves free; rid needs one below 26
	epS2 byte = 13

	// pageIP is PROXY_IP in the proxy world: what every Redirect and Branded answer holds.
	pageIP = selfDNSIP
)

func siteProfile(t testing.TB) ([]byte, [32]byte) {
	t.Helper()
	spec := &blob.Spec{Default: blob.ActBypass, Options: blob.Options{
		Present:       blob.OptBlockResponse | blob.OptSafeSearch | blob.OptBlockTTL | blob.OptRedirectTTL,
		Bools:         uint8(blob.OptSafeSearch),
		BlockResponse: blob.BlockBranded, BlockPageHash: [32]byte{1},
		BlockTTL: 3600, RedirectTTL: 3600,
	}}
	for i, r := range []struct {
		token string
		loc   uint16 // 0 blocks
	}{{"*.example.com", 5}, {"*.example.net", 5}, {"loc6.example.com", 6}, {"blocked.example.com", 0}} {
		p, err := rules.Parse(r.token)
		if err != nil {
			t.Fatal(err)
		}
		rule := blob.RuleSpec{ID: [16]byte{byte(i + 1)}, Pattern: p, Action: blob.ActBlock}
		if r.loc != 0 {
			rule.Action, rule.Target = blob.ActRedirect, &blob.TargetSpec{Kind: blob.TargetLocation, Location: r.loc}
		}
		spec.Rules = append(spec.Rules, rule)
	}
	d, err := blob.Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	return d, storetest.Hash(d)
}

// siteCatalog rewrites two search names to one safe host, as Safe Search does.
func siteCatalog() func() *sharedpolicy.CatalogSet {
	safe := names.MustString("safe.example.com")
	set := &sharedpolicy.CatalogSet{Version: 1, Cat: &sharedpolicy.Catalog{Rewrite: sharedpolicy.Rewrite{
		SafeSearch: map[string]names.Name{string(wn("search.example.com")): safe, string(wn("images.example.com")): safe}}}}
	return func() *sharedpolicy.CatalogSet { return set }
}

// siteRequest is one request the site answered: the name in the ClientHello of its connection, the
// name of the request, and the target the exit was asked for.
type siteRequest struct{ sni, host, target string }

// reuseSite is the site behind the exit: a SOCKS5 server that splices every CONNECT to one HTTPS
// server whose certificate covers every name of the test.
type reuseSite struct {
	socks net.Listener
	web   *httptest.Server
	roots *x509.CertPool

	mu      sync.Mutex
	targets map[string]string // the address the exit dialled the server from, to the CONNECT target
	seen    []siteRequest
}

func newReuseSite(t *testing.T) *reuseSite {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "reuse test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"*.example.com", "*.example.net"}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	s := &reuseSite{roots: x509.NewCertPool(), targets: map[string]string{}}
	s.roots.AddCert(leaf)
	s.web = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.seen = append(s.seen, siteRequest{sni: r.TLS.ServerName, host: r.Host, target: s.targets[r.RemoteAddr]})
		s.mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	}))
	s.web.EnableHTTP2 = true
	s.web.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	s.web.StartTLS()
	t.Cleanup(s.web.Close)

	if s.socks, err = net.Listen("tcp", "127.0.0.1:0"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.socks.Close() })
	go func() {
		for {
			c, err := s.socks.Accept()
			if err != nil {
				return
			}
			go s.serve(c)
		}
	}()
	return s
}

// dial stands where the proxy opens a SOCKS inbound of Xray.
func (s *reuseSite) dial(ctx context.Context, _ string) (net.Conn, error) {
	return (&net.Dialer{}).DialContext(ctx, "tcp", s.socks.Addr().String())
}

func (s *reuseSite) serve(c net.Conn) {
	defer c.Close()
	br := bufio.NewReader(c)
	read := func(n int) []byte {
		b := make([]byte, n)
		if _, err := io.ReadFull(br, b); err != nil {
			return nil
		}
		return b
	}
	if read(3) == nil { // 05 01 00
		return
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return
	}
	h := read(4) // 05 01 00 atyp
	if h == nil || h[3] != 3 {
		return // every target of this test is a name
	}
	l := read(1)
	if l == nil {
		return
	}
	host, port := read(int(l[0])), read(2)
	if host == nil || port == nil {
		return
	}
	up, err := net.Dial("tcp", s.web.Listener.Addr().String())
	if err != nil {
		return
	}
	defer up.Close()
	s.mu.Lock()
	s.targets[up.LocalAddr().String()] = net.JoinHostPort(string(host), itoa(int(port[0])<<8|int(port[1])))
	s.mu.Unlock()
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		return
	}
	go func() {
		_, _ = io.Copy(up, br)
		_ = up.Close()
	}()
	_, _ = io.Copy(c, up)
}

// requests are the requests for a name.
func (s *reuseSite) requests(host string) (out []siteRequest) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, r := range s.seen {
		if r.host == host {
			out = append(out, r)
		}
	}
	return out
}

// browserConn is one HTTP/2 connection of the client and what it may be reused for.
type browserConn struct {
	ip   string
	cert *x509.Certificate
	cc   *http.ClientConn
}

// browser reuses connections as RFC 9113 9.1.1 lets a browser do: a second name goes down an open
// connection when it has the same address and the connection's certificate covers it.
type browser struct {
	t     *testing.T
	w     *world
	ep    byte
	site  *reuseSite
	proxy string // where port 443 of PROXY_IP is in this test
	conns []*browserConn
}

// resolve asks the node over DoT as the browser's device and returns its first A record: this
// node's PROXY_IP (the peer's follows it), or 0.0.0.0.
func (b *browser) resolve(name string) string {
	b.t.Helper()
	r := b.w.dot(b.ep, name, dns.TypeA)
	if r.Msg == nil {
		b.t.Fatalf("%s: no answer", name)
	}
	a := aAddrs(r.Msg)
	if len(a) == 0 {
		b.t.Fatalf("%s: no address (rcode %s)", name, rcodeOf(r))
	}
	return a[0]
}

// send puts a request for name on a connection to ip, the address the browser holds for it: an open
// connection when one can carry it, else a new one. reused says which.
func (b *browser) send(name, ip string) (c *browserConn, reused bool) {
	b.t.Helper()
	for _, o := range b.conns {
		if o.ip == ip && o.cc.Err() == nil && o.cert.VerifyHostname(name) == nil {
			c, reused = o, true
			break
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if c == nil {
		c = &browserConn{ip: ip}
		h2 := new(http.Protocols)
		h2.SetHTTP2(true)
		tr := &http.Transport{Protocols: h2, DialTLSContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			d := &tls.Dialer{Config: &tls.Config{ServerName: name, RootCAs: b.site.roots, NextProtos: []string{"h2"}, MinVersion: tls.VersionTLS12}}
			conn, err := d.DialContext(ctx, "tcp", b.proxy)
			if err == nil {
				c.cert = conn.(*tls.Conn).ConnectionState().PeerCertificates[0]
			}
			return conn, err
		}}
		cc, err := tr.NewClientConn(ctx, "https", net.JoinHostPort(name, "443"))
		if err != nil {
			b.t.Fatalf("%s: connect: %v", name, err)
		}
		c.cc = cc
		b.t.Cleanup(func() { _ = cc.Close() })
		b.conns = append(b.conns, c)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+name+"/", nil)
	if err != nil {
		b.t.Fatal(err)
	}
	resp, err := c.cc.RoundTrip(req)
	if err != nil {
		b.t.Fatalf("%s: request (reused %v): %v", name, reused, err)
	}
	defer resp.Body.Close()
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "ok" {
		b.t.Fatalf("%s: body %q, %v", name, body, err)
	}
	return c, reused
}

// refused is a new connection for name that the proxy closes before any TLS.
func (b *browser) refused(name string) {
	b.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	d := &tls.Dialer{Config: &tls.Config{ServerName: name, RootCAs: b.site.roots, MinVersion: tls.VersionTLS12}}
	conn, err := d.DialContext(ctx, "tcp", b.proxy)
	if err == nil {
		_ = conn.Close()
		b.t.Fatalf("%s: a connection was opened", name)
	}
	if ctx.Err() != nil {
		b.t.Fatalf("%s: neither opened nor closed: %v", name, err)
	}
}

// get is a page load of a name that resolves to our address.
func (b *browser) get(name string) (*browserConn, bool) {
	b.t.Helper()
	ip := b.resolve(name)
	if ip != pageIP {
		b.t.Fatalf("%s: A %s, want %s", name, ip, pageIP)
	}
	return b.send(name, ip)
}

// gone waits until the client has seen the connection end.
func (c *browserConn) gone(t *testing.T, why string) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); c.cc.Err() == nil; time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("%s: the connection stayed open", why)
		}
	}
}

// reuseRig is the node of these tests with its `end` messages recorded.
type reuseRig struct {
	w    *world
	g    *Grants
	site *reuseSite
	rig  *proxyRig

	mu    sync.Mutex
	ended []uint64
	hold  <-chan struct{} // when set, `end` is not written until it is closed
	slow  time.Duration   // how long the write of an `end` takes
}

func (r *reuseRig) ends() []uint64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Clone(r.ended)
}

func newReuseRig(t *testing.T) *reuseRig {
	t.Helper()
	w, g, _ := newProxyWorldWith(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
		d, h := siteProfile(t)
		put("S", d, h)
		for _, id := range []byte{epS1, epS2} {
			rec := record(id, h)
			rec.AccountHash = []byte{id, id, id, id, id, id, id, id, id, id, id, id, id, id, id, id}
			addEndpoint(in, rec)
		}
	})
	w.h.cfg.Catalog = siteCatalog()
	// The node looks up what it dials: a name with no public address is no target.
	public := map[string][]string{}
	for _, n := range []string{"open.example.com", "more.example.com", "search.example.com", "images.example.com",
		"safe.example.com", "loc6.example.com", "blocked.example.com", "open.example.net"} {
		public[n] = []string{"93.184.216.34"}
	}
	w.res.Backend = newScript(public)

	r := &reuseRig{w: w, g: g, site: newReuseSite(t)}
	r.rig = newProxyRigWith(t, w, g, &fakeExit{}, func(o *proxy.Options) { o.DialTarget = r.site.dial })
	end := g.o.End
	g.o.End = func(ids []uint64, socks []string) bool {
		r.mu.Lock()
		hold, slow := r.hold, r.slow
		r.mu.Unlock()
		if hold != nil {
			<-hold
		}
		time.Sleep(slow)
		ok := end(ids, socks)
		r.mu.Lock()
		r.ended = append(r.ended, ids...)
		r.mu.Unlock()
		return ok
	}
	// The end times of 5.7 rule 3 come with the node's own loop.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { g.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return r
}

func (r *reuseRig) browser(t *testing.T, ep byte) *browser {
	t.Helper()
	return &browser{t: t, w: r.w, ep: ep, site: r.site, proxy: r.rig.addr("443")}
}

// The first half proves the client: a second name of the same site goes down the open connection
// and reaches the site there. A blocked name then gets no address of ours, so it cannot follow.
//
// Mutations: rule 1 left out; only the notes asked and not the open connections (the last step).
func TestABrandedPageIsNotShownWhileAConnectionCouldCarryTheName(t *testing.T) {
	r := newReuseRig(t)
	b := r.browser(t, epS1)
	first, _ := b.get("open.example.com")
	if c, reused := b.get("more.example.com"); !reused || c != first {
		t.Fatal("the client did not reuse its connection, so this test proves nothing")
	}
	if got := r.site.requests("more.example.com"); len(got) != 1 || got[0].sni != "open.example.com" {
		t.Fatalf("the second name did not travel on the first name's connection: %+v", got)
	}

	if ip := b.resolve("blocked.example.com"); ip != "0.0.0.0" {
		t.Fatalf("a blocked name with a connection open was given %s", ip)
	}
	if n := r.g.count("page_withheld"); n != 1 {
		t.Fatalf("page_withheld %d, want 1", n)
	}
	if got := r.site.requests("blocked.example.com"); len(got) != 0 {
		t.Fatalf("the site was asked for the blocked name: %+v", got)
	}
	// What the answer keeps the client from: with our address it would have sent the name on.
	if _, reused := b.send("blocked.example.com", pageIP); !reused || len(r.site.requests("blocked.example.com")) != 1 {
		t.Fatal("the control did not reach the site over the open connection")
	}

	// The notes of the two answers have run out; the connection is still open and still counts.
	r.w.advance(2 * time.Hour)
	if ip := b.resolve("blocked.example.com"); ip != "0.0.0.0" {
		t.Fatalf("with only the connection left, the blocked name was given %s", ip)
	}
}

// Two tenants behind one address: nothing of one hides a page of the other or ends a connection of
// the other. The page is also shown where this customer has nothing that could carry the name.
//
// Mutations: the key without the Endpoint; the family left out (any open connection counts); only
// open connections asked (the cached answer); a Grant's life in place of a note's.
func TestABrandedPageIsShownWhereNothingCanCarryTheName(t *testing.T) {
	r := newReuseRig(t)
	b := r.browser(t, epS1)
	// An answer the client may still hold counts, with no connection open. This comes first: a page
	// that was given before it would mark the family. It is not the name of the other tenant below,
	// whose connection would then be of both.
	b.resolve("more.example.com")
	if ip := b.resolve("blocked.example.com"); ip != "0.0.0.0" {
		t.Fatalf("with a cached answer of a sibling name, the blocked name was given %s", ip)
	}
	// Past its TTL and the time a browser keeps it, the Grant still lives and the page is back.
	r.w.advance(3700 * time.Second)

	other := r.browser(t, epS2)
	theirs, _ := other.get("open.example.com")
	if ip := b.resolve("blocked.example.com"); ip != pageIP {
		t.Fatalf("another tenant's connection hid the page: %s", ip)
	}
	b.get("open.example.net")
	if ip := b.resolve("blocked.example.com"); ip != pageIP {
		t.Fatalf("a connection to another site hid the page: %s", ip)
	}
	if theirs.cc.Err() != nil || len(r.ends()) != 0 {
		t.Fatalf("a page answer ended a connection: %v", r.ends())
	}
	if ip := other.resolve("blocked.example.com"); ip != "0.0.0.0" {
		t.Fatalf("the tenant with the connection was given %s", ip)
	}
}

// Mutations: rule 2 left out; `end` sent after the answer; rule 2 for every pair of outcomes.
func TestASafeSearchNameEndsTheConnectionsItCouldRideOn(t *testing.T) {
	r := newReuseRig(t)
	b := r.browser(t, epS1)
	plain, _ := b.get("open.example.com")

	r.mu.Lock()
	r.slow = 30 * time.Millisecond // inside the wait of the answer
	r.mu.Unlock()
	ip := b.resolve("search.example.com")
	if ip != pageIP {
		t.Fatalf("search: %s", ip)
	}
	if len(r.ends()) != 1 {
		t.Fatalf("the answer left before the end of the sibling connection: %v", r.ends())
	}
	plain.gone(t, "a search name with a connection to another host")
	safe, reused := b.send("search.example.com", ip)
	if reused {
		t.Fatal("the search name went down an old connection")
	}
	if got := r.site.requests("search.example.com"); len(got) != 1 || got[0].target != "safe.example.com:443" {
		t.Fatalf("the search did not reach the safe host: %+v", got)
	}

	// Until proxy has reported the close, dns still lists the connection and a strict name would
	// ask for its end once more.
	for deadline, id := time.Now().Add(5*time.Second), r.ends()[0]; ; time.Sleep(10 * time.Millisecond) {
		if _, open := r.g.Conns().Get(id); !open {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the close of connection %d never reached dns", id)
		}
	}

	// An ordinary name, the other search name of the same host, and a name of another location end
	// nothing: the client reuses the safe connection or keeps it.
	for _, name := range []string{"open.example.com", "images.example.com", "loc6.example.com"} {
		if ip := b.resolve(name); ip != pageIP {
			t.Fatalf("%s: %s", name, ip)
		}
	}
	time.Sleep(100 * time.Millisecond)
	if safe.cc.Err() != nil || len(r.ends()) != 1 {
		t.Fatalf("an answer that endangers no name ended a connection: %v", r.ends())
	}
}

// The other order for a page: the client holds the Branded answer first. No sibling connection is
// opened for as long as it may hold it, so the blocked name has none to travel on; after that the
// sibling opens, and the page is withheld from then on.
//
// Mutations: the refusal left out; an end time in its place; the refusal outliving the note.
func TestNoSiblingConnectionOpensWhileAPageAnswerIsHeld(t *testing.T) {
	r := newReuseRig(t)
	b := r.browser(t, epS1)
	if ip := b.resolve("blocked.example.com"); ip != pageIP {
		t.Fatalf("blocked, with nothing open: %s", ip)
	}
	if ip := b.resolve("open.example.com"); ip != pageIP {
		t.Fatalf("the sibling: %s", ip)
	}
	b.refused("open.example.com")
	if n := r.g.count("page_held"); n != 1 {
		t.Fatalf("page_held %d, want 1", n)
	}
	if got := r.site.requests("open.example.com"); len(got) != 0 {
		t.Fatalf("the site was asked over a refused connection: %+v", got)
	}
	r.w.advance(121 * time.Second) // the capped TTL and the minute a browser may add
	if _, reused := b.get("open.example.com"); reused {
		t.Fatal("there was no connection to reuse")
	}
	if ip := b.resolve("blocked.example.com"); ip != "0.0.0.0" {
		t.Fatalf("blocked, with the sibling open: %s", ip)
	}
}

// The other order for a search name: the client holds the answer first, and a sibling connection
// is opened after. It works, and ends when the client can no longer hold the answer.
//
// Mutation: no end time for a connection admitted under a strict note.
func TestAConnectionOpenedUnderASearchAnswerEndsWhenTheAnswerDoes(t *testing.T) {
	r := newReuseRig(t)
	b := r.browser(t, epS1)
	if ip := b.resolve("search.example.com"); ip != pageIP {
		t.Fatalf("search, with nothing open: %s", ip)
	}
	first, _ := b.get("open.example.com")
	r.w.advance(121 * time.Second) // the capped TTL and the minute a browser may add
	first.gone(t, "the search answer has run out")

	later, reused := b.get("open.example.com")
	if reused || later == first {
		t.Fatal("the ended connection was used again")
	}
	time.Sleep(1200 * time.Millisecond) // the node looks at end times once a second
	if later.cc.Err() != nil {
		t.Fatal("a connection opened after the answer ran out was ended")
	}
}

// S1-4: the pair peer has connections this node cannot see, and a browser reuses one whose address
// is any one of the answer. So a page and a search answer name this node alone while its proxy may
// be named, and the Domain Test shows the same list. Every other answer keeps both addresses.
//
// Mutations: the peer's address left in a page or a strict answer; every answer cut to one; the
// cut in the query path or the Domain Test alone.
func TestAPageAndASearchAnswerNameOnlyThisNode(t *testing.T) {
	p := newPNodeWith(t, 0, func(in *image.Input, put func(string, []byte, [32]byte)) {
		d, h := siteProfile(t)
		put("S", d, h)
		addEndpoint(in, record(epS1, h))
	})
	w := p.w
	w.h.cfg.Catalog = siteCatalog()
	const own, other = "8.8.8.8", "8.8.4.4"
	// The page first: after a sibling answer it would be withheld.
	for _, c := range []struct {
		name string
		want []string
	}{
		{"blocked.example.com", []string{own}},
		{"search.example.com", []string{own}},
		{"open.example.com", []string{own, other}},
	} {
		var shown []string
		for _, a := range domainTest(t, w, epS1, c.name, 1, "").Answers {
			shown = append(shown, a.Data)
		}
		if !slices.Equal(shown, c.want) {
			t.Errorf("Domain Test of %s: %v, want %v", c.name, shown, c.want)
		}
		wantA(t, c.name, w.dot(epS1, c.name, dns.TypeA), c.want...)
	}
}

// A source that is not validated writes no note and ends nothing (rule 5).
//
// Mutations: the note written before the source is looked at; rule 2 for any source.
func TestAForgedQueryEndsNoConnection(t *testing.T) {
	r := newReuseRig(t)
	b := r.browser(t, epS1)
	b.resolve("search.example.com") // the holder a later unvalidated query is answered from
	r.w.advance(200 * time.Second)
	plain, _ := b.get("open.example.com") // no note of the search answer is left
	forged := func() listen.Reply {
		return r.w.call(qopt{t: listen.DoT, sni: rid(epS1) + "." + testZone, validated: vptr(false)}, "search.example.com", dns.TypeA)
	}
	if m := forged().Msg; m == nil || !m.Truncated || len(m.Answer) != 0 {
		t.Fatalf("with no note to answer from, want TC=1 and no records: %v", m)
	}
	time.Sleep(100 * time.Millisecond)
	if plain.cc.Err() != nil || len(r.ends()) != 0 {
		t.Fatalf("a forged query ended a connection: %v", r.ends())
	}
	// The validated query ends it, and within its note the unvalidated one is answered, for no
	// longer than the note has left.
	b.resolve("search.example.com")
	plain.gone(t, "a validated search query")
	m := forged().Msg
	if m == nil || m.Truncated || len(m.Answer) == 0 || !ttlWithin(m, 1, 60) {
		t.Fatalf("inside the note: %v", m)
	}
}

// A connection that another account may be using is never ended; the page is still withheld from
// the account that asks.
//
// Mutation: rule 6 left out.
func TestAConnectionAnotherAccountMayUseIsNotEnded(t *testing.T) {
	r := newReuseRig(t)
	mine, other := r.browser(t, epS1), r.browser(t, epS2)
	other.resolve("open.example.com")
	shared, _ := mine.get("open.example.com") // one source, one name, one location: both are its holders
	if ip := mine.resolve("search.example.com"); ip != pageIP {
		t.Fatalf("search: %s", ip)
	}
	if ip := mine.resolve("blocked.example.com"); ip != "0.0.0.0" {
		t.Fatalf("blocked, over a shared connection: %s", ip)
	}
	time.Sleep(100 * time.Millisecond)
	if shared.cc.Err() != nil || len(r.ends()) != 0 {
		t.Fatalf("a connection of two accounts was ended for one of them: %v", r.ends())
	}
}

// A Grant that the pair node forwarded answers no query here, so it notes nothing and ends nothing.
//
// Mutation: the glue of 5.7 called for a forwarded Grant.
func TestAForwardedGrantNotesAndEndsNothing(t *testing.T) {
	r := newReuseRig(t)
	forward := func(name, dial string) {
		t.Helper()
		f := &peerv1.GrantForward{GrantId: []byte{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9},
			EndpointId:   []byte{epS1, epS1, epS1, epS1, epS1, epS1, epS1, epS1, epS1, epS1, epS1, epS1, epS1, epS1, epS1, epS1},
			SourcePrefix: []byte{127, 0, 0, 1, 32}, NameWire: wn(name), Location: 5, GrantKind: 1,
			ExpiresAt: time.Now().Add(time.Hour).Unix(), SenderConfigSeq: 7}
		if dial != "" {
			f.DialHostWire = wn(dial)
		}
		raw, err := proto.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		if !r.g.acceptForward(raw, [16]byte(storetest.NodeID(1))) {
			t.Fatalf("the forward of %s was refused, so this test proves nothing", name)
		}
	}
	b := r.browser(t, epS1)
	forward("open.example.com", "")
	if ip := b.resolve("blocked.example.com"); ip != pageIP {
		t.Fatalf("a forwarded Grant left a note: %s", ip)
	}
	// Past the page's note, so that the connection gets no end time of its own.
	r.w.advance(200 * time.Second)
	plain, _ := b.get("more.example.com")
	forward("search.example.com", "safe.example.com")
	time.Sleep(100 * time.Millisecond)
	if plain.cc.Err() != nil || len(r.ends()) != 0 {
		t.Fatalf("a forwarded Grant ended a connection: %v", r.ends())
	}
}

// ttlWithin says that every record of the answer has a TTL from low to high.
func ttlWithin(m *dns.Msg, low, high uint32) bool {
	for _, rr := range m.Answer {
		if ttl := rr.Header().Ttl; ttl < low || ttl > high {
			return false
		}
	}
	return true
}

// Mutation: the cap left out of the query path or of the Domain Test.
func TestAnswersThatMayMeetAReusedConnectionAreShortLived(t *testing.T) {
	r := newReuseRig(t)
	for name, want := range map[string]uint32{"blocked.example.com": 60, "search.example.com": 60, "open.example.com": 3600} {
		d := domainTest(t, r.w, epS1, name, 1, "")
		if len(d.Answers) == 0 || slices.ContainsFunc(d.Answers, func(a *hubv1.DomainTestAnswer) bool { return a.Ttl != want }) {
			t.Errorf("Domain Test of %s: %v, want TTL %d", name, d.Answers, want)
		}
	}
	// The page first: with a sibling answer out it is withheld.
	for _, q := range []struct {
		name string
		ttl  uint32
	}{{"blocked.example.com", 60}, {"search.example.com", 60}, {"open.example.com", 3600}} {
		m := r.w.dot(epS1, q.name, dns.TypeA).Msg
		if m == nil || len(m.Answer) == 0 || !ttlWithin(m, q.ttl, q.ttl) {
			t.Errorf("%s: %v, want TTL %d", q.name, m, q.ttl)
		}
	}
}

// The wait for the write of `end` is bounded: a proxy that reads nothing holds no query.
//
// Mutation: the wait with no bound.
func TestAnAnswerDoesNotWaitForAProxyThatDoesNotRead(t *testing.T) {
	r := newReuseRig(t)
	b := r.browser(t, epS1)
	plain, _ := b.get("open.example.com")
	release := make(chan struct{})
	r.mu.Lock()
	r.hold = release
	r.mu.Unlock()
	answered := make(chan listen.Reply, 1)
	go func() { answered <- r.w.dot(epS1, "search.example.com", dns.TypeA) }()
	select {
	case reply := <-answered:
		if reply.Msg == nil || len(aAddrs(reply.Msg)) == 0 || aAddrs(reply.Msg)[0] != pageIP {
			close(release)
			t.Fatalf("search while the link takes no write: %v", reply.Msg)
		}
	case <-time.After(3 * time.Second):
		close(release)
		t.Fatal("the answer waited for the write")
	}
	if plain.cc.Err() != nil {
		t.Fatal("the connection ended before the write was let through")
	}
	close(release)
	plain.gone(t, "the write went on behind the answer")
}

// C2-1: other sites load blocked names of Google (a tracker, a font). With the page of the Block
// Response, its note refused www.google.com for two minutes. Such a name blocked by a list or by
// the Default Rule gets 0.0.0.0, in a query and in the Domain Test, and the connection opens. A site
// the customer named keeps its page.
//
// Mutations: the named test left out of the query path or of the Domain Test; Named not passed to
// the table.
func TestAListedBlockOfGoogleRefusesNoConnection(t *testing.T) {
	spec := &blob.Spec{Default: blob.ActBlock, Options: blob.Options{
		Present: blob.OptBlockResponse, BlockResponse: blob.BlockBranded, BlockPageHash: [32]byte{1}}}
	for i, r := range []struct {
		token string
		loc   uint16
	}{{"*.google.com", 5}, {"youtube.com", 0}} {
		p, err := rules.Parse(r.token)
		if err != nil {
			t.Fatal(err)
		}
		rule := blob.RuleSpec{ID: [16]byte{byte(i + 1)}, Pattern: p, Action: blob.ActBlock}
		if r.loc != 0 {
			rule.Action, rule.Target = blob.ActRedirect, &blob.TargetSpec{Kind: blob.TargetLocation, Location: r.loc}
		}
		spec.Rules = append(spec.Rules, rule)
	}
	d, err := blob.Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	w, g, _ := newProxyWorldWith(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
		h := storetest.Hash(d)
		put("S", d, h)
		for _, id := range []byte{epS1, epS2} {
			addEndpoint(in, record(id, h))
		}
	})
	w.res.Backend = newScript(map[string][]string{"www.google.com": {"93.184.216.34"}})

	const listed = "www.google-analytics.com"
	wantA(t, listed, w.dot(epS1, listed, dns.TypeA), "0.0.0.0")
	if got := domainTest(t, w, epS1, listed, 1, "").Answers; len(got) != 1 || got[0].Data != "0.0.0.0" {
		t.Fatalf("Domain Test of %s: %v", listed, got)
	}
	if a := aAddrs(w.dot(epS1, "www.google.com", dns.TypeA).Msg); len(a) == 0 || a[0] != pageIP {
		t.Fatalf("www.google.com: %v", a)
	}
	v := g.Lookup(context.Background(), 1, netip.MustParseAddr("127.0.0.1"), wn("www.google.com"), 443)
	if v.Kind != sock.VerdictProxy {
		t.Fatalf("the connection to www.google.com got verdict %v", v.Kind)
	}

	if got := domainTest(t, w, epS2, "youtube.com", 1, "").Answers; len(got) == 0 || got[0].Data != pageIP {
		t.Fatalf("Domain Test of a named block: %v", got)
	}
	if a := aAddrs(w.dot(epS2, "youtube.com", dns.TypeA).Msg); len(a) == 0 || a[0] != pageIP {
		t.Fatalf("a site the customer blocked by name: %v", a)
	}
}

// Mutations: a list or the Default Rule taken as the customer naming the site, or a Service not; a
// match on a CNAME taken as naming the asked site.
func TestOnlyARuleOrAServiceNamesASite(t *testing.T) {
	for stage, want := range map[sharedpolicy.Stage]bool{
		sharedpolicy.StageRule: true, sharedpolicy.StageService: true,
		sharedpolicy.StageFilter: false, sharedpolicy.StageDefault: false, sharedpolicy.StageGeo: false,
	} {
		if got := named(&sharedpolicy.Final{Stage: stage}); got != want {
			t.Errorf("stage %d: %v", stage, got)
		}
		if named(&sharedpolicy.Final{Stage: stage, Flags: sharedpolicy.FlagViaCNAME}) {
			t.Errorf("stage %d: a match on a CNAME named the site", stage)
		}
	}
}

// trackerCatalog holds one filter list: a tracker on a site's own domain, a site listed as a whole
// and one of its subdomains, twice, so that two Endpoints behind one address share no name (their
// pages would collide in the table, and a refused Grant answers 0.0.0.0 whatever 5.7 says).
func trackerCatalog(t *testing.T) func() *sharedpolicy.CatalogSet {
	t.Helper()
	key := [16]byte{7}
	var es []gtable.Entry
	for _, n := range []string{"px.example.com", "example.org", "ads.example.org", "px.example.info", "example.biz", "ads.example.biz"} {
		es = append(es, gtable.Entry{Name: wn(n)})
	}
	b, err := (&gtable.Builder{Kind: gtable.KindFilter, CatalogVersion: 3, Key: key, Entries: es}).Build()
	if err != nil {
		t.Fatal(err)
	}
	tb, err := gtable.Open(b)
	if err != nil {
		t.Fatal(err)
	}
	cat, err := sharedpolicy.NewCatalog(nil, map[uint32]*gtable.Table{sharedpolicy.FilterWire(1, 1): tb}, nil, nil, sharedpolicy.Rewrite{})
	if err != nil {
		t.Fatal(err)
	}
	set := &sharedpolicy.CatalogSet{Cat: cat, Version: cat.Version}
	return func() *sharedpolicy.CatalogSet { return set }
}

// S3-1: the refusal of rule 3 must not be the price of a policy that already says the site works.
// A list's block of a tracker under a redirected site, and a block by name under a redirected main
// domain, give 0.0.0.0 in the query and in the Domain Test, so no connection of the site is ever
// refused, however far apart the visits are. A site the list blocks as a whole keeps its page.
// Two Endpoints read the same thing from their own policy, the second with a country rule, which
// makes the decision of the main domain wait for a lookup.
//
// A redirect to an address or to a host gives nobody our address, so a name the customer blocked
// under such a site keeps its page; a redirect through a location that only the default gives, read
// after the CNAME walk beside a named block, withholds it.
//
// Mutations: the policy not asked (the query or the Domain Test); the decision of the asked name
// taken for the main domain's; a redirected main domain not looked at for a block by name; the
// family's main domain replaced by the registrable domain (youtube.com); no lookup for a deferred
// decision; any redirect of the main domain taken for one through a location; the target not asked
// for where Pre leaves a redirect to the walk.
func TestAPageIsGivenOnlyWhereThePolicyClosesTheSite(t *testing.T) {
	const listOnly, withCountry, byName, byWalk byte = 18, 19, 20, 21
	rule := func(tok string, id byte, action blob.Action, loc uint16) blob.RuleSpec {
		p, err := rules.Parse(tok)
		if err != nil {
			t.Fatal(err)
		}
		r := blob.RuleSpec{ID: [16]byte{id}, Pattern: p, Action: action}
		if loc != 0 {
			r.Target = &blob.TargetSpec{Kind: blob.TargetLocation, Location: loc}
		}
		return r
	}
	to := func(r blob.RuleSpec, target blob.TargetSpec) blob.RuleSpec { r.Target = &target; return r }
	branded := blob.Options{Present: blob.OptBlockResponse, BlockResponse: blob.BlockBranded, BlockPageHash: [32]byte{1}}
	listed := blob.Spec{Default: blob.ActRedirect, DefaultTarget: &blob.TargetSpec{Kind: blob.TargetLocation, Location: 5},
		Filters: []blob.FilterSpec{{FilterID: 1, ModeWire: 1}}, Options: branded}
	country := listed
	country.Rules = []blob.RuleSpec{rule("@IR", 1, blob.ActBypass, 0)}
	specs := map[byte]*blob.Spec{listOnly: &listed, withCountry: &country,
		byName: {Default: blob.ActBlock, Options: branded, Rules: []blob.RuleSpec{
			rule("google.com", 1, blob.ActRedirect, 5), rule("youtube.com", 2, blob.ActBlock, 0),
			rule("example.net", 3, blob.ActRedirect, 5), rule("ads.example.net", 4, blob.ActBlock, 0),
			to(rule("example.io", 5, blob.ActRedirect, 0), blob.TargetSpec{Kind: blob.TargetIP, V4: netip.MustParseAddr("93.184.216.35")}),
			rule("ads.example.io", 6, blob.ActBlock, 0),
			to(rule("example.me", 7, blob.ActRedirect, 0), blob.TargetSpec{Kind: blob.TargetHost, Host: wn("elsewhere.example.com")}),
			rule("ads.example.me", 8, blob.ActBlock, 0)}},
		byWalk: {Default: blob.ActRedirect, DefaultTarget: &blob.TargetSpec{Kind: blob.TargetLocation, Location: 5}, Options: branded,
			Rules: []blob.RuleSpec{rule("walked.example.net", 1, blob.ActBlock, 0)}}}
	w, g, _ := newProxyWorldWith(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
		for _, id := range []byte{listOnly, withCountry, byName, byWalk} {
			d, err := blob.Build(specs[id])
			if err != nil {
				t.Fatal(err)
			}
			h := storetest.Hash(d)
			put("T"+itoa(int(id)), d, h)
			rec := record(id, h)
			rec.AccountHash = []byte{id, id, id, id, id, id, id, id, id, id, id, id, id, id, id, id}
			addEndpoint(in, rec)
		}
	})
	w.h.cfg.Catalog = trackerCatalog(t)
	public := map[string][]string{}
	for _, n := range []string{"example.com", "www.example.com", "px.example.com", "example.org", "ads.example.org",
		"example.info", "www.example.info", "px.example.info", "example.biz", "ads.example.biz",
		"www.google.com", "google.com", "example.net", "www.example.net", "ads.example.net", "youtube.com",
		"example.io", "ads.example.io", "example.me", "ads.example.me", "elsewhere.example.com", "walked.example.net"} {
		public[n] = []string{"93.184.216.34"}
	}
	w.res.Backend = newScript(public)

	var conn uint64
	// check asks for a name in a Domain Test first, which writes nothing, and then as a device.
	check := func(ep byte, name, want string) {
		t.Helper()
		shown := domainTest(t, w, ep, name, 1, "").Answers
		if len(shown) == 0 || shown[0].Data != want {
			t.Errorf("endpoint %d, Domain Test of %s: %v, want %s", ep, name, shown, want)
		}
		if a := aAddrs(w.dot(ep, name, dns.TypeA).Msg); len(a) == 0 || a[0] != want {
			t.Errorf("endpoint %d, %s: %v, want %s", ep, name, a, want)
		}
	}
	// visit is a new connection of the device for a redirected name.
	visit := func(ep byte, name string) {
		t.Helper()
		check(ep, name, pageIP)
		conn++
		if v := g.Lookup(context.Background(), conn, netip.MustParseAddr("127.0.0.1"), wn(name), 443); v.Kind != sock.VerdictProxy {
			t.Errorf("endpoint %d: the connection to %s got verdict %v", ep, name, v.Kind)
		}
		g.Conns().Closed([]uint64{conn}, nil)
	}
	for _, e := range []struct {
		ep           byte
		site, listed string
	}{{listOnly, "example.com", "example.org"}, {withCountry, "example.info", "example.biz"}} {
		check(e.ep, "px."+e.site, "0.0.0.0")
		visit(e.ep, "www."+e.site)
		check(e.ep, "ads."+e.listed, pageIP)
	}
	check(byName, "youtube.com", "0.0.0.0")
	visit(byName, "www.google.com")
	check(byName, "ads.example.net", "0.0.0.0")
	visit(byName, "www.example.net")
	check(byName, "ads.example.io", pageIP)
	check(byName, "ads.example.me", pageIP)
	// Its own blocked name: one that another account blocks too would collide.
	check(byWalk, "walked.example.net", "0.0.0.0")
	visit(byWalk, "www.example.net")
	if n := g.count("refused_collision"); n != 0 {
		t.Errorf("%d Grants collided, so a 0.0.0.0 above proves nothing", n)
	}
}

// A block the customer named is decided with no lookup, so it must not hang on the name servers of
// the site: a client left to wait asks its second resolver. Where the page needs a lookup of the main
// domain (a Default Rule of Redirect left to the CNAME walk, or a destination country rule) and none
// has come within aWait, the name is 0.0.0.0, whatever the decision without it would give.
//
// Mutations: no bound on the lookup; a page given from what an unanswered lookup decided.
func TestABlockedNameDoesNotHangOnTheSitesNameServers(t *testing.T) {
	const through, toAddress, byCountry byte = 22, 23, 24
	rule := func(tok string, id byte, action blob.Action) blob.RuleSpec {
		p, err := rules.Parse(tok)
		if err != nil {
			t.Fatal(err)
		}
		return blob.RuleSpec{ID: [16]byte{id}, Pattern: p, Action: action}
	}
	block := func(tok string, id byte) blob.RuleSpec { return rule(tok, id, blob.ActBlock) }
	branded := blob.Options{Present: blob.OptBlockResponse, BlockResponse: blob.BlockBranded, BlockPageHash: [32]byte{1}}
	specs := map[byte]*blob.Spec{
		through: {Default: blob.ActRedirect, Options: branded,
			DefaultTarget: &blob.TargetSpec{Kind: blob.TargetLocation, Location: 5},
			Rules:         []blob.RuleSpec{block("ads.example.net", 1)}},
		toAddress: {Default: blob.ActRedirect, Options: branded,
			DefaultTarget: &blob.TargetSpec{Kind: blob.TargetIP, V4: netip.MustParseAddr("93.184.216.35")},
			Rules:         []blob.RuleSpec{block("ads.example.info", 1), block("ads.example.io", 2)}},
		byCountry: {Default: blob.ActBypass, Options: branded,
			Rules: []blob.RuleSpec{rule("@IR", 1, blob.ActBypass), block("ads.example.biz", 2)}}}
	w, _, _ := newProxyWorldWith(t, func(in *image.Input, put func(string, []byte, [32]byte)) {
		for _, id := range []byte{through, toAddress, byCountry} {
			d, err := blob.Build(specs[id])
			if err != nil {
				t.Fatal(err)
			}
			h := storetest.Hash(d)
			put("H"+itoa(int(id)), d, h)
			rec := record(id, h)
			rec.AccountHash = bytes.Repeat([]byte{id}, 16)
			addEndpoint(in, rec)
		}
	})
	back := newScript(map[string][]string{"example.io": {"93.184.216.34"}})
	back.setStall("example.net", true)
	back.setStall("example.info", true)
	back.setStall("example.biz", true)
	w.res.Backend = back
	w.res.Deadline = policy.FetchDeadline // as on a node: the test world's own is shorter

	ask := func(ep byte, name, want string) {
		t.Helper()
		start := time.Now()
		wantA(t, name, w.dot(ep, name, dns.TypeA), want)
		// Without a bound of its own the answer waits for the whole fetch.
		if d := time.Since(start); d > policy.FetchDeadline/2 {
			t.Errorf("%s waited %v for the site's name servers", name, d)
		}
	}
	ask(through, "ads.example.net", "0.0.0.0")
	ask(toAddress, "ads.example.info", "0.0.0.0")
	ask(byCountry, "ads.example.biz", "0.0.0.0")
	// The control: the same policy gives the page where the lookup answers.
	ask(toAddress, "ads.example.io", selfDNSIP)
	for _, site := range []string{"example.net", "example.info", "example.biz"} {
		if back.hitCount(site) == 0 {
			t.Errorf("%s was not looked up, so nothing above shows a bound", site)
		}
	}
}

// S4-3: the pass that ends Grants drops the marks of an Endpoint the image no longer has, and keeps
// the others'.
//
// Mutations: ForgetMarks not called by the pass; every Endpoint's marks dropped.
func TestAPassForgetsTheMarksOfAnEndpointTheImageLacks(t *testing.T) {
	_, g, _ := newProxyWorld(t)
	const gone byte = 0xee
	ask := func(ep byte, name, src string, kind uint8) grant.ReuseResult {
		id := [16]byte(bytes.Repeat([]byte{ep}, 16))
		return g.Conns().Answered(&grant.Reuse{Endpoint: id, Account: id, Source: netip.MustParseAddr(src),
			Name: wn(name), Out: grant.Outcome{Kind: kind}, TTL: 60, Validated: true})
	}
	for _, ep := range []byte{epP1, gone} {
		ask(ep, "blocked.example.com", "127.0.0.1", grant.KindBlockPage)
		ask(ep, "open.example.com", "127.0.0.1", grant.KindRedirect)
	}
	g.pass()
	// No note is near another address, so only a mark withholds the page there.
	if !ask(epP1, "blocked.example.com", "127.0.0.9", grant.KindBlockPage).Withhold {
		t.Fatal("the mark of an Endpoint the image has was dropped")
	}
	if ask(gone, "blocked.example.com", "127.0.0.9", grant.KindBlockPage).Withhold {
		t.Fatal("the marks of an Endpoint that is gone stayed")
	}
}
