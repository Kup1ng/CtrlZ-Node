package dns

// The page of a down location across the pieces (p4b-proxy 6.5 items 5 to 9, 15.11): the real
// Grants behind the real link server, the real proxy in front, and the real ctrlz-block behind
// it, with the agent's end of its socket played by the test. The exit is the fake of
// p4b_proxy_e2e_test.go, which counts what reaches it.

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/miekg/dns"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock/sockfake"
	"github.com/Kup1ng/CtrlZ-Node/internal/blockpage"
	"github.com/Kup1ng/CtrlZ-Node/internal/proxy"
)

// blockRoot is one account's private root and the intermediate a node gets for it (10.3).
type blockRoot struct {
	pool     *x509.CertPool
	chain    [][]byte
	key      []byte
	notAfter time.Time
}

func newBlockRoot(t *testing.T) *blockRoot {
	t.Helper()
	ca := func(serial int64, cn string, pathLen int, parent *x509.Certificate, parentKey *ecdsa.PrivateKey) (*x509.Certificate, *ecdsa.PrivateKey) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tpl := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn},
			NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(48 * time.Hour),
			IsCA: true, BasicConstraintsValid: true, MaxPathLen: pathLen, MaxPathLenZero: pathLen == 0,
			KeyUsage: x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
		signer, signKey := parent, parentKey
		if signer == nil {
			signer, signKey = tpl, key
		}
		der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signKey)
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c, key
	}
	root, rootKey := ca(1, "test root", 1, nil, nil)
	inter, interKey := ca(2, "test intermediate", 0, root, rootKey)
	p8, err := x509.MarshalPKCS8PrivateKey(interKey)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	return &blockRoot{pool: pool, chain: [][]byte{inter.Raw, root.Raw}, key: p8, notAfter: inter.NotAfter}
}

// blockUnit is the real ctrlz-block on a loopback listener in place of serve.sock.
type blockUnit struct {
	ln net.Listener

	mu    sync.Mutex
	roots map[string]*blockRoot // by account: an account without one gets no answer, as at the hub
	asks  []sock.NeedKey
}

func startBlockUnit(t *testing.T) *blockUnit {
	t.Helper()
	srv, err := blockpage.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	u := &blockUnit{ln: ln, roots: map[string]*blockRoot{}}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go srv.ServeConn(c)
		}
	}()
	block, agent := sockfake.BlockPair()
	agent.Timeout = time.Minute
	srv.ServeAgent(block.Conn)
	t.Cleanup(func() { agent.Close(); _ = ln.Close() })
	epoch := []byte("EPOCH001")
	// Twice: the second is read only when the first has been applied, so no connection of the
	// test can meet a block process that has no epoch yet.
	for range 2 {
		if err := agent.Send(&sock.BlockMsg{Type: sock.BlockEpoch, Epoch: &sock.EpochMsg{Epoch: epoch}}); err != nil {
			t.Fatal(err)
		}
	}
	go func() {
		for {
			m, err := agent.Recv()
			if err != nil {
				return
			}
			if m.Type != sock.BlockNeedKey {
				continue
			}
			u.mu.Lock()
			u.asks = append(u.asks, *m.NeedKey)
			r := u.roots[string(m.NeedKey.Account)]
			u.mu.Unlock()
			if r != nil {
				_ = agent.Send(&sock.BlockMsg{Type: sock.BlockIntermediate, Intermediate: &sock.Intermediate{
					Account: m.NeedKey.Account, Epoch: epoch, Chain: r.chain, Key: r.key, NotAfter: r.notAfter.Unix()}})
			}
		}
	}()
	return u
}

func (u *blockUnit) dial(ctx context.Context) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, "tcp", u.ln.Addr().String())
}

func (u *blockUnit) root(account byte, r *blockRoot) {
	u.mu.Lock()
	u.roots[strings.Repeat(string(rune(account)), 16)] = r
	u.mu.Unlock()
}

func (u *blockUnit) asked() []sock.NeedKey {
	u.mu.Lock()
	defer u.mu.Unlock()
	return append([]sock.NeedKey(nil), u.asks...)
}

// pageOver sends one request on c and reads the answer.
func pageOver(t *testing.T, c net.Conn, host, lang string) (*http.Response, string) {
	t.Helper()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	req := "GET / HTTP/1.1\r\nHost: " + host + "\r\nAccept-Language: " + lang + "\r\nSec-Fetch-Dest: document\r\n\r\n"
	if _, err := io.WriteString(c, req); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatalf("no response: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp, string(body)
}

// The words of the two pages, as 6.5 item 7 and 10.4 give them.
var downWords = map[string][]string{
	"fa": {`<html lang="fa" dir="rtl">`, "این سایت موقتا در دسترس نیست",
		"مسیر اتصالی که برای این سایت انتخاب شده موقتا مشکل دارد و قطع است. چند دقیقه دیگر دوباره امتحان کنید. این سایت مسدود نشده است.",
		"نشانی<code>pub.example.com</code>"},
	"en": {`<html lang="en" dir="ltr">`, "This site is temporarily unavailable",
		"The connection route chosen for this site has a temporary problem and is cut. Please try again in a few minutes. The site is not blocked.",
		"Address<code>pub.example.com</code>"},
}

var blockWords = []string{"این نشانی مسدود شده است", "نشانی مسدودشده", "رفع انسداد", "This address is blocked",
	"Blocked address", "Request unblock", "<form", "<img"}

func wantDownPage(t *testing.T, resp *http.Response, body, lang string) {
	t.Helper()
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Retry-After") != "30" {
		t.Fatalf("status %d Retry-After %q", resp.StatusCode, resp.Header.Get("Retry-After"))
	}
	if resp.Header.Get("Cache-Control") != "no-store" || !strings.HasPrefix(resp.Header.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Fatalf("headers %v", resp.Header)
	}
	for _, w := range downWords[lang] {
		if !strings.Contains(body, w) {
			t.Fatalf("%s page without %q", lang, w)
		}
	}
	for _, w := range blockWords {
		if strings.Contains(body, w) {
			t.Fatalf("the page reads as a block: %q", w)
		}
	}
}

// The visitor of a site whose location is down, through every process on the way: the page
// over HTTP in both languages; over HTTPS under the account's root, a certificate error with no
// root or another account's, and a closed handshake for an account that has none. No byte reaches
// an exit, and the first connection after the location returns does. It fails when the proxy
// drops `down` from the serve frame (the block page is then served), or drops `soft`.
func TestTheDownPageThroughTheRealProxyAndBlockProcess(t *testing.T) {
	w, g, _, _ := downWorld(t, bothLocations)
	exit := &fakeExit{}
	unit := startBlockUnit(t)
	mine, other := newBlockRoot(t), newBlockRoot(t)
	unit.root(epP1, mine)
	unit.root(epP2, other)
	rig := newProxyRigWith(t, w, g, exit, func(o *proxy.Options) { o.DialServe = unit.dial })

	g.OnLocations(downAt(5))
	wantA(t, "down", w.dot(epP1, "pub.example.com", dns.TypeA), selfDNSIP)
	wantA(t, "down, an account with no root", w.dot(epP4, "pub2.example.com", dns.TypeA), selfDNSIP)
	g.waitWarm(t)

	for _, lang := range []string{"fa", "en"} {
		c, err := net.Dial("tcp", rig.addr("80"))
		if err != nil {
			t.Fatal(err)
		}
		resp, body := pageOver(t, c, "pub.example.com", lang)
		_ = c.Close()
		wantDownPage(t, resp, body, lang)
	}

	handshake := func(name string, roots *x509.CertPool) (*tls.Conn, error) {
		raw, err := net.Dial("tcp", rig.addr("443"))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = raw.Close() })
		_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
		tc := tls.Client(raw, &tls.Config{ServerName: name, RootCAs: roots, MinVersion: tls.VersionTLS12})
		return tc, tc.Handshake()
	}
	tc, err := handshake("pub.example.com", mine.pool)
	if err != nil {
		t.Fatalf("with the account's root installed: %v", err)
	}
	resp, body := pageOver(t, tc, "pub.example.com", "en")
	wantDownPage(t, resp, body, "en")
	for label, roots := range map[string]*x509.CertPool{"no root installed": x509.NewCertPool(), "another account's root": other.pool} {
		var unknown x509.UnknownAuthorityError
		if _, err := handshake("pub.example.com", roots); !errors.As(err, &unknown) {
			t.Fatalf("%s: want a certificate error, got %v", label, err)
		}
	}
	if _, err := handshake("pub2.example.com", mine.pool); err == nil || !strings.Contains(err.Error(), "internal error") {
		t.Fatalf("an account with no root: %v", err)
	}
	asks := unit.asked()
	if len(asks) == 0 {
		t.Fatal("no key was asked for")
	}
	for _, a := range asks {
		if !a.Soft {
			t.Fatalf("the need of a down page is not soft: %+v", a)
		}
	}
	if n := exit.dials.Load(); n != 0 {
		t.Fatalf("an exit was dialled %d times for a down location", n)
	}

	g.OnLocations(allUpList())
	opensOnHTTP(t, rig.addr("80"), exit, "pub.example.com")
}
