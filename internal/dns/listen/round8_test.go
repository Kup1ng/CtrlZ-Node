package listen

// Tests of review round 8 (p4n-W6-r8-*): the verify hook under a recover, a
// Reply.Status WriteHeader would reject, and OPTIONS * reaching the DoH handler.

import (
	"bufio"
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"golang.org/x/net/http2"
	"golang.org/x/net/http2/hpack"

	"github.com/Kup1ng/CtrlZ-Node/internal/dns/limits"
)

type panicVerify struct{}

func (panicVerify) VerifyHost(sni string) bool { return strings.HasSuffix(sni, ".verify."+zoneName) }
func (panicVerify) ServeHTTP(http.ResponseWriter, *http.Request) {
	panic("verify hook: asked to panic")
}

// A panic in the verify hook answers 500 and leaves the connection, as a
// handler panic does for a DNS query (T-549). Checked through connection reuse
// on HTTP/1.1, where net/http would otherwise close the connection.
func TestVerifyHookPanicAnswers500AndKeepsTheConnection(t *testing.T) {
	sni := "abc.verify." + zoneName
	for _, tr := range []Transport{DoH, DoH3} {
		f := verifyFixture(t, tr, panicVerify{})
		var cl *http.Client
		var url string
		if tr == DoH {
			c := f.dohClient(false, sni)
			defer c.close()
			cl, url = c.cl, "https://"+f.addr(DoH)+"/v"
		} else {
			c := f.doh3Client(sni)
			defer c.close()
			cl, url = c.cl, "https://"+f.addr(DoH3)+"/v"
		}
		reused := false
		for i := 0; i < 2; i++ {
			req, _ := http.NewRequest("GET", url, nil)
			req = req.WithContext(httptrace.WithClientTrace(req.Context(), &httptrace.ClientTrace{
				GotConn: func(ci httptrace.GotConnInfo) { reused = ci.Reused },
			}))
			resp, err := cl.Do(req)
			if err != nil {
				t.Fatalf("%s request %d: %v", tr, i, err)
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			resp.Body.Close()
			if resp.StatusCode != 500 {
				t.Fatalf("%s request %d: status %d, want 500", tr, i, resp.StatusCode)
			}
		}
		if tr == DoH && !reused {
			t.Fatalf("%s: the connection was closed by the hook's panic", tr)
		}
		f.obs.mu.Lock()
		n := f.obs.panics[tr]
		f.obs.mu.Unlock()
		if n != 2 {
			t.Fatalf("%s: %d panics counted, want 2", tr, n)
		}
	}
}

// A handler Reply.Status that WriteHeader rejects (it panics outside 100..999)
// is a SERVFAIL for that query on every DoH transport, and no panic.
func TestInvalidReplyStatusIsServFail(t *testing.T) {
	f := newFixture(t)
	for _, tr := range []Transport{DoH, DoH3} {
		for _, name := range []string{"statusbad-x.example.org.", "statusone-x.example.org."} {
			c := f.mustDial(tr)
			r, err := ask(c, name, dns.TypeA)
			if err != nil {
				t.Fatalf("%s %s: %v", tr, name, err)
			}
			if r.Rcode != dns.RcodeServerFailure {
				t.Fatalf("%s %s: rcode %d", tr, name, r.Rcode)
			}
		}
	}
}

// OPTIONS * with a declared body must meet the body deadline and the 405 of the
// DoH handler, not net/http's own OPTIONS handler, which reads the body with no
// deadline (p4n-W6-r8-2). The body is dripped; the request must end within the
// deadline plus a margin, and an answer, if one comes, is 405.
func TestOptionsStarMeetsTheBodyDeadline(t *testing.T) {
	f := newFixture(t, withTransports(DoH), shortSettings(nil))
	t.Run("h1", func(t *testing.T) {
		conn, err := tls.Dial("tcp", f.addr(DoH), f.tlsConf("", "http/1.1"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "OPTIONS * HTTP/1.1\r\nHost: x\r\nContent-Length: 4096\r\n\r\n")
		status := make(chan int, 1)
		closed := make(chan struct{})
		go func() {
			defer close(closed)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err == nil {
				status <- resp.StatusCode
				_, _ = io.Copy(io.Discard, resp.Body)
			}
		}()
		deadline := time.After(4 * time.Second)
		for {
			select {
			case <-closed:
				select {
				case s := <-status:
					if s != 405 {
						t.Fatalf("OPTIONS * answered %d, want 405", s)
					}
				default:
				}
				return
			case <-deadline:
				t.Fatal("OPTIONS * with a dripped body held the connection past the body deadline")
			case <-time.After(100 * time.Millisecond):
				_, _ = conn.Write([]byte("x"))
			}
		}
	})
	t.Run("h2", func(t *testing.T) {
		conn, err := tls.Dial("tcp", f.addr(DoH), f.tlsConf("", "h2"))
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, http2.ClientPreface)
		fr := http2.NewFramer(conn, conn)
		_ = fr.WriteSettings()
		var buf = new(bytesBuf)
		enc := hpack.NewEncoder(buf)
		for _, h := range [][2]string{{":method", "OPTIONS"}, {":scheme", "https"}, {":authority", "x"}, {":path", "*"}} {
			_ = enc.WriteField(hpack.HeaderField{Name: h[0], Value: h[1]})
		}
		if err := fr.WriteHeaders(http2.HeadersFrameParam{StreamID: 1, BlockFragment: buf.b, EndHeaders: true}); err != nil {
			t.Fatal(err)
		}
		ev := make(chan string, 1)
		go func() {
			dec := hpack.NewDecoder(4096, nil)
			for {
				fm, err := fr.ReadFrame()
				if err != nil {
					ev <- "closed"
					return
				}
				switch v := fm.(type) {
				case *http2.SettingsFrame:
					if !v.IsAck() {
						_ = fr.WriteSettingsAck()
					}
				case *http2.HeadersFrame:
					fields, _ := dec.DecodeFull(v.HeaderBlockFragment())
					for _, hf := range fields {
						if hf.Name == ":status" {
							ev <- hf.Value
							return
						}
					}
				case *http2.RSTStreamFrame:
					ev <- "reset"
					return
				}
			}
		}()
		deadline := time.After(4 * time.Second)
		for {
			select {
			case e := <-ev:
				if e == "200" {
					t.Fatalf("OPTIONS * answered 200, want 405, reset or close")
				}
				return
			case <-deadline:
				t.Fatal("OPTIONS * with a dripped body held the stream past the body deadline")
			case <-time.After(100 * time.Millisecond):
				_ = fr.WriteData(1, false, []byte("x"))
			}
		}
	})
}

type bytesBuf struct{ b []byte }

func (b *bytesBuf) Write(p []byte) (int, error) { b.b = append(b.b, p...); return len(p), nil }

// SC 5.2b: a server marked Free serves Plain UDP and TCP only, and says so on every
// request it hands the Handler. Any other transport is refused before a socket opens.
func TestFreeServerIsPlainOnlyAndMarksItsRequests(t *testing.T) {
	cfg := Config{Bind: netip.MustParseAddr("127.0.0.1"), Handler: HandlerFunc(func(context.Context, *Request) Reply { return Reply{} }), Free: true}
	set, err := limits.NewSet(limits.Default())
	if err != nil {
		t.Fatal(err)
	}
	cfg.Limits = set
	cfg.Ports = Ports{DNS: 53, TLS: 853, HTTPS: 443}
	for _, tr := range [][]Transport{nil, {DoT}, {UDP, DoH}, {DoQ}, {DoH3}} {
		cfg.Transports = tr
		if err := cfg.validate(); err == nil {
			t.Errorf("a Free server with transports %v was accepted", tr)
		}
	}
	cfg.Transports = []Transport{UDP, TCP}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	// core.call stamps the request with the server's role, whatever the handler sees.
	var seen bool
	cfg.Handler = HandlerFunc(func(_ context.Context, r *Request) Reply { seen = r.Free; return Reply{Drop: true} })
	c, err := newCore(context.Background(), &cfg, UDP)
	if err != nil {
		t.Fatal(err)
	}
	c.call(&Request{Msg: new(dns.Msg), Transport: UDP})
	if !seen {
		t.Fatal("a request to a Free server was not marked Free")
	}
	cfg.Free = false
	c, _ = newCore(context.Background(), &cfg, UDP)
	c.call(&Request{Msg: new(dns.Msg), Transport: UDP, Free: true}) // a forged mark is overwritten
	if seen {
		t.Fatal("a request to the DNS_IP server was marked Free")
	}
}

// A reply marked NoCookie leaves the UDP listener with no cookie option, so it is never
// larger than a query that carried only a client cookie (NX-r1-2, NX-r1-4); an unmarked
// reply to the same query gets the server cookie as always.
func TestNoCookieReplyIsNotLargerThanItsQuery(t *testing.T) {
	var marked atomic.Bool
	f := newFixture(t, withHandler(HandlerFunc(func(_ context.Context, r *Request) Reply {
		return Reply{Msg: Truncated(r.Msg), NoCookie: marked.Load()}
	})))
	q := mkq("role.verify.example.org.", dns.TypeTXT)
	q.SetEdns0(1232, false)
	q.IsEdns0().Option = append(q.IsEdns0().Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"})
	qb, err := q.Pack()
	if err != nil {
		t.Fatal(err)
	}
	cl := &dns.Client{Net: "udp", Timeout: time.Second}
	for _, mark := range []bool{false, true} {
		marked.Store(mark)
		r, _, err := cl.Exchange(q, f.addr(UDP))
		if err != nil {
			t.Fatal(err)
		}
		rb, _ := r.Pack()
		if mark && (len(rb) > len(qb) || r.IsEdns0() != nil) {
			t.Fatalf("marked reply: %d bytes for a query of %d, opt %v", len(rb), len(qb), r.IsEdns0())
		}
		if !mark && len(rb) <= len(qb) {
			t.Fatalf("unmarked reply has no server cookie: %d bytes for a query of %d", len(rb), len(qb))
		}
	}
}
