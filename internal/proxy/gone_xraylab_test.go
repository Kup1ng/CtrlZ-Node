//go:build ctrlz_xraylab

package proxy

// The end of a connection through a real Xray (p4b-proxy 5.5, lanes PROXYPLACES and PROXYEND). What
// a real Xray does with the end of its SOCKS leg, and with the end of the site, is Xray's to decide:
// on a FIN it keeps the exit's connection for the 10 s of downlinkOnly, on a reset it closes it at
// once, and once the site has ended it closes the leg only after its uplinkOnly. A fake exit cannot
// show any of it, and the figures the proxy's bound reads are the kernel's, so these run the proxy
// with the Sys of Linux.
//
// The xray lab job runs these two tests by name, so every case about an end is a subtest of one.

import (
	"bufio"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

// The ways from a slot to a site.
const (
	viaDirect = "direct"     // the `direct` inbound, where Xray splices what the site sends
	viaSocks  = "socks exit" // a location whose exit passes a site's end on at once
	viaVless  = "vless exit" // a location whose exit server is an Xray and waits its own 1 s
)

// goneLab is a proxy whose port 80 goes through a real slot, by way of via, to the site that serve
// plays once it has the request. ended is told when the site's read side ends.
func goneLab(t *testing.T, via string, serve func(c net.Conn, path string)) (r *rig, ended chan time.Time) {
	t.Helper()
	listen := "127.0.0.1:0"
	var public netip.Addr
	if via == viaDirect {
		// `direct` dials no private address, so the site stands on a public one that the job puts on lo.
		public, _ = xraylab.PublicAddrs(t)
		listen = netip.AddrPortFrom(public, 0).String()
	}
	site, err := net.Listen("tcp4", listen)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = site.Close() })
	ended = make(chan time.Time, 16)
	go func() {
		for {
			c, err := site.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				req, err := http.ReadRequest(br)
				if err != nil {
					return
				}
				if req.Host != "gone.lab" {
					// A probe of the manager: the vless exit sends it here too.
					_, _ = io.WriteString(c, "HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")
					return
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = io.Copy(io.Discard, br)
					ended <- time.Now()
				}()
				serve(c, req.URL.Path)
				<-done
			}(c)
		}
	}()

	lab := xraylab.New(t, nil)
	var exit *xraylab.Exit
	var frag string
	if via == viaVless {
		frag = xraylab.VlessExit(t, site.Addr().String())
	} else {
		exit = xraylab.NewExit(t, "gone")
		frag = exit.Fragment()
	}
	lab.Start()
	lab.Config(xraylab.XC(1, 1, 1, frag))
	lab.WaitApplied(1, frag)
	lab.WaitHealthy(1)
	socks, host, port := lab.Socks(1), "gone.lab", uint16(0)
	switch via {
	case viaDirect:
		socks, host = lab.Pub.Last().Direct, public.String()
		port = uint16(site.Addr().(*net.TCPAddr).Port)
	case viaSocks:
		exit.Route("gone.lab:80", site.Addr().String())
	}

	r = newRig(t, func(o *Options) { o.Sys = NewSys() })
	cfg := testConfig()
	cfg.DialFirstByteMS = 2000
	r.handshake(cfg)
	tag := grantTag(t, 1)
	r.answerAll(func(l *sock.LinkLookup) *sock.LinkVerdict {
		p := port
		if p == 0 {
			p = l.Port
		}
		return &sock.LinkVerdict{Kind: sock.VerdictProxy, Tag: tag,
			Targets: []sock.Target{{Socks: socks, Host: host, Port: p}}}
	})
	return r, ended
}

// ask sends a GET for path to the proxy's port 80 and reads the head of the answer.
func ask(t *testing.T, r *rig, path string) (net.Conn, *http.Response) {
	t.Helper()
	c := sendTo(t, r.addr(0), []byte("GET "+path+" HTTP/1.1\r\nHost: gone.lab\r\n\r\n"))
	_ = c.SetReadDeadline(time.Now().Add(40 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	return c, resp
}

// Mutations: the FIN passed on to Xray; the leg closed in place of being reset. Either leaves the
// site's connection open for 10 s after the client is gone.
func TestLabAGoneClientEndsTheSitesConnectionThroughARealExit(t *testing.T) {
	r, ended := goneLab(t, viaSocks, func(c net.Conn, _ string) {
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nonce")
	})
	c, resp := ask(t, r, "/g")
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "once" {
		t.Fatalf("got %q, %v", body, err)
	}
	began := time.Now()
	_ = c.Close()
	select {
	case at := <-ended:
		// The bound of 2.5 s and a tick, and well under the 10 s of a FIN.
		if d := at.Sub(began); d > 4*time.Second {
			t.Fatalf("the site's connection ended after %v, want within 4 s", d)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the site's connection never ended")
	}
	waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
}

// How a download ends at the client, by every way to the site. The answers have no length, so the
// end of the connection is the end of the page: it has to come soon, it has to come for a client
// that has half closed too, and it must never come for a download that was cut.
func TestLabAHalfClosedDownloadArrivesWholeThroughARealExit(t *testing.T) {
	for _, via := range []string{viaDirect, viaSocks, viaVless} {
		t.Run(via, func(t *testing.T) { labEndOfADownload(t, via) })
	}
}

func labEndOfADownload(t *testing.T, via string) {
	// Through one of them the download goes on well past the 10 s that a FIN at Xray would have
	// given it.
	parts := 8
	if via == viaSocks {
		parts = 40
	}
	siteEnded := make(chan time.Time, 1)
	// More than the sockets on the way can hold, so a slow reader still has most of it to take
	// when the site is done.
	const bigPage = 8 << 20
	bigEnded := make(chan struct{}, 2)
	r, _ := goneLab(t, via, func(c net.Conn, path string) {
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
		switch path {
		case "/end":
			_, _ = io.WriteString(c, "the whole page")
			siteEnded <- time.Now()
		case "/half":
			for range parts {
				time.Sleep(300 * time.Millisecond)
				if _, err := c.Write([]byte{'x'}); err != nil {
					return
				}
			}
		case "/cut":
			// A part, and then nothing with the connection open.
			_, _ = io.WriteString(c, "a part")
			return
		case "/big":
			if _, err := c.Write(make([]byte, bigPage)); err != nil {
				return
			}
			bigEnded <- struct{}{}
		}
		_ = c.(*net.TCPConn).CloseWrite()
	})

	// A client that keeps its side open, as a browser does. Xray passes no end of the site on, so
	// the client has it when Xray closes the leg: after our uplinkOnly of 1 s, and behind an exit
	// server that waits, after that server's 1 s as well.
	//
	// Mutation it catches: uplinkOnly of 10 s, as before.
	t.Run("the end of a page without a length", func(t *testing.T) {
		within := 2 * time.Second
		if via == viaVless {
			within = 3 * time.Second // the exit server's own second is not ours to take away
		}
		c, resp := ask(t, r, "/end")
		body, err := io.ReadAll(resp.Body)
		got := time.Now()
		if err != nil || string(body) != "the whole page" {
			t.Fatalf("got %q, %v", body, err)
		}
		d := got.Sub(<-siteEnded)
		t.Logf("the end of the page arrived %v after the site's end", d)
		if d > within {
			t.Fatalf("the end of the page arrived %v after the site's end, want within %v", d, within)
		}
		_ = c.Close()
		waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
	})

	// readSlowly takes about 1.6 MiB a second, so the leg holds a part of the page when Xray
	// closes it, 1 s after the site's end.
	readSlowly := func(c net.Conn, body io.Reader) (int, error) {
		_ = c.(*net.TCPConn).SetReadBuffer(64 << 10)
		chunk := make([]byte, 64<<10)
		n := 0
		for {
			k, err := io.ReadFull(body, chunk)
			n += k
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return n, nil
			}
			if err != nil {
				return n, err
			}
			time.Sleep(40 * time.Millisecond)
		}
	}

	// Mutation it catches: the leg reset, or given up with what is queued in it, when Xray
	// closes it or when the proxy sees the site's end.
	t.Run("a slow reader has the whole page", func(t *testing.T) {
		c, resp := ask(t, r, "/big")
		n, err := readSlowly(c, resp.Body)
		<-bigEnded
		if err != nil || n != bigPage {
			t.Fatalf("%d bytes of %d, %v", n, bigPage, err)
		}
		_ = c.Close()
		waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
	})

	// A client that sends a byte after Xray has closed the leg makes the kernel reset that leg and
	// drop what was still queued in it, and no half close tells the proxy that the site had ended
	// (p4b-proxy 5.5). What the client then reads is recorded here and not required: it can end
	// short. The connection has to end all the same.
	//
	// Mutation it catches: a connection whose leg was reset left open.
	t.Run("a slow reader that writes after the site's end", func(t *testing.T) {
		c, resp := ask(t, r, "/big")
		type result struct {
			n   int
			err error
		}
		read := make(chan result, 1)
		go func() {
			n, err := readSlowly(c, resp.Body)
			read <- result{n, err}
		}()
		select {
		case <-bigEnded:
		case <-time.After(30 * time.Second):
			t.Fatal("the site never ended")
		}
		time.Sleep(2 * time.Second)
		_, werr := c.Write([]byte{'x'})
		got := <-read
		var ne net.Error
		if errors.As(got.err, &ne) && ne.Timeout() {
			t.Fatalf("the connection was not ended, %d bytes in", got.n)
		}
		if got.n > bigPage {
			t.Fatalf("%d bytes of a page of %d", got.n, bigPage)
		}
		t.Logf("after a byte sent 2 s past the site's end: %d bytes of %d, end %v, the byte's write %v", got.n, bigPage, got.err, werr)
		_ = c.Close()
		waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
	})

	// Mutations it catches: the bound counted from the client's end and not from the last byte;
	// uplinkOnly of 10 s, which the proxy's watch cuts with a reset; a watch that does not outlast
	// the exit server's wait and ours (the vless exit).
	t.Run("a half closed download arrives whole", func(t *testing.T) {
		c, resp := ask(t, r, "/half")
		if err := c.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		if err != nil || len(body) != parts {
			t.Fatalf("%d bytes of %d, %v", len(body), parts, err)
		}
		waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
	})

	// Mutation it catches: the client closed with a FIN when the watch ends the connection, which
	// makes the part read as the whole page.
	t.Run("a cut download reads as an error", func(t *testing.T) {
		c, resp := ask(t, r, "/cut")
		if err := c.(*net.TCPConn).CloseWrite(); err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		var ne net.Error
		if err == nil {
			t.Fatalf("%q and then a clean end, want a reset", body)
		}
		if errors.As(err, &ne) && ne.Timeout() {
			t.Fatal("the connection was not ended")
		}
	})
}
