//go:build ctrlz_xraylab

package proxy

// The client ends first (p4b-proxy 5.5, lane PROXYPLACES). What a real Xray does with the end of its
// SOCKS leg is Xray's to decide: on a FIN it keeps the exit's connection for the 10 s of downlinkOnly,
// on a reset it closes it at once. A fake exit cannot show either, and the figures the bound reads are
// the kernel's, so these run the proxy with the Sys of Linux.

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Node/internal/agent/sock"
	"github.com/Kup1ng/CtrlZ-Node/internal/xraylab"
)

// goneLab is a proxy whose port 80 goes through a real slot and its exit to the site that serve plays
// once it has the request. ended is told when the site's read side ends.
func goneLab(t *testing.T, serve func(c net.Conn)) (r *rig, ended chan time.Time) {
	t.Helper()
	lab := xraylab.New(t, nil)
	exit := xraylab.NewExit(t, "gone")
	lab.Start()
	frag := exit.Fragment()
	lab.Config(xraylab.XC(1, 1, 1, frag))
	lab.WaitApplied(1, frag)
	lab.WaitHealthy(1)
	socks := lab.Socks(1)

	site := listenTCP(t)
	ended = make(chan time.Time, 4)
	go func() {
		for {
			c, err := site.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					return
				}
				done := make(chan struct{})
				go func() {
					defer close(done)
					_, _ = io.Copy(io.Discard, br)
					ended <- time.Now()
				}()
				serve(c)
				<-done
			}(c)
		}
	}()

	r = newRig(t, func(o *Options) { o.Sys = NewSys() })
	cfg := testConfig()
	cfg.DialFirstByteMS = 2000
	r.handshake(cfg)
	exit.Route("gone.lab:80", site.Addr().String())
	tag := grantTag(t, 1)
	r.answerAll(func(l *sock.LinkLookup) *sock.LinkVerdict {
		return &sock.LinkVerdict{Kind: sock.VerdictProxy, Tag: tag,
			Targets: []sock.Target{{Socks: socks, Host: "gone.lab", Port: l.Port}}}
	})
	return r, ended
}

const goneRequest = "GET /g HTTP/1.1\r\nHost: gone.lab\r\n\r\n"

// Mutations: the FIN passed on to Xray; the leg closed in place of being reset. Either leaves the
// site's connection open for 10 s after the client is gone.
func TestLabAGoneClientEndsTheSitesConnectionThroughARealExit(t *testing.T) {
	r, ended := goneLab(t, func(c net.Conn) {
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nonce")
	})
	c := sendTo(t, r.addr(0), []byte(goneRequest))
	_ = c.SetReadDeadline(time.Now().Add(20 * time.Second))
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(resp.Body); err != nil || string(body) != "once" {
		t.Fatalf("got %q, %v", body, err)
	}
	began := time.Now()
	_ = c.Close()
	select {
	case at := <-ended:
		if d := at.Sub(began); d > 3*time.Second {
			t.Fatalf("the site's connection ended after %v, want within 3 s", d)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("the site's connection never ended")
	}
	waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
}

// A client that half closes on purpose takes its download whole, well past the 10 s that a FIN at Xray
// would have given it.
// Mutation: the bound counted from the client's end and not from the last byte.
func TestLabAHalfClosedDownloadArrivesWholeThroughARealExit(t *testing.T) {
	const parts = 40
	r, _ := goneLab(t, func(c net.Conn) {
		_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n")
		for range parts {
			time.Sleep(300 * time.Millisecond)
			if _, err := c.Write([]byte{'x'}); err != nil {
				return
			}
		}
		_ = c.(*net.TCPConn).CloseWrite()
	})
	c := sendTo(t, r.addr(0), []byte(goneRequest))
	_ = c.SetReadDeadline(time.Now().Add(40 * time.Second))
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.(*net.TCPConn).CloseWrite(); err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || len(body) != parts {
		t.Fatalf("%d bytes of %d, %v", len(body), parts, err)
	}
	waitPoll(t, "the place is free", func() bool { return r.p.Open() == 0 })
}
